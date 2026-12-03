// 내 서재 서버: 로그인 + 책 저장(D1) + 카카오 검색 프록시
// 필요한 비밀값(Secrets): APP_PASSWORD, KAKAO_REST_KEY
const enc = new TextEncoder();
const MONTH = 60 * 60 * 24 * 30;
let schemaReady = false;

const json = (obj, status = 200, headers = {}) =>
  new Response(JSON.stringify(obj), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers } });

function b64url(bytes) {
  let s = ''; for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
async function hmac(secret, msg) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return b64url(new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(msg))));
}
function safeEq(a, b) {
  if (a.length !== b.length) return false;
  let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

async function ensureSchema(db) {
  if (schemaReady) return;
  await db.batch([
    db.prepare('CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL)'),
    db.prepare('CREATE TABLE IF NOT EXISTS books (id TEXT PRIMARY KEY, data TEXT NOT NULL, updated_at INTEGER NOT NULL)'),
    db.prepare("INSERT OR IGNORE INTO kv (k, v) VALUES ('rev', '0')"),
  ]);
  schemaReady = true;
}
async function kvGet(db, k) {
  const r = await db.prepare('SELECT v FROM kv WHERE k = ?').bind(k).first();
  return r ? r.v : null;
}
async function kvSet(db, k, v) {
  await db.prepare('INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v').bind(k, v).run();
}
// 세션 서명용 비밀값은 처음 한 번 자동 생성해서 DB에 보관
async function sessionSecret(db) {
  let s = await kvGet(db, 'session_secret');
  if (!s) {
    const rnd = crypto.getRandomValues(new Uint8Array(32));
    await db.prepare("INSERT OR IGNORE INTO kv (k, v) VALUES ('session_secret', ?)").bind(b64url(rnd)).run();
    s = await kvGet(db, 'session_secret');
  }
  return s;
}
function getCookie(req, name) {
  const m = (req.headers.get('cookie') || '').match(new RegExp('(?:^|;\\s*)' + name + '=([^;]+)'));
  return m ? m[1] : '';
}
async function isAuthed(req, env) {
  const tok = getCookie(req, 'session');
  const [exp, sig] = tok.split('.');
  if (!exp || !sig || Number(exp) < Date.now() / 1000) return false;
  const secret = await sessionSecret(env.DB);
  return safeEq(sig, await hmac(secret, 's:' + exp));
}

async function login(req, env) {
  if (!env.APP_PASSWORD) return json({ error: '서버에 APP_PASSWORD가 설정되지 않았어요' }, 500);
  const now = Math.floor(Date.now() / 1000);
  let f = { n: 0, t: now };
  try { f = JSON.parse((await kvGet(env.DB, 'fails')) || '') || f; } catch (e) {}
  if (now - f.t > 600) f = { n: 0, t: now };
  if (f.n >= 5) return json({ error: '시도가 너무 많아요. 10분 뒤에 다시 해주세요' }, 429);
  let body = {};
  try { body = await req.json(); } catch (e) {}
  const secret = await sessionSecret(env.DB);
  const ok = safeEq(await hmac(secret, 'pw:' + String(body.password || '')), await hmac(secret, 'pw:' + env.APP_PASSWORD));
  if (!ok) {
    await kvSet(env.DB, 'fails', JSON.stringify({ n: f.n + 1, t: f.t }));
    return json({ error: '비밀번호가 맞지 않아요' }, 401);
  }
  await kvSet(env.DB, 'fails', JSON.stringify({ n: 0, t: now }));
  const exp = String(now + MONTH);
  const token = exp + '.' + await hmac(secret, 's:' + exp);
  return json({ ok: true }, 200, { 'set-cookie': 'session=' + token + '; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=' + MONTH });
}

async function getDb(env) {
  const rows = await env.DB.prepare('SELECT data FROM books').all();
  const books = rows.results.map(r => { try { return JSON.parse(r.data); } catch (e) { return null; } }).filter(Boolean);
  let settings = {};
  try { settings = JSON.parse((await kvGet(env.DB, 'settings')) || '{}'); } catch (e) {}
  return json({ rev: Number(await kvGet(env.DB, 'rev')) || 0, books, settings });
}

async function putDb(req, env) {
  let body;
  try { body = await req.json(); } catch (e) { return json({ error: 'bad json' }, 400); }
  if (!body || !Array.isArray(body.books)) return json({ error: 'books 필요' }, 400);
  const baseRev = Number(body.rev) || 0;
  // 낙관적 잠금: 다른 기기가 먼저 저장했으면 거절
  const cas = await env.DB.prepare("UPDATE kv SET v = CAST(CAST(v AS INTEGER) + 1 AS TEXT) WHERE k = 'rev' AND CAST(v AS INTEGER) = ?").bind(baseRev).run();
  if (!cas.meta.changes) return json({ error: 'conflict', rev: Number(await kvGet(env.DB, 'rev')) || 0 }, 409);

  const existing = new Map((await env.DB.prepare('SELECT id, data FROM books').all()).results.map(r => [r.id, r.data]));
  const now = Date.now(); const stmts = []; const keep = new Set();
  for (const b of body.books) {
    if (!b || !b.id) continue;
    keep.add(b.id);
    const data = JSON.stringify(b);
    if (existing.get(b.id) !== data) stmts.push(env.DB.prepare('INSERT INTO books (id, data, updated_at) VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at').bind(b.id, data, now));
  }
  for (const id of existing.keys()) if (!keep.has(id)) stmts.push(env.DB.prepare('DELETE FROM books WHERE id = ?').bind(id));
  const settings = { ...(body.settings || {} ) }; delete settings.kakaoKey;
  stmts.push(env.DB.prepare("INSERT INTO kv (k, v) VALUES ('settings', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v").bind(JSON.stringify(settings)));
  for (let i = 0; i < stmts.length; i += 50) await env.DB.batch(stmts.slice(i, i + 50));
  return json({ ok: true, rev: baseRev + 1 });
}

async function kakao(url, env) {
  if (!env.KAKAO_REST_KEY) return json({ error: 'KAKAO_REST_KEY가 설정되지 않았어요' }, 500);
  const q = url.searchParams.get('query') || '';
  if (!q) return json({ error: 'query 필요' }, 400);
  const page = Math.min(50, Math.max(1, Number(url.searchParams.get('page')) || 1));
  const size = Math.min(50, Math.max(1, Number(url.searchParams.get('size')) || 50));
  const target = ['title', 'isbn', 'publisher', 'person'].includes(url.searchParams.get('target')) ? '&target=' + url.searchParams.get('target') : '';
  const r = await fetch('https://dapi.kakao.com/v3/search/book?query=' + encodeURIComponent(q) + '&size=' + size + '&page=' + page + target,
    { headers: { Authorization: 'KakaoAK ' + env.KAKAO_REST_KEY } });
  return new Response(await r.text(), { status: r.status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' } });
}


// 전자도서관 소장·대출 현황 조회 (교보 전자도서관 플랫폼 공통 검색 주소)
const LIBS = {
  ddm: { name: '동대문구립', base: 'https://e-book.l4d.or.kr' },
};
const normT = x => String(x || '').toLowerCase().replace(/[\s\-:·,.()\[\]!?'"~]/g, '');
function textOf(html) {
  return html.replace(/<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>/gi, ' ').replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/g, ' ').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&')
    .replace(/\s+/g, ' ').trim();
}
async function libOne(id, lib, title) {
  const searchUrl = lib.base + '/elibrary-front/search/searchList.ink?schClst=all&schDvsn=000&schTxt=' + encodeURIComponent(title);
  const out = { id, name: lib.name, searchUrl };
  try {
    const r = await fetch(searchUrl, { headers: { 'user-agent': 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148', 'accept-language': 'ko-KR,ko;q=0.9' } });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    const t = textOf(await r.text());
    const m = t.match(/총\s*(\d+)\s*개\s*의\s*자료/);
    out.total = m ? Number(m[1]) : null;
    const re = /대출\s*:\s*(\d+)\s*\/\s*(\d+)\s*예약\s*:\s*(\d+)/g;
    const key = normT(title); let prev = m ? m.index + m[0].length : 0, mm; const items = [];
    while ((mm = re.exec(t))) {
      const chunk = t.slice(prev, mm.index); prev = mm.index + mm[0].length;
      items.push({ match: normT(chunk).includes(key), loaned: Number(mm[1]), copies: Number(mm[2]), reserved: Number(mm[3]) });
    }
    out.items = items.filter(x => x.match);
    out.others = items.length - out.items.length;
    if (out.total === 0 || /검색\s*결과가\s*없습니다/.test(t)) out.status = 'none';
    else if (out.items.length) out.status = out.items.some(x => x.loaned < x.copies) ? 'available' : 'loaned';
    else if (items.length) out.status = 'similar';
    else out.status = out.total == null ? 'unknown' : 'none';
  } catch (e) { out.status = 'error'; out.error = String(e && e.message || e); }
  return out;
}
async function library(url) {
  const title = (url.searchParams.get('title') || '').trim();
  if (!title) return json({ error: 'title 필요' }, 400);
  const ids = (url.searchParams.get('libs') || Object.keys(LIBS).join(',')).split(',').filter(x => LIBS[x]);
  return json({ title, results: await Promise.all(ids.map(id => libOne(id, LIBS[id], title))) });
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (!url.pathname.startsWith('/api/')) return env.ASSETS.fetch(req);
    try {
      await ensureSchema(env.DB);
      // 다른 사이트에서 보낸 쓰기 요청 차단
      if (req.method !== 'GET') {
        const o = req.headers.get('origin');
        if (o && new URL(o).host !== url.host) return json({ error: 'forbidden' }, 403);
      }
      if (url.pathname === '/api/login' && req.method === 'POST') return await login(req, env);
      if (!(await isAuthed(req, env))) return json({ error: 'unauthorized' }, 401);
      if (url.pathname === '/api/me') return json({ ok: true });
      if (url.pathname === '/api/logout' && req.method === 'POST') return json({ ok: true }, 200, { 'set-cookie': 'session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0' });
      if (url.pathname === '/api/db' && req.method === 'GET') return await getDb(env);
      if (url.pathname === '/api/db' && req.method === 'PUT') return await putDb(req, env);
      if (url.pathname === '/api/kakao' && req.method === 'GET') return await kakao(url, env);
      if (url.pathname === '/api/library' && req.method === 'GET') return await library(url);
      return json({ error: 'not found' }, 404);
    } catch (e) {
      return json({ error: 'server error', detail: String(e && e.message || e) }, 500);
    }
  },
};
