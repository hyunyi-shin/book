// 내 서재 서버: 로그인 + 책·영상 저장(D1) + 카카오·TMDB 검색 프록시
// 필요한 비밀값(Secrets): APP_PASSWORD, KAKAO_REST_KEY, TMDB_API_KEY(영상 검색용), GOOGLE_SA_JSON(구글 시트 읽기용)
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
    db.prepare('CREATE TABLE IF NOT EXISTS videos (id TEXT PRIMARY KEY, data TEXT NOT NULL, updated_at INTEGER NOT NULL)'),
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

async function readRows(env, table) {
  const rows = await env.DB.prepare('SELECT data FROM ' + table).all();
  return rows.results.map(r => { try { return JSON.parse(r.data); } catch (e) { return null; } }).filter(Boolean);
}
async function getDb(env) {
  const books = await readRows(env, 'books');
  const videos = await readRows(env, 'videos');
  let settings = {};
  try { settings = JSON.parse((await kvGet(env.DB, 'settings')) || '{}'); } catch (e) {}
  return json({ rev: Number(await kvGet(env.DB, 'rev')) || 0, books, videos, settings });
}

// 표(books/videos) 내용을 받은 목록과 똑같이 맞추는 문장들을 만든다 (table은 코드 안의 고정 이름만 사용)
async function diffRows(env, table, items, stmts, now) {
  const existing = new Map((await env.DB.prepare('SELECT id, data FROM ' + table).all()).results.map(r => [r.id, r.data]));
  const keep = new Set();
  for (const b of items) {
    if (!b || !b.id) continue;
    keep.add(b.id);
    const data = JSON.stringify(b);
    if (existing.get(b.id) !== data) stmts.push(env.DB.prepare('INSERT INTO ' + table + ' (id, data, updated_at) VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at').bind(b.id, data, now));
  }
  for (const id of existing.keys()) if (!keep.has(id)) stmts.push(env.DB.prepare('DELETE FROM ' + table + ' WHERE id = ?').bind(id));
}

async function putDb(req, env) {
  let body;
  try { body = await req.json(); } catch (e) { return json({ error: 'bad json' }, 400); }
  if (!body || !Array.isArray(body.books)) return json({ error: 'books 필요' }, 400);
  const baseRev = Number(body.rev) || 0;
  // 낙관적 잠금: 다른 기기가 먼저 저장했으면 거절
  const cas = await env.DB.prepare("UPDATE kv SET v = CAST(CAST(v AS INTEGER) + 1 AS TEXT) WHERE k = 'rev' AND CAST(v AS INTEGER) = ?").bind(baseRev).run();
  if (!cas.meta.changes) return json({ error: 'conflict', rev: Number(await kvGet(env.DB, 'rev')) || 0 }, 409);

  const now = Date.now(); const stmts = [];
  await diffRows(env, 'books', body.books, stmts, now);
  // 옛 버전 앱은 videos를 보내지 않으므로, 없을 때는 영상 기록을 건드리지 않는다
  if (Array.isArray(body.videos)) await diffRows(env, 'videos', body.videos, stmts, now);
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


// 영화·드라마·애니 검색: TMDB 프록시 (Secret: TMDB_API_KEY — v3 키 또는 v4 읽기 토큰 모두 가능)
const TMDB_IMG = 'https://image.tmdb.org/t/p/w342';
async function tmdbGet(env, path, params) {
  const key = String(env.TMDB_API_KEY || '').trim();
  const u = new URL('https://api.themoviedb.org/3' + path);
  for (const [k, v] of Object.entries(params || {})) u.searchParams.set(k, v);
  const headers = { accept: 'application/json' };
  if (key.length > 40) headers.authorization = 'Bearer ' + key; else u.searchParams.set('api_key', key);
  const r = await fetch(u.toString(), { headers });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.status_message || ('TMDB 오류 (' + r.status + ')'));
  return d;
}
// 애니메이션 장르(16)이면서 일본·중국·한국 작품이면 '애니', 아니면 영화/드라마
function guessKind(mtype, genreIds, lang) {
  if ((genreIds || []).includes(16) && ['ja', 'zh', 'cn', 'ko'].includes(lang)) return 'anime';
  return mtype === 'movie' ? 'movie' : 'drama';
}
const yearOf = x => String(x || '').slice(0, 4);
const uniq = a => [...new Set(a.filter(Boolean))];
async function tmdbSearch(url, env) {
  const q = (url.searchParams.get('query') || '').trim();
  if (!q) return json({ error: 'query 필요' }, 400);
  const page = Math.min(20, Math.max(1, Number(url.searchParams.get('page')) || 1));
  const d = await tmdbGet(env, '/search/multi', { query: q, language: 'ko-KR', include_adult: 'false', page: String(page) });
  const results = (d.results || []).filter(x => x.media_type === 'movie' || x.media_type === 'tv').map(x => ({
    gid: 'tmdb:' + x.media_type + ':' + x.id, tmdbId: String(x.id), mtype: x.media_type,
    title: x.title || x.name || '', originalTitle: x.original_title || x.original_name || '',
    year: yearOf(x.release_date || x.first_air_date), cover: x.poster_path ? TMDB_IMG + x.poster_path : '',
    description: x.overview || '', lang: x.original_language || '', countryCodes: x.origin_country || [],
    kind: guessKind(x.media_type, x.genre_ids, x.original_language),
  }));
  return json({ page: d.page || page, pages: d.total_pages || 0, results });
}
async function tmdbDetail(url, env) {
  const type = url.searchParams.get('type');
  const id = String(url.searchParams.get('id') || '').replace(/\D/g, '');
  if (!['movie', 'tv'].includes(type) || !id) return json({ error: 'type, id 필요' }, 400);
  const d = await tmdbGet(env, '/' + type + '/' + id, { language: 'ko-KR', append_to_response: 'credits' });
  const crew = (d.credits && d.credits.crew) || [], cast = (d.credits && d.credits.cast) || [];
  const WJOBS = ['Screenplay', 'Writer', 'Story', 'Teleplay', 'Novel', 'Author', 'Original Story'];
  const directors = uniq(crew.filter(c => c.job === 'Director').map(c => c.name)).slice(0, 6);
  // 드라마는 회차마다 작가가 달라서, 제작·원작(created_by)을 먼저 넣는다
  const writers = uniq((type === 'tv' ? (d.created_by || []).map(c => c.name) : []).concat(crew.filter(c => WJOBS.includes(c.job)).map(c => c.name))).slice(0, 6);
  const countryCodes = uniq(type === 'movie' ? (d.production_countries || []).map(c => c.iso_3166_1) : (d.origin_country || []))
    .slice(0, 4);
  return json({
    tmdbId: String(d.id), mtype: type, title: d.title || d.name || '', originalTitle: d.original_title || d.original_name || '',
    year: yearOf(d.release_date || d.first_air_date), cover: d.poster_path ? TMDB_IMG + d.poster_path : '',
    description: d.overview || '', genres: (d.genres || []).map(g => g.name), countryCodes,
    directors, writers, cast: uniq(cast.map(c => c.name)).slice(0, 15), lang: d.original_language || '',
    kind: guessKind(type, (d.genres || []).map(g => g.id), d.original_language),
  });
}
async function tmdb(url, env) {
  if (!env.TMDB_API_KEY) return json({ error: 'TMDB_API_KEY가 설정되지 않았어요' }, 500);
  try {
    return url.searchParams.get('mode') === 'detail' ? await tmdbDetail(url, env) : await tmdbSearch(url, env);
  } catch (e) { return json({ error: String(e && e.message || e) }, 502); }
}


// 구글 시트에서 '보고 싶은 영상' 목록 읽기 (서비스 계정, 읽기 전용)
// 필요한 설정: Secret GOOGLE_SA_JSON(서비스 계정 키 JSON 전체), 변수 VIDEO_SHEET_ID, (선택) VIDEO_SHEET_TAB
let gToken = null;
const b64uStr = str => b64url(enc.encode(str));
function pemToBuf(pem) {
  const bin = atob(pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''));
  const u = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
  return u.buffer;
}
async function googleToken(env) {
  const now = Math.floor(Date.now() / 1000);
  if (gToken && gToken.exp > now + 60) return gToken.t;
  let sa;
  try { sa = JSON.parse(env.GOOGLE_SA_JSON); } catch (e) { throw new Error('GOOGLE_SA_JSON 형식이 올바르지 않아요'); }
  if (!sa.client_email || !sa.private_key) throw new Error('GOOGLE_SA_JSON에 client_email, private_key가 없어요');
  const head = b64uStr(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const claim = b64uStr(JSON.stringify({ iss: sa.client_email, scope: 'https://www.googleapis.com/auth/spreadsheets.readonly', aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600 }));
  const key = await crypto.subtle.importKey('pkcs8', pemToBuf(sa.private_key), { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
  const sig = b64url(new Uint8Array(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, enc.encode(head + '.' + claim))));
  const r = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: 'grant_type=' + encodeURIComponent('urn:ietf:params:oauth:grant-type:jwt-bearer') + '&assertion=' + head + '.' + claim + '.' + sig,
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error('구글 인증 실패: ' + (d.error_description || d.error || r.status));
  gToken = { t: d.access_token, exp: now + (d.expires_in || 3600) };
  return gToken.t;
}
const normH = h => String(h || '').toLowerCase().replace(/[\s_·\-]/g, '');
const SHEET_COLS = {
  kind: ['종류', 'kind', 'type', '구분'], title: ['제목', 'title', '작품명'], originalTitle: ['원제', 'originaltitle', '원어제목'],
  year: ['연도', 'year', '개봉연도', '방영연도'], countries: ['나라', '국가', 'country', 'countries'],
  directors: ['감독', 'director', 'directors'], writers: ['각본', '각본제작원작', '작가', 'writer', 'writers'],
  cast: ['출연', '배우', '출연진', 'cast'], description: ['줄거리', '소개', 'description', 'overview'],
  platform: ['시청플랫폼', '플랫폼', '시청처', 'platform'],
};
function sheetKind(v) {
  const k = normH(v);
  if (['영화', 'movie', 'film'].includes(k)) return 'movie';
  if (['드라마', 'tv', 'series', 'show', '시리즈'].includes(k)) return 'drama';
  if (['애니', '애니메이션', 'anime', 'animation'].includes(k)) return 'anime';
  return '';
}
const splitCell = t => String(t || '').split(/[,，、]/).map(x => x.trim()).filter(Boolean);
function mapSheetRows(values) {
  if (!values || values.length < 2) return [];
  const head = values[0].map(normH);
  const idx = {};
  for (const [f, names] of Object.entries(SHEET_COLS)) idx[f] = head.findIndex(h => names.includes(h));
  const cell = (row, f) => (idx[f] >= 0 ? String(row[idx[f]] == null ? '' : row[idx[f]]).trim() : '');
  const items = [];
  for (const row of values.slice(1)) {
    const title = cell(row, 'title');
    if (!title) continue;
    const y = cell(row, 'year').match(/\d{4}/);
    items.push({
      title, originalTitle: cell(row, 'originalTitle'), kind: sheetKind(cell(row, 'kind')), year: y ? y[0] : '',
      countries: splitCell(cell(row, 'countries')), directors: splitCell(cell(row, 'directors')), writers: splitCell(cell(row, 'writers')),
      cast: splitCell(cell(row, 'cast')), description: cell(row, 'description'), platform: cell(row, 'platform'),
    });
  }
  return items;
}
async function sheetList(env) {
  if (!env.GOOGLE_SA_JSON || !env.VIDEO_SHEET_ID) return json({ error: '구글 시트 설정(GOOGLE_SA_JSON, VIDEO_SHEET_ID)이 아직 없어요' }, 500);
  try {
    const tok = await googleToken(env);
    const tab = env.VIDEO_SHEET_TAB || '보고 싶은 영상';
    const r = await fetch('https://sheets.googleapis.com/v4/spreadsheets/' + encodeURIComponent(env.VIDEO_SHEET_ID) + '/values/' + encodeURIComponent("'" + tab.replace(/'/g, "''") + "'!A:Z"),
      { headers: { authorization: 'Bearer ' + tok } });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) {
      const m = (d.error && d.error.message) || ('HTTP ' + r.status);
      throw new Error(r.status === 403 || r.status === 404 ? '시트를 읽을 수 없어요. 서비스 계정 이메일을 시트에 공유했는지, 탭 이름이 맞는지 확인해 주세요 (' + m + ')' : m);
    }
    return json({ items: mapSheetRows(d.values) });
  } catch (e) { return json({ error: String(e && e.message || e) }, 502); }
}


// 전자도서관 소장·대출 현황 조회 (교보 전자도서관 플랫폼 공통 검색 주소)
const LIBS = {
  ddm: { name: '동대문구립', base: 'https://e-book.l4d.or.kr' },
  paju: { name: '파주시', base: 'https://lib2.paju.go.kr' },
  seongnam: { name: '성남시', base: 'https://vodbook.snlib.go.kr' },
  suwon: { name: '수원시', base: 'https://ebook.suwonlib.go.kr' },
  gg: { name: '경기도서관', base: 'https://ebookdrm.library.kr' },
  // 자동 접속을 막은 사이트(robots)는 조회하지 않고 검색 링크만 제공
  sds: { name: '삼성SDS', base: 'https://sds.dkyobobook.co.kr', path: '', linkOnly: true },
};
const normT = x => String(x || '').toLowerCase().replace(/[\s\-:·,.()\[\]!?'"~]/g, '');
function textOf(html) {
  return html.replace(/<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>/gi, ' ').replace(/[\r\n]+/g, ' ')
    .replace(/<\/?(span|strong|em|b|i|u|mark|font)\b[^>]*>/gi, '').replace(/<[^>]+>/g, '\n')
    .replace(/&nbsp;/g, ' ').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&')
    .replace(/[^\S\n]+/g, ' ').replace(/ ?\n[\s]*/g, '\n').trim();
}
// 한 줄(제목 칸)이 찾는 책 제목과 같은지: 괄호·부제·판 표기만 떼고 비교 (부제·소개글에 말만 들어간 책은 제외)
function sameTitle(line, key) {
  const t = line.replace(/[\(\[（【][^\)\]）】]*[\)\]）】]/g, ' ').replace(/\s+/g, ' ').trim()
    .replace(/\s+(\d+주년\s*)?(기념|개정|증보|특별|리커버|합본|완전|신장|양장|반양장|큰글자|확장)\S*(판|본|에디션)$/, '');
  return normT(t) === key || normT(t.split(/\s*[:：]\s*|\s+[-–—~]\s+/)[0]) === key;
}
// 저자 비교: 묶음(제목·저자·출판사 줄들) 안에 저자 이름이 있는지. 외국인 이름 표기 차이를 고려해 이름 조각(성)만 맞아도 인정
function authorMatch(lines, authors) {
  if (!authors || !authors.length) return true;
  const hay = lines.map(normT).join('|');
  return authors.some(a => {
    const full = normT(a);
    if (full.length >= 2 && hay.includes(full)) return true;
    return String(a).split(/[\s·]+/).map(normT).some(tok => tok.length >= 2 && hay.includes(tok));
  });
}
async function libOne(id, lib, title, authors) {
  const searchUrl = lib.base + (lib.path ?? '/elibrary-front') + '/search/searchList.ink?schClst=all&schDvsn=000&schTxt=' + encodeURIComponent(title);
  const out = { id, name: lib.name, searchUrl };
  if (lib.linkOnly) return { ...out, status: 'link' };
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
      items.push({ match: (() => { const ls = chunk.split('\n'); return ls.some(line => sameTitle(line, key)) && authorMatch(ls, authors); })(), loaned: Number(mm[1]), copies: Number(mm[2]), reserved: Number(mm[3]) });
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
  const authors = (url.searchParams.get('authors') || '').split(',').map(x => x.trim()).filter(Boolean);
  return json({ title, results: await Promise.all(ids.map(id => libOne(id, LIBS[id], title, authors))) });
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
      if (url.pathname === '/api/tmdb' && req.method === 'GET') return await tmdb(url, env);
      if (url.pathname === '/api/sheet' && req.method === 'GET') return await sheetList(env);
      return json({ error: 'not found' }, 404);
    } catch (e) {
      return json({ error: 'server error', detail: String(e && e.message || e) }, 500);
    }
  },
};
