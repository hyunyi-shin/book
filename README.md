# 내 서재 · 내 TV

개인용 기록 앱 (책 + 영화·드라마·애니). Cloudflare Workers(+D1)에서 돌아가요.

- `public/` 앱 화면(PWA). 왼쪽 위 ☰ 메뉴에서 `내 서재` / `내 TV` 전환
- `src/worker.js` 로그인, 책·영상 저장(D1), 카카오 책 검색·TMDB 영상 검색 프록시
- 필요한 Secrets: `APP_PASSWORD`(로그인 비밀번호), `KAKAO_REST_KEY`, `TMDB_API_KEY`(영상 검색용, v3 키 또는 v4 읽기 토큰)
- D1 테이블(`books`, `videos`)은 첫 요청 때 자동으로 만들어져요
