# 내 서재

개인용 독서 앱. Cloudflare Workers(+D1)에서 돌아가요.

- `public/` 앱 화면(PWA)
- `src/worker.js` 로그인, 책 저장(D1), 카카오 검색 프록시
- 필요한 Secrets: `APP_PASSWORD`(로그인 비밀번호), `KAKAO_REST_KEY`
