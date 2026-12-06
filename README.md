# 내 서재 · 내 TV

개인용 기록 앱 (책 + 영화·드라마·애니). Cloudflare Workers(+D1)에서 돌아가요.

- `public/` 앱 화면(PWA). 왼쪽 위 ☰ 메뉴에서 `내 서재` / `내 TV` 전환
- `src/worker.js` 로그인, 책·영상 저장(D1), 카카오 책 검색·TMDB 영상 검색 프록시
- 필요한 Secrets: `APP_PASSWORD`(로그인 비밀번호), `KAKAO_REST_KEY`, `TMDB_API_KEY`(영상 검색용, v3 키 또는 v4 읽기 토큰)
- D1 테이블(`books`, `videos`)은 첫 요청 때 자동으로 만들어져요

## 구글 시트로 '보고 싶은 영상' 받기

시트(탭 이름 `보고 싶은 영상`)의 열: `종류, 제목, 원제, 연도, 나라, 감독, 각본, 출연, 줄거리, 시청 플랫폼` (제목만 있어도 됨).
내 TV → `보고 싶은` 칩 → `구글 시트에서 가져오기`를 누르면 새 줄만 들어와요. 이미 가져온 작품은 건너뛰고, TMDB 키가 있으면 빈 칸은 자동으로 채워요.

설정 (비공개 시트 + 서비스 계정, 읽기 전용):
1. Google Cloud 프로젝트에서 Google Sheets API 사용 설정 → 서비스 계정 만들기 → 키(JSON) 만들기
2. 시트의 공유에 서비스 계정 이메일(`…@….iam.gserviceaccount.com`)을 `뷰어`로 추가
3. Cloudflare 워커 Secret `GOOGLE_SA_JSON`에 키 JSON 파일 내용 전체를 넣기
4. 시트 ID와 탭 이름은 `wrangler.jsonc`의 `vars`(`VIDEO_SHEET_ID`, `VIDEO_SHEET_TAB`)
