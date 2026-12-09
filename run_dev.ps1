# VulnWatch 개발/수정용 Hot Reload 실행 스크립트
# app/ 폴더의 코드 변경만 감시하므로 data/vulnwatch.db 쓰기 시 불필요한 재시작이 발생하지 않습니다.
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000 --reload --reload-dir app
