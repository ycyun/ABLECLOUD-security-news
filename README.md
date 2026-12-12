# 🛡️ VulnWatch — 보호나라 · KNVD · KISA 보안 취약점 알림 봇 & 웹 대시보드

한국인터넷진흥원(KISA), 보호나라(KrCERT/CC), 사이버 보안 취약점 정보 포털(KNVD)의 공식 RSS 피드를 실시간 모니터링하고, **Telegram · Discord · Synology Chat** 양방향 봇으로 보안 취약점 알림과 조회 기능을 제공하는 경량 웹 앱입니다.

## 주요 기능
- **공식 RSS 피드 9종 기본 내장 + 사용자 정의 RSS**: 보호나라(`boho.or.kr`), KNVD(`knvd.krcert.or.kr`), KISA(`kisa.or.kr`) 자동 주기 수집 및 중복 제거(최초 동기화 스팸 방지).
- **자동 CVE 분석 · 3중 공식 표 파싱 · 일괄 재조회**:
  - 신규 공지에서 `CVE-YYYY-NNNN` 자동 추출 → **NVD API 2.0 + CVE.org(CNA/ADP) + Red Hat Security Data API + 보호나라 "영향을 받는 제품 및 해결 방안" HTML 표** 자동 수집(+ Ollama AI JSON 구조화 추출 폴백)
  - 웹 대시보드(`/cve`, `/cve/CVE-YYYY-NNNN` 딥링크), 관리자 메뉴(전체/기간/선택 CVE 일괄 재조회·요약 새로고침), 봇(`/cve`) 모두 지원
- **`rpm -qa` 및 비-RPM 기술스택(`spring-boot-4.1.1` 등) 기반 자산 태그 영향 분석**:
  - 서버/VM 태그별 `rpm -qa` 및 비-RPM(`spring-boot-4.1.1`, `django==5.1.2`, `next@15.1.0`) 목록 등록·미리보기·내보내기(TXT/CSV/JSON)·전체 JSON 가져오기
  - 다중 브랜치 버전 범위 정밀 비교(패치 완료 브랜치/git 커밋 해시 자동 제외) 및 자산 그룹별 업데이트 권고 표기
  - 영향 받는 CVE 필터링(`/cve?asset=gpu1`), 태그별 채널 필터링, `/asset <태그>` 봇 조회 지원
- **3개 메신저 양방향 봇 지원**:
  - **Telegram**: Bot API 푸시 + Long-Polling 양방향 명령어 (`/latest`, `/urgent`, `/search`, `/cve`, `/asset`, `/status`, `/help`)
  - **Discord**: Webhook Embed 푸시 + 선택적 Discord Bot 양방향 명령어 (`!latest`, `!cve`, `!asset` 등)
  - **Synology Chat**: Incoming Webhook 푸시(자체 서명 SSL 무시 지원) + Outgoing Webhook 양방향 명령어 (`!latest`, `!urgent`, `!search`, `!cve`, `!asset`, `!status`, `!help`, 콜백 `/api/webhooks/synology`)
- **통합 로그 센터 (`/logs`)**: 알림 발송 이력, RSS 동기화·수집 로그, 로그인·인증 로그, 감사(Audit) 로그, 봇 명령어·웹훅 수신 로그 조회·필터·검색·페이지네이션 및 CSV/JSON 내보내기.
- **멀티 프로바이더 AI 요약 & 우선순위 자동 페일오버**: OpenAI API, Google AI(Gemini), OpenAI Compatible(`mlx-serve`, vLLM, OpenRouter, Groq, DeepSeek, LM Studio 등), 로컬 Ollama 프로필을 복수 등록·우선순위 지정 가능(429/장애 시 60초 자동 쿨다운 후 다음 순위로 즉시 페일오버, 전체 실패 시 구조화 요약 자동 폴백).
- **봇 메시지 템플릿 · 보안 피드 직행 딥링크 · 채널별 명령어 권한 · 통합 브랜딩**: 변수 치환형 전역/채널별 메시지 템플릿과 실시간 미리보기, `/?article={ID}` 보안 피드 직행 링크, 채널별 봇 화이트리스트 ON/OFF 및 사용자 승인, 서비스 이름·로고·봇 표시명 커스터마이징 지원.
- **계층형 관리자 메뉴 (`/admin/*`) & DB 백업·복원**: scrypt 비밀번호 해싱 + HMAC 서명 `HttpOnly` 세션 쿠키, SQLite WAL-안전 `.db` 백업 내보내기 및 무결성 검증 복원.

---

## 빠른 시작 (로컬 실행 - Windows PowerShell)

```powershell
# 1. 가상환경 활성화 및 의존성 설치 (최초 1회)
.\.venv\Scripts\pip install -r requirements.txt

# 2. 서버 실행 (일반 모드)
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000

# 2-1. Hot Reload 모드 (코드 수정 시 자동 재적용 — 추천)
.\run_dev.ps1
# 또는 직접 실행:
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000 --reload --reload-dir app
```
> ※ `--reload-dir app` 옵션을 붙여야 SQLite DB(`data/vulnwatch.db`)가 변경될 때 불필요한 재시작이 발생하지 않습니다. HTML/CSS/JS 정적 파일은 브라우저 새로고침만으로 즉시 반영됩니다.

브라우저에서 `http://127.0.0.1:8000`에 접속하여 최초 관리자 계정을 생성한 뒤 바로 사용할 수 있습니다.

---

## 서버 배포 · GHCR 이미지 · Dockge UI 관리

### 방법 A: 미리 빌드된 GHCR 이미지로 운영 배포 (추천)
`main` 브랜치에 푸시하면 GitHub Actions(`.github/workflows/docker-publish.yml`)가 `pytest` 통과 후 멀티아키텍처(`linux/amd64`, `linux/arm64`) 이미지를 **`ghcr.io/ycyun/ablecloud-security-news:latest`**로 자동 빌드·발행합니다.

> 💡 **최초 1회 확인**: 첫 빌드 후 GitHub 패키지 설정(`Packages > ablecloud-security-news > Package settings > Change visibility`)에서 `Public`으로 열어 두면 서버에서 별도 로그인 없이 `docker compose pull`이 가능합니다.

```bash
# 소스 클론 없이 docker-compose.prod.yml만으로 실행 가능
docker compose -f docker-compose.prod.yml pull
docker compose -f docker-compose.prod.yml up -d
```

### 방법 B: Dockge Web UI로 Compose 관리
1. 서버에 Dockge 설치 (`deploy/dockge-compose.yml` 참고):
   ```bash
   sudo mkdir -p /opt/stacks /opt/dockge
   cp deploy/dockge-compose.yml /opt/dockge/compose.yaml
   cd /opt/dockge && docker compose up -d
   ```
2. `http://<서버IP>:5001` 접속 → **+ Compose** 클릭 → 스택명 `vulnwatch` 입력 → `docker-compose.prod.yml` 내용 붙여넣기 → **Deploy**.
3. 이후 새 코드가 푸시되면 Dockge 화면에서 **Update** 버튼 한 번으로 최신 GHCR 이미지를 받아 자동 재배포됩니다.

### 방법 C: 로컬 소스에서 직접 빌드 (Synology NAS / 개발용)

```bash
cp .env.example .env
# 운영 모드 (로컬 빌드)
docker compose up -d --build

# Hot Reload 개발 모드 (이미지 재빌드 없이 ./app 수정 즉시 반영)
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d
```
- `./data` 폴더에 SQLite DB(`vulnwatch.db`)와 세션 키가 영구 보관됩니다.
- Synology Container Manager에서는 프로젝트 생성 후 `docker-compose.yml`(또는 `docker-compose.prod.yml`)을 지정하면 됩니다.

---

## 메신저 봇 연동 가이드

### 1. Telegram
1. 텔레그램에서 `@BotFather`에게 `/newbot`으로 봇을 생성하고 **Bot Token** 발급.
2. 봇에게 메시지를 보낸 뒤 `https://api.telegram.org/bot<TOKEN>/getUpdates`에서 **Chat ID** 확인(그룹/채널은 `-100...`).
3. 웹 UI **봇 채널 설정 > + 알림 채널 추가 > Telegram**에 입력 후 **테스트 발송**.

### 2. Discord
1. 디스코드 채널 설정 > **연동 > 웹후크 > 새 웹후크**에서 **Webhook URL** 복사.
2. (양방향 명령어 `!latest`, `!cve` 사용 시) Discord Developer Portal에서 봇 생성 후 **Message Content Intent**를 켜고 **Bot Token** 입력.

### 3. Synology Chat
1. Synology Chat 우측 상단 프로필 > **통합 > 수신 웹후크(Incoming Webhook)** 생성 후 URL 복사.
2. (양방향 명령어 `!latest`, `!cve`, `!asset` 사용 시) **발신 웹후크(Outgoing Webhook)** 생성 → 트리거 단어를 `!` (또는 `!latest`, `!cve`, `!asset` 등)로 지정 → 발신 URL에 `http://<서버IP>:8000/api/webhooks/synology` 입력 → 발급된 **토큰**을 웹 UI Synology 채널의 *Outgoing Webhook 검증 토큰*에 저장. (Synology Chat에서는 `/`가 기본 슬래시 명령어로 예약되어 있어 `!` 접두사를 사용합니다.)

---

## 외부 접속 · 터널링 가이드 (Tailscale / Cloudflare Tunnel)

공유기 포트포워딩 없이 외부에서 안전하게 HTTPS로 웹 대시보드에 접속하거나, 원격 Synology NAS에서 **Outgoing Webhook(`/api/webhooks/synology`)**을 호출하려면 **Tailscale** 또는 **Cloudflare Tunnel**을 사용할 수 있습니다.

> ⚠️ **보안 권장**: 터널을 통해 외부에 노출할 때는 반드시 웹 대시보드 로그인 인증(`AUTH_ENABLED=true`)을 켜고 강력한 관리자 비밀번호를 설정하세요. (참고: Telegram Long-Polling과 Discord 봇은 아웃바운드 연결만 사용하므로 터널 없이도 동작합니다.)

### 방법 1: Tailscale (사설 VPN · 가장 간편하고 안전)

#### A. Tailscale Serve — 내 Tailnet 기기에서만 HTTPS 접속 (추천)
같은 Tailscale 계정(Tailnet)에 연결된 PC·스마트폰·Synology NAS에서만 접근 가능하며, 외부 인터넷에는 전혀 노출되지 않습니다.

```powershell
# 1. VulnWatch 실행 (로컬 바인딩 유지 가능)
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000

# 2. Tailscale Serve로 HTTPS 프록시 연결 (최초 1회 Admin Console에서 HTTPS 활성화 필요)
tailscale serve --bg http://127.0.0.1:8000

# 상태 확인 / 해제
tailscale serve status
tailscale serve --https=443 off
```
- 접속 주소: `https://<기기이름>.<tailnet명>.ts.net`
- **Synology NAS도 같은 Tailnet에 연결되어 있다면** Outgoing Webhook 발신 URL에 `https://<기기이름>.<tailnet명>.ts.net/api/webhooks/synology`를 바로 사용할 수 있습니다.

#### B. Tailscale Funnel — 공용 HTTPS URL로 공개 (외부 Webhook 수신 필요 시)
Synology NAS가 Tailnet 밖에 있거나 외부에서 접근 가능한 공용 HTTPS URL이 필요할 때 사용합니다.
1. [Tailscale Admin Console](https://login.tailscale.com/admin/dns)에서 **MagicDNS** 및 **HTTPS Certificates**를 활성화하고, Access Controls(ACL)에 Funnel 권한을 허용합니다.
2. 터널 실행:
```powershell
tailscale funnel --bg 8000

# 상태 확인 / 해제
tailscale funnel status
tailscale funnel --https=443 off
```
- 발급된 `https://<기기이름>.<tailnet명>.ts.net/api/webhooks/synology` 주소를 Synology Chat Outgoing Webhook에 등록합니다.

---

### 방법 2: Cloudflare Tunnel (`cloudflared`)

보유 중인 도메인(예: `vulnwatch.example.com`)으로 상시 HTTPS 터널을 연결하거나, 도메인 없이 임시 테스트 터널을 열 수 있습니다.

#### A. 빠른 임시 테스트 (Quick Tunnel — 도메인·계정 불필요)
```powershell
# Windows 설치 (최초 1회)
winget install --id Cloudflare.cloudflared -e

# 임시 HTTPS 터널 시작 (*.trycloudflare.com 주소 자동 발급)
cloudflared tunnel --url http://127.0.0.1:8000
```
> ※ Quick Tunnel 주소는 재실행할 때마다 변경되므로 테스트 용도로만 사용하세요.

#### B. 상시 운영용 Named Tunnel (Zero Trust 대시보드 — 추천)
1. [Cloudflare Zero Trust](https://one.dash.cloudflare.com/) > **Networks > Tunnels > Create a tunnel** 선택 후 **Cloudflared** 타입으로 터널 생성.
2. **Public Hostname** 추가:
   - **Subdomain / Domain**: 예) `vulnwatch.yourdomain.com`
   - **Service Type**: `HTTP`
   - **URL**: 로컬 실행 시 `127.0.0.1:8000` / Docker Compose 연동 시 `vulnwatch:8000`
3. 발급된 토큰으로 실행:
   - **Windows 로컬 실행**:
     ```powershell
     cloudflared tunnel run --token <CLOUDFLARE_TUNNEL_TOKEN>
     ```
   - **Docker Compose 사이드카 연동 (`docker-compose.yml`에 추가)**:
     ```yaml
       cloudflared:
         image: cloudflare/cloudflared:latest
         container_name: vulnwatch-tunnel
         restart: unless-stopped
         command: tunnel --no-autoupdate run
         environment:
           - TUNNEL_TOKEN=${CLOUDFLARE_TUNNEL_TOKEN}
         depends_on:
           - vulnwatch
     ```
4. **Cloudflare Access(Zero Trust 로그인) 추가 보호 시 주의**:
   - 대시보드 전체(`/`)에 Cloudflare Access 정책을 걸어 이중 보안을 구성할 수 있습니다.
   - 단, Synology Chat Outgoing Webhook을 함께 사용한다면 `/api/webhooks/synology` 경로는 Cloudflare Access에서 **Bypass** 정책으로 예외 처리해야 Synology NAS의 요청이 차단되지 않습니다. (해당 엔드포인트는 앱 내부에서 `outgoing_token`으로 자체 검증합니다.)

---

## 테스트 실행

```powershell
.\.venv\Scripts\pytest -v
```
