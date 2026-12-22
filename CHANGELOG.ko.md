# 변경 이력

[English](CHANGELOG.md) · **한국어**

한국어 변경 이력은 3.20.1부터 시작합니다. 그 이전 버전은
[CHANGELOG.md](CHANGELOG.md)에 영어로만 남아 있고, 소급해서 번역하지
않았습니다. 없는 기록을 지어내는 것보다 어디서부터 있는지 밝히는 편이
낫기 때문입니다.

## [4.0.0](https://github.com/seolcu/hostveil/compare/v3.41.1...v4.0.0) (2026-12-22)

### 호환되지 않는 변경

* **addon:** `hostveil triage`를 별도 저장소의 애드온
  [hostveil-triage](https://github.com/seolcu/hostveil-triage)로 옮겼습니다.
  `hostveil addon install triage`로 설치하면 명령과 옵션은 그대로 쓸 수
  있습니다. 포렌식 준비도 영역(`--with forensic`)은 계속 Hostveil에 들어
  있습니다 ([#943](https://github.com/seolcu/hostveil/pull/943)).
* **notify:** 점수를 매길 수 있는 영역이 없으면 webhook JSON에 `"score": null`을
  보냅니다. 이전에는 `0`을 보냈습니다
  ([#949](https://github.com/seolcu/hostveil/pull/949)).

### 새 기능

* **addon:** `hostveil addon list`, `install`, `remove` 명령을 추가했습니다.
  내려받은 파일은 Hostveil을 업데이트할 때와 같은 방법으로 검증하고,
  `hostveil update`를 실행하면 설치한 애드온도 업데이트합니다
  ([#943](https://github.com/seolcu/hostveil/pull/943)).

### 버그 수정

* **ui:** TUI에서 미리보기가 열리기 전에 커서를 움직이면 미리보기와 다른 항목에
  수정이 적용될 수 있던 문제를 고쳤습니다
  ([#948](https://github.com/seolcu/hostveil/pull/948)).
* **ui:** 영역을 일부만 점검했을 때 확인하지 못한 항목을 해결된 것으로 알리지
  않습니다 ([#948](https://github.com/seolcu/hostveil/pull/948)).
* **fix:** Compose 서비스의 `/` 마운트를 읽기 전용으로 바꿀 때 다른 마운트를
  고쳐 `/`에 계속 쓸 수 있던 문제를 고쳤습니다
  ([#949](https://github.com/seolcu/hostveil/pull/949)).
* **core:** 서비스를 재시작하는 동안 수정을 중단하면 서비스가 멈춘 채로 남을 수
  있던 문제를 고쳤습니다 ([#949](https://github.com/seolcu/hostveil/pull/949)).
* **notify:** webhook 전송이 실패하면 오류 메시지에 토큰이 든 URL 전체가
  나왔습니다. 이제 호스트 이름만 나옵니다. 로그에 이런 오류가 남아 있다면
  토큰을 다시 발급하십시오 ([#949](https://github.com/seolcu/hostveil/pull/949)).
* **check:** 뒤에 주석이 붙은 `PermitRootLogin yes`와 `-Htcp://0.0.0.0:2375`로 연
  Docker API를 찾아냅니다 ([#950](https://github.com/seolcu/hostveil/pull/950)).
* **check:** 방화벽 수정이 SSH 포트 포워딩이나 X11이 쓰는 포트를 열지 않습니다
  ([#950](https://github.com/seolcu/hostveil/pull/950)).
* **check:** 읽지 못한 파일과 디렉터리를 알려 주고, 해당 영역을 일부만 점검한
  것으로 표시합니다. 그래서 root 권한 없이 스캔하면 이렇게 표시되는 영역이
  늘어날 수 있습니다 ([#950](https://github.com/seolcu/hostveil/pull/950)).
* **fix:** `agent.exec-unrestricted`의 두 번째 수정이 OpenClaw가 지원하지 않는
  값을 쓰던 문제를 고쳤습니다. 이 수정을 적용했다면
  `~/.openclaw/openclaw.json`의 `tools.exec.security`가 `ask`로 되어 있으니
  `allowlist`나 `deny`로 바꾸십시오 ([#958](https://github.com/seolcu/hostveil/pull/958)).
* **check:** OpenClaw의 새 설정인 `tools.exec.mode`도 점검합니다
  ([#958](https://github.com/seolcu/hostveil/pull/958)).
* **selfupdate:** README에 있던 `go install` 명령이 v1.3.0을 설치하고, 그렇게
  설치한 Hostveil은 `hostveil update`를 실행해도 v1.3.0으로 돌아가던 문제를
  고쳤습니다. 이제 둘 다 main 브랜치를 씁니다. 이 방법으로 설치했다면 다시
  설치하십시오 ([#959](https://github.com/seolcu/hostveil/pull/959)).
* **ui:** 롤백할 수 없는 수정을 적용한 뒤 롤백 명령을 안내하지 않습니다
  ([#955](https://github.com/seolcu/hostveil/pull/955)).
* **ui:** 인터페이스 문구, 발견 항목 설명, 웹사이트, 문서를 짧고 쉬운 영어와
  한국어로 다시 쓰고, 프로그램의 동작과 다르던 설명을 바로잡았습니다
  ([#951](https://github.com/seolcu/hostveil/pull/951),
  [#952](https://github.com/seolcu/hostveil/pull/952),
  [#953](https://github.com/seolcu/hostveil/pull/953),
  [#958](https://github.com/seolcu/hostveil/pull/958)).

## [3.41.1](https://github.com/seolcu/hostveil/compare/v3.41.0...v3.41.1) (2026-12-20)

### 버그 수정

* **triage:** `triage verify`가 RFC 3161 타임스탬프의 서명자를 확인합니다.
  v3.41.0은 토큰 안의 해시만 비교했기 때문에 누구나 손으로 만든 토큰도
  검증을 통과했습니다. 이제 타임스탬프 기관의 서명, 인증서 체인, 요청의
  nonce를 확인하며 `--tsa-ca`로 기관의 루트 인증서를 지정합니다. v3.41.0으로
  타임스탬프를 받은 수집 결과물은 이 버전으로 다시 검증하십시오.
* **triage:** 다른 컴퓨터에서 서명과 타임스탬프를 붙이는 `triage seal`을
  추가했습니다. 서명 키를 수집 대상 호스트에 둘 필요가 없습니다.
* **triage:** v3.41.0의 `triage.process.hidden-pid`는 동작한 적이 없습니다. 프로세스의 나이를 `/proc`을
  읽을 때마다 바뀌는 시각으로 계산해서 모두 방금 생긴 프로세스로 보고
  제외하던 문제를 고쳤습니다.
* **triage:** Docker 컨테이너 안의 프로세스를 수집합니다. v3.41.0의
  `docker top` 형식은 Podman에서만 동작하고 Docker에서는 실패했습니다.
* **triage:** 컨테이너의 `/tmp`에 생기는 PHP 세션 파일 같은 임시 파일을 더는
  침해로 판정하지 않습니다.
* **triage:** `triage.web.bulk-export`가 모든 주소를 지표 하나로 보고하고,
  최근 변경 파일 목록을 10개에서 200개까지 보여 줍니다.
* **triage:** CASE/UCO 내보내기가 CASE 1.3 검증기를 통과합니다.

## [3.41.0](https://github.com/seolcu/hostveil/compare/v3.40.0...v3.41.0) (2026-12-20)

### 새 기능

* **forensic:** 포렌식 준비도 점검을 8개에서 10개 항목으로 늘려 주요 계정·SSH
  파일 감시(`forensic.audit-identity-unaudited`, 가역 Review 수정)와 Docker 로그
  드라이버 비활성화 점검(`forensic.docker-log-disabled`)을 추가했습니다.
  `hostveil triage`에 컨테이너 수집(`ps`·`inspect`·`diff`·`top`·`logs`),
  Caddy·Traefik JSON 로그 분석, 오프라인 기준선 비교(`hostveil triage diff`),
  `--json` 출력을 더했습니다
  ([#932](https://github.com/seolcu/hostveil/pull/932)).
* **triage:** 모든 triage 지표를 MITRE ATT&CK for Linux 및 Containers 기법 ID에
  매핑하고, 출발지 IP·호스트 계정·컨테이너 이름 단위의 교차 증거 공격 사슬
  상관분석을 추가했습니다
  ([#933](https://github.com/seolcu/hostveil/pull/933)).
* **triage:** Ed25519 분리 서명 및 검증(`triage keygen`, `--sign-key`,
  `verify --pub-key`), CASE/UCO 1.3 JSON-LD 내보내기(`triage export --format
  case-uco`), 삭제·`memfd:` 실행 파일의 실시간 SHA-256 보존, `/sys/module`과
  `lsmod` 교차 관점 은닉 커널 모듈 탐지, `bpftool` 기반 eBPF 후킹 프로그램
  목록화를 추가했습니다
  ([#934](https://github.com/seolcu/hostveil/pull/934)).
* **triage:** RFC 3161 신뢰 시점 확인(`--tsa <url>`, `manifest.tsr`,
  `triage verify` 자동 검증 및 호스트 시계 오차 보고)과 유저랜드 루트킷 교차
  관점 탐지(`triage.process.hidden-pid`, `triage.process.ld-preload-env`)를
  추가했습니다
  ([#936](https://github.com/seolcu/hostveil/pull/936)).

## [3.40.0](https://github.com/seolcu/hostveil/compare/v3.39.3...v3.40.0) (2026-12-05)

### 새 기능

* **check:** Tailscale, WireGuard, NetBird, ZeroTier 같은 VPN 오버레이
  인터페이스를 인식해 VPN 주소에만 묶인 소켓의 오탐을 없애고, Cloudflare
  Tunnel 설정을 읽어 Access 인증 없이 공개된 데이터스토어나 관리 패널을
  잡아냅니다(`ports.tunnel-exposed`) ([#924](https://github.com/seolcu/hostveil/pull/924)).
* **check:** Ollama, n8n, Coolify, Dokploy, Komodo, Nginx Proxy Manager,
  Dockge, Arcane, Dockhand를 노출된 관리 패널 점검에 추가하고, 읽기 전용
  `docker-socket-proxy`를 허용하며, fail2ban과 동등하게 CrowdSec을 인식하되
  활성 바운서가 없으면 알립니다(`proxy.crowdsec-no-bouncer`)
  ([#925](https://github.com/seolcu/hostveil/pull/925)).
* **check:** Docker가 없는 호스트를 포함해 Podman Quadlet(`.container`) 유닛
  감사를 추가하고, `firewall.docker-bypass` 탐지와 `DOCKER-USER` direct 규칙
  수정을 `firewalld`까지 넓혔습니다
  ([#926](https://github.com/seolcu/hostveil/pull/926)).
* **cmd:** `/etc/pve/lxc/` 아래 Proxmox LXC 게스트의 특권 모드와 격리 해제
  설정을 점검하고(`proxmox.lxc-privileged`, `proxmox.lxc-weak-isolation`),
  SSH로 원격 호스트를 스캔하는 `hostveil scan --ssh <target>`을 추가했습니다
  ([#927](https://github.com/seolcu/hostveil/pull/927)).
* **cmd:** `hostveil scan`에 선택형 알림 플래그(`--notify`, `--notify-on
  drift|high|always`)를 추가해 Discord, Slack, Gotify, ntfy, 일반 JSON
  webhook으로 드리프트나 HIGH 항목을 보낼 수 있습니다
  ([#928](https://github.com/seolcu/hostveil/pull/928)).
* **check:** Restic, Backrest, Kopia, Borg, Proxmox Backup Client, vzdump,
  Duplicity의 백업 구성과 자격 증명 파일 권한을 점검하는 `backup` 준비도
  영역(`backup.none-configured`, `backup.credentials-exposed` Auto 수정 포함)을
  추가했습니다 ([#929](https://github.com/seolcu/hostveil/pull/929)).

## [3.39.3](https://github.com/seolcu/hostveil/compare/v3.39.2...v3.39.3) (2026-12-03)

### 버그 수정

* **core:** `history.Store`와 `triage` 번들 검증·분석의 `..` 경로 순회를
  막았습니다. `cmd/hostveil/elevate.go`가 환경 변수를 `sudo --preserve-env`로
  넘기게 바꿔 API 키가 프로세스 인자와 sudo 로그에 남지 않습니다.
  `DefaultRunner.Run`에서도 `adminDirs`를 찾고, `triage.Run`의 `Options.Now`
  nil 패닉과 ARM64 `execve` 시스템 콜 `221`, `fail2ban` `--since` 필터를
  고쳤습니다. `go install` 바이너리는 `hostveil update`·`uninstall`에서
  sudo를 건너뛰고, 업데이트 알림에 숫자 semver 비교를 적용했습니다.
  `IncompleteDomains()`에서 없는 도메인을 빼고, 스캔 델타에 `Ran()` 확인을
  넣었으며, `PointsLeft.Pending`에 연쇄 해소 항목을 반영했습니다. Markdown
  내보내기에 `HowToFix`와 `WhyNoFix`를 함께 쓰고, `export --format` 사전
  검증과 `explain --ai <id>`, `fix`의 중복 서비스 오류 처리를 고쳤습니다
  ([#921](https://github.com/seolcu/hostveil/pull/921)).
* **check:** `libpam-pwquality`·`libpam-tmpdir` 수정 검증을 고쳐 Manual로
  내려가지 않게 했고, `aptOrigin`이 `APT::Periodic::Unattended-Upgrade`만
  찾도록 좁혔습니다. `/etc/login.defs` 수정이 주석을 덮어쓰는 문제와
  `json5.Decode`의 따옴표 없는 키·작은따옴표 문자열 처리를 고쳤습니다.
  Compose 파서와 검사기에 대괄호 IPv6 포트, `--mount` 바인드, `UsernsMode`,
  `security_opt`의 `=` 표기와 단독 `no-new-privileges`를 반영했습니다. UFW
  차단 판정에 `From == Anywhere`와 미파싱 허용 규칙 예외 처리를 넣고, 읽지
  못한 `daemon.json`을 미확인으로 처리했습니다. 빈 와일드카드 글롭의
  `EACCES` 누락을 커버리지 공백으로 기록하고, sudoers `(runas)` 대상 파싱,
  systemd·journald 드롭인 재사용, 멀티 `-f` Compose 파일 유지, Proxmox·프록시·CVE·Redis·sysctl·포렌식·k3s·에이전트
  체커와 수정기를 보강했습니다
  ([#922](https://github.com/seolcu/hostveil/pull/922)).
* **ui:** 발견 항목이 없는 호스트에서 웹 대시보드가 `findings: null`로
  멈추는 문제를 고쳤습니다. 데스크톱 화면의 스캔 진행률 바, 재스캔·수정 후
  상세 패널 동기화, 키보드 조작, ARIA 상태, 중복 클릭 방지,
  `Cache-Control: no-store`, 정확한 서비스 조회, `sameOrigin`·CSP 강화,
  `/i18n/` 디렉터리 목록 차단을 반영했습니다. TUI 텍스트 입력의 스페이스바와
  붙여넣기, 미리보기 `CheckFirst`·`TakesEffectOn` 표시, 상세·미리보기·조언
  세로 스크롤, 롤백 진행 화면, `LOW` 칩·`Ink3` 대비를 고쳤습니다. 한국어
  카탈로그(`ko.json`)의 `{cap}` 오표시, 동적 값 뒤 조사 19건, `LOW` 라벨을
  바로잡았습니다 ([#919](https://github.com/seolcu/hostveil/pull/919)).
* **site:** 문서 검색 캐시를 언어별로 분리하고 `hostveil.lang` 키와
  스킵링크 순서를 통일했습니다. 라이트박스 닫기 버튼과 포커스 트랩을 넣고,
  라이트모드 강조·경고·위험 색상을 WCAG AA 4.5:1 이상으로 보정했습니다.
  `checks`, `fixing`, `scoring`, `cli`, `installation`, `interfaces`,
  `environment`, `faq`, `troubleshooting`과 메인 페이지의 영문·한국어 내용을
  현재 엔진에 맞추고 한글 폰트 서브셋을 다시 만들었습니다
  ([#920](https://github.com/seolcu/hostveil/pull/920)).
* **ci:** `pr-title.yml`을 `pull_request` 트리거로 바꾸고 허용 스코프를
  늘렸습니다. 수동 `release.yml` 실행 시 요청된 태그를 CI에 넘기고, 취소된
  실행이 공개 릴리스를 초안으로 되돌리지 않게 막았습니다. `.goreleaser.yaml`의
  RPM `Recommends`와 재현 빌드 옵션을 고치고, `scripts/install.sh`의
  `gh attestation verify` 인증 확인·`--signer-workflow`·macOS
  `/usr/local/bin`·`--no-trivy` 프롬프트·`WORK_DIR`·원자적 Trivy 설치를
  보강했습니다. `scripts/gate.sh`, `ansi2png.py`, e2e·측정·포렌식 스크립트를
  고쳤습니다 ([#918](https://github.com/seolcu/hostveil/pull/918)).
* **docs:** `README.md`, `README.ko.md`, `SECURITY.md`, `AGENTS.md`,
  `CONTRIBUTING.md`, `docs/DEVELOPMENT.md`, 이슈 템플릿을 현재 동작에
  맞추고, `demo/run.sh`·`demo/homelab`·`demo/provision.sh`와 `internal/docs`
  정책 테스트를 보강했습니다
  ([#917](https://github.com/seolcu/hostveil/pull/917)).
* **deps:** `charm.land/bubbletea/v2`를 2.2.0으로,
  `github.com/charmbracelet/x/ansi`를 0.12.0으로 올렸습니다
  ([#916](https://github.com/seolcu/hostveil/pull/916)).

## [3.39.2](https://github.com/seolcu/hostveil/compare/v3.39.1...v3.39.2) (2026-11-25)

### 버그 수정

* **deps:** TUI가 쓰는 라이브러리를 최신 패치 버전으로 올렸습니다.
  bubbletea 2.1.2, lipgloss 2.1.1, charmbracelet/x/ansi 0.11.10입니다
  ([#896](https://github.com/seolcu/hostveil/pull/896)).

## [3.39.1](https://github.com/seolcu/hostveil/compare/v3.39.0...v3.39.1) (2026-11-25)

### 버그 수정

* **demo:** 노트북을 재부팅한 뒤에도 `ssh homelab`이 됩니다. VM의 libvirt
  네트워크를 켜고 자동 시작으로 두며, Vagrant의 포워더가 대시보드 포트를
  차지하지 않게 하고, 되돌린 직후 첫 접속이 끊기지 않습니다. `hostveil
  web`이 알려 주는 링크가 열립니다
  ([#910](https://github.com/seolcu/hostveil/pull/910)).
* **ui:** 심각도와 수정 분류 이름은 라벨이라 더는 번역하지 않습니다.
  한국어 대시보드도 영어 화면, TUI, 문서처럼 `HIGH`, `MED`, `LOW`와
  `Auto`, `Review`, `Manual`, `Unavailable`로 씁니다. 심각도는 모두
  대문자(네 칸짜리 열에서만 `MED`), 수정 분류는 첫 글자만 대문자로
  씁니다. 그래서 TUI의 분류 열도 `Auto`, `Review`, `Manual`, `N/A`로
  바뀌었습니다 ([#911](https://github.com/seolcu/hostveil/pull/911)).

## [3.39.0](https://github.com/seolcu/hostveil/compare/v3.38.1...v3.39.0) (2026-11-25)

### 새 기능

* **model:** 총점은 축들의 가중치 기하평균입니다. 실행된 축에 대해
  `100 × Π remaining^(cap / Σcap)`입니다. 축이 남긴 몫을 그 축이 버틸
  확률로 읽으면, 모든 축이 버틸 확률은 그 곱이고 공격자에게는 버티지
  못하는 축 하나면 충분합니다. 무너진 영역은 이제 가장 약한 고리로
  총점을 끌어내립니다. 전에는 문제없는 영역들이 평균으로 덮었습니다.
  모든 축이 `r`이면 여전히 `100r`입니다. 같은 호스트라도 3.38보다 점수가
  낮게 나오고, 한두 영역이 크게 열린 호스트에서 차이가 가장 큽니다
  ([#907](https://github.com/seolcu/hostveil/pull/907)).
* **model:** compose 파일이 포트를 모든 인터페이스에 공개해서 다른
  영역이 보고하는 항목(그 포트에서 듣는 docker-proxy, ufw를 우회하는
  Docker)은 그 포트를 닫는 compose 항목에 연결되고, 점수 옆 숫자는 그
  수정과 함께 해결된 것으로 계산합니다. 컨테이너를 다시 만들면 대시보드와
  TUI가 다시 스캔해서 그 결과를 보여 줍니다
  ([#907](https://github.com/seolcu/hostveil/pull/907)).
* **demo:** 데모 호스트의 방화벽을 켜 두고 Docker가 그것을 우회하게 했고,
  Gitea 대신 nginx 웹 앱을 씁니다. 시작 38점, 안전한 수정 후 92점입니다
  ([#908](https://github.com/seolcu/hostveil/pull/908)).

## [3.38.1](https://github.com/seolcu/hostveil/compare/v3.38.0...v3.38.1) (2026-11-25)

### 버그 수정

* **web:** 한국어 대시보드가 발견 항목의 번역문에서도 이름 뒤 조사를
  고릅니다. 모듈 항목이 "DCCP을(를)" 대신 "DCCP를"로 나옵니다
  ([#905](https://github.com/seolcu/hostveil/pull/905)).

## [3.38.0](https://github.com/seolcu/hostveil/compare/v3.37.1...v3.38.0) (2026-11-25)

### 새 기능

* **cve:** 바뀌지 않은 이미지와 호스트 패키지는 다시 스캔할 때 저장해 둔
  Trivy 결과를 읽습니다. 결과는 상태 디렉터리에 두고, 이미지 ID나 패키지
  데이터베이스, 취약점 데이터베이스의 날짜, Trivy 버전을 키로 씁니다.
  그래서 데이터베이스나 이미지가 바뀌면 다시 스캔합니다. 데모 VM에서
  재스캔이 45.6초에서 1.3초가 됐고 결과는 같았습니다
  ([#897](https://github.com/seolcu/hostveil/pull/897)).
* **cve:** 취약점은 CVSS 벡터가 네트워크로, 계정 없이, 누구의 도움도
  없이 닿는다고 할 때(`AV:N`, `PR:N`, `UI:N`)만 HIGH입니다. Hostveil의
  HIGH가 바로 그 뜻입니다. 로컬 접근, 로그인, 클릭이 필요한 취약점은
  MEDIUM이고, 벡터가 없으면 Trivy의 등급을 따릅니다. 데모 호스트에서
  Ubuntu 패키지의 미수정 취약점 중 HIGH가 137개에서 25개가 됐습니다
  ([#901](https://github.com/seolcu/hostveil/pull/901)).
* **fix:** 안전한 커널 수정은 적용이 끝나면 바로 반영됩니다. 커널이
  허용하면 설정 파일을 곧바로 불러오고, 되돌리면 이전 값도 돌려놓습니다.
  `/proc/sys`가 읽기 전용인 컨테이너에서는 전처럼 파일을 남기고 다음
  부팅을 기다립니다 ([#898](https://github.com/seolcu/hostveil/pull/898)).
* **fix:** 일괄 적용이 끝나면 compose 파일을 고친 컨테이너를 프로젝트마다
  한 번씩 다시 만들어 수정이 반영되게 할지 묻습니다. CLI는 질문하고
  (`--yes`로는 답하지 않습니다), TUI는 `y`를, 대시보드는 지금 다시
  만들기 버튼을 보여 줍니다
  ([#898](https://github.com/seolcu/hostveil/pull/898)).
* **fix:** 호스트 상태로 안전이 확인되는 수정 네 가지가 Auto가 됩니다.
  `dockerd.live-restore`(Docker가 다시 읽기만으로 적용합니다), 로드되지
  않은 DCCP·SCTP·RDS·TIPC 모듈 차단, root 비밀번호가 잠긴 호스트의
  `ssh.rootlogin`(`prohibit-password`)입니다
  ([#898](https://github.com/seolcu/hostveil/pull/898)).
* **ui:** 점수 옆 숫자는 안전한 수정 후 점수입니다. 안전한 수정 모두
  적용이 바로 이만큼을 적용합니다. Review 수정으로 오르는 점수는 남은
  점수에 따로 나옵니다. 발견 항목은 심각도 다음으로 조치할 수 있는 정도
  순서로 정렬해서, 버튼이 있는 HIGH 항목이 먼저 나옵니다. Proxmox나
  Kubernetes가 아닌 호스트에서는 이 둘을 건너뜀으로 표시하지 않습니다
  ([#900](https://github.com/seolcu/hostveil/pull/900)).
* **web:** 대시보드가 막대마다 안전한 수정 후 위치를 옅게 그리고, 다시
  스캔하는 동안 목록을 남겨 두고, 일괄 적용 전에 개수와 예상 점수를
  알려 줍니다. AI로 설명 듣기는 AI 제공자가 응답할 때만 보입니다.
  휴대폰에서는 누른 항목으로 화면이 이동하고, 모든 버튼이 24px 이상,
  터치 화면에서는 44px 이상입니다. 한국어 화면은 이름 뒤 조사
  (`{svc}을(를)`)를 이름의 끝소리에 맞춰 고릅니다
  ([#900](https://github.com/seolcu/hostveil/pull/900)).
* **tui:** 목록과 상세 칸이 폭을 황금비로 나누고, `a`는 적용 전에 묻고,
  아래 단축키 안내는 두 줄을 넘지 않습니다
  ([#900](https://github.com/seolcu/hostveil/pull/900)).
* **demo:** 데모 VM을 거의 모든 항목이 Auto인 시연용 환경으로 다시
  만들었습니다. `homelab setup`을 실행하면 `homelab`이라는 SSH 호스트가
  되고, 7초 만에 초기화되며, 인터넷 없이도 CVE 스캔이 됩니다
  ([#903](https://github.com/seolcu/hostveil/pull/903)).

### 버그 수정

* **check:** `.env`나 `env_file`로 옮긴 비밀번호를 더 이상 compose 파일에
  하드코딩된 것으로 보고하지 않고, 긴 형식의 `env_file`도 읽습니다.
  `${VAR:-…}`에 적힌 기본값은 여전히 하드코딩으로 봅니다
  ([#899](https://github.com/seolcu/hostveil/pull/899)).
* **check:** 운영자가 설치한 서비스 유닛은 systemd가 메모리에 올리지
  않았어도 점검합니다. 실행 사이의 백업 서비스가 이런 경우입니다
  ([#899](https://github.com/seolcu/hostveil/pull/899)).
* **check:** `/etc/modprobe.d` 아래 어느 파일에서든 막아 둔 커널 모듈을
  더 이상 불러올 수 있다고 보고하지 않습니다
  ([#902](https://github.com/seolcu/hostveil/pull/902)).

## [3.37.1](https://github.com/seolcu/hostveil/compare/v3.37.0...v3.37.1) (2026-11-17)

### 버그 수정

* **site:** 웹사이트 헤더, README 배너, 소셜 카드가 본문처럼 이름을
  "Hostveil"로 씁니다. 이슈 템플릿, 패키지 설명, 설치 스크립트의 안내문,
  데모 스크립트도 같습니다. 명령어, 파일 이름, `hostveil` 테마는 소문자
  그대로입니다 ([#893](https://github.com/seolcu/hostveil/pull/893)).

## [3.37.0](https://github.com/seolcu/hostveil/compare/v3.36.0...v3.37.0) (2026-11-17)

### 새 기능

* **web:** 대시보드를 한국어로 볼 수 있습니다. 브라우저의 언어로 열리고,
  테마 선택기 옆의 선택기로 바꾸면 그 브라우저에서 기억합니다. 모든 발견
  항목의 제목, 설명, 고치는 방법과 모든 수정 문구, 라벨을 번역했습니다.
  번역한 항목은 "원문 (영어)" 아래에 영어 원문을 둡니다. 원문에는 호스트의
  이름, 경로, 개수가 그대로 들어 있습니다. TUI와 CLI는 영어로만 나옵니다
  ([#891](https://github.com/seolcu/hostveil/pull/891)).

### 버그 수정

* **fix:** Compose 수정마다 붙는 안내가 이제 "The running container changes
  only after `docker compose up -d <service>`."입니다. 이전 문구는 문장이
  성립하지 않았습니다 ([#891](https://github.com/seolcu/hostveil/pull/891)).

## [3.36.0](https://github.com/seolcu/hostveil/compare/v3.35.0...v3.36.0) (2026-11-17)

이번 릴리스는 보안이 본업이 아닌 홈서버 운영자를 위한 변경이 중심입니다.
대시보드는 수정마다 쉬운 문장으로 설명하고, 접속을 끊을 수 있는 수정 앞에서는
먼저 확인할 것을 묻습니다. 모든 수정을 적용한 뒤에도 남는 점수가 어디에 있는지도
보여 줍니다. 그 밖에 포렌식 준비도 영역과 `hostveil triage`가 생겼고, 호스트
패키지의 미패치 취약점을 스캔하며, 제품과 웹사이트와 저장소의 디자인을 하나로
맞췄습니다.

**제거된 기능.** 다음 네 가지가 없어졌습니다. 이를 쓰는 스크립트는 고쳐야 합니다.

* `hostveil advise`: 발견 항목 ID 없이 `hostveil explain`을 실행합니다.
* `hostveil fleet`: 호스트마다 `ssh <host> hostveil scan --json`을 실행합니다.
* `export --format docx`, `--format pdf`: `markdown`으로 내보낸 뒤 문서 도구로
  변환합니다.
* `--layout`, `HOSTVEIL_LAYOUT`: TUI와 대시보드는 기본 배치 하나만 씁니다.

### 새 기능

* **web:** 대시보드에서 수정을 열면 얻는 효과와 깨질 수 있는 것을 먼저
  보여 주고, 이력에서 되돌릴 수 있는지와 언제 반영되는지를 적습니다. 접속을
  끊거나 서비스를 멈추거나 되돌릴 수 없는 수정 약 45개에는 먼저 확인할 것이
  하나씩 붙습니다. 예를 들어 `ssh.passwordauth`는 두 번째 터미널에서 SSH 키로
  로그인해 보라고 안내합니다. 확인 표시를 해야 Apply가 켜집니다. diff는
  "Show the exact change" 아래에 있습니다
  ([#889](https://github.com/seolcu/hostveil/pull/889)).
* **web:** 개요 화면이 점수 아래에 남은 점수를 보여 줍니다. 재시작 후 돌아오는
  점수, 직접 고칠 항목의 점수, 아직 수정이 나오지 않은 항목의 점수입니다.
  `hostveil scan`은 같은 내용을 한 줄로 출력하고, `--json`에는 `score.left`가
  들어갑니다 ([#888](https://github.com/seolcu/hostveil/pull/888)).
* **core:** 포렌식 준비도는 기본으로 꺼져 있습니다. 90일치 증거는 홈서버보다
  조직에 더 의미가 있기 때문입니다. `scan`, `tui`, `serve`, `fix`, `explain`,
  `export`에 `--with forensic`을 붙이면 켜집니다. 켜거나 꺼도 그 항목이 새로
  생기거나 해결된 것으로 보고되지 않습니다
  ([#886](https://github.com/seolcu/hostveil/pull/886)).
* **check:** 포렌식 준비도 영역(`forensic.*`)을 추가했습니다. 재부팅 후에도
  남는 저널, 90일치 인증·웹 로그, 웹 서버 계정에 대한 auditd, 동기화된 시계,
  접근 로그의 요청 크기, 다른 기계에 보내는 로그 사본을 확인합니다.
  `hostveil triage`는 읽기 전용으로 해시가 붙은 증거 묶음을 모으고, 각 지표를
  시도, 의심, 침해로 판정합니다
  ([#864](https://github.com/seolcu/hostveil/pull/864)).
* **cmd:** `triage`가 프록시, 터널, NAT 뒤에서 내부 주소 하나로 보이는 SSH
  추측 공격을 찾아내고, fail2ban 로그에서 차단 기록을 읽습니다
  ([#878](https://github.com/seolcu/hostveil/pull/878)).
* **cve:** CVE 영역이 `trivy rootfs`로 호스트 패키지도 스캔합니다. 새 항목
  `cve.unpatched-host`는 배포판이 아직 고치지 않은 취약점을 보여 줍니다. 이제
  Trivy만 있으면 이 영역이 실행되고, Docker 데몬에 닿지 못하면 부분 점검으로
  보고합니다 ([#879](https://github.com/seolcu/hostveil/pull/879)).
* **ui:** TUI, 대시보드, 웹사이트, 저장소의 디자인을 하나로 맞췄습니다. 새
  마크, "안전해짐"을 뜻하는 초록 하나와 파란 강조색을 쓰는 새 기본 테마
  `hostveil`, 시스템 산세리프로 바꾼 웹사이트가 포함됩니다
  ([#866](https://github.com/seolcu/hostveil/pull/866)).

### 버그 수정

* **check:** Debian과 Ubuntu 기본값인 0644 `/etc/crontab`이 High로 잡혀 `scan`이
  종료 코드 1로 끝났습니다. 쓰기 가능한 crontab은 그대로 High이고, 읽기만 가능한
  경우는 새 Low 항목 `fileperms.crontab-readable`입니다. cron과 at의 허용·거부
  목록은 이제 쓰기 권한만 봅니다
  ([#877](https://github.com/seolcu/hostveil/pull/877)).
* **ui:** 제품, 문서, 코드 전반에서 기계가 쓴 것처럼 읽히는 표현을 고쳤고,
  테스트가 이를 막습니다. 대기 중인 수정의 표시는 이제
  "Applied, waiting to take effect"입니다
  ([#887](https://github.com/seolcu/hostveil/pull/887)).
* **demo:** 데모 VM의 메모리를 2 GB보다 크게 늘릴 수 있습니다
  ([#885](https://github.com/seolcu/hostveil/pull/885)).

## [3.35.0](https://github.com/seolcu/hostveil/compare/v3.34.0...v3.35.0) (2026-10-20)

이제 unattended-upgrades가 건너뛰도록 설정된 업데이트를 찾아냅니다.
Raspberry Pi OS, Tailscale, Docker 같은 서드파티 저장소가 허용 origin 목록에
없으면, 자동 업데이트는 정상으로 보이는데 그 저장소의 패키지는 계속 대기
상태로 남습니다. 또 mask된 systemd 유닛이 있는 모든 호스트에서 나오던
High 오탐을 없앴습니다.

### 새 기능

* **check:** 새 발견 항목 `updates.origin-excluded`. unattended-upgrades가
  켜져 있으면 `apt-config`와 `apt-cache policy`로 대기 중인 업그레이드가
  어느 저장소에서 오는지 확인하고, unattended-upgrades와 같은 규칙으로
  `Origins-Pattern`, `Allowed-Origins`와 대조합니다. 배포판 자체 아카이브는
  제외합니다. `-updates`를 건너뛰는 건 의도된 기본값이기 때문입니다. 수정은
  검토를 거쳐 적용합니다. 해당 저장소를 `/etc/apt/apt.conf.d/52hostveil-origins`에
  추가하며 롤백할 수 있습니다.

### 버그 수정

* **check:** `systemctl mask`로 mask한 유닛을 누구나 쓸 수 있는 systemd
  유닛(High)으로 보고했습니다. mask된 유닛은 `/dev/null`을 가리키는 심볼릭
  링크이고 `/dev/null`의 권한은 0666인데, 검사가 링크를 따라갔습니다. 이제
  일반 파일만 판정합니다. 수정이 심볼릭 링크를 통한 편집을 올바르게 거부하기
  때문에, 이 발견 항목은 고칠 방법이 없었습니다.
* **docs:** CLI 도움말, 내보낸 보고서, TUI 헤더, 대시보드에서 제품 이름을
  Hostveil로 씁니다.

## [3.34.0](https://github.com/seolcu/hostveil/compare/v3.33.4...v3.34.0) (2026-10-12)

이제 방화벽 수정이 ufw와 firewalld에서 모두 동작합니다. firewalld는
Fedora, RHEL, Rocky, Alma의 기본 방화벽입니다. 지금까지 이런 시스템에서는
방화벽 발견 항목에 수정이 하나도 없었습니다. 실제 Fedora 호스트에서 시험하다가
방화벽 상태를 잘못 읽는 문제도 두 가지 찾았고, 모두 고쳤습니다.

### 새 기능

* **check:** 이제 firewalld에서도 `firewall.inactive`, `firewall.default-allow`,
  `ports.exposed-datastore`, `ports.exposed-admin`을 고칠 수 있습니다. ufw와
  같은 순서로 SSH 포트를 먼저 허용한 뒤 정책을 바꿉니다. 노출된 포트는 zone이
  열어 둔 포트보다 먼저 적용되는 firewalld 규칙으로 닫습니다. 명령을 실행하는
  수정이라 롤백 체크포인트가 없습니다. 그래서 모두 검토를 거쳐 적용하며,
  미리보기에서 되돌리는 명령을 함께 보여 줍니다.

### 버그 수정

* **check:** firewalld가 이미 막고 있는 포트를 네트워크에서 접근할 수 있다고
  보고했습니다. 안내도 ufw를 켜라는 내용이었습니다. 이제 firewalld의 기본
  zone을 읽습니다. 포트를 열 수 있는 규칙을 모두 이해했을 때만 발견 항목을
  지웁니다.
* **check:** firewalld가 멈춰 있으면 root로 스캔해도 "방화벽 상태를 읽을 수
  없으니 sudo로 다시 실행하라"고 보고했고, `firewall.inactive`는 끝내 나오지
  않았습니다. 이제 firewalld가 "실행 중이 아님"이라고 답하는 것을 알아듣습니다.

## [3.33.4](https://github.com/seolcu/hostveil/compare/v3.33.3...v3.33.4) (2026-10-12)

이제 CI가 실제 Fedora 호스트에서 Hostveil을 실행합니다. 지금까지는 Fedora
컨테이너를 스캔하기만 했지만, 이제는 KVM으로 Fedora 44 VM을 띄웁니다. 처음
실행했을 때 dnf5(Fedora 41 이상)에서 updates 영역이 여러 군데 틀려 있었고,
모두 고쳤습니다.

### 버그 수정

* **check:** dnf5에서는 대기 중인 보안 업데이트를 세지 못했습니다. Hostveil이
  묻던 `dnf updateinfo list security`를 dnf5는 "security"라는 이름의 권고를
  찾으라는 뜻으로 읽습니다. 그런 권고는 없으니 아무것도 출력하지 않고 정상
  종료합니다. 그래서 보안 패키지 80개(openssl 포함)가 대기 중인 Fedora 44를
  모두 패치된 호스트로 보고했습니다. 이제 `--security` 옵션으로 묻습니다.
* **check:** dnf5에는 `needs-restarting` 프로그램이 없어서 재부팅이 필요한지
  확인하지 못했고, updates 영역은 늘 일부만 검사한 것으로 표시됐습니다. 이제
  `dnf needs-restarting`으로 묻습니다.
* **check:** dnf5에서는 `dnf-automatic.timer`가 별칭이라, 수정을 적용한 뒤에도
  `updates.disabled`가 계속 보고됐습니다. 이제 별칭을 따라가는 방식으로
  타이머 상태를 읽습니다.
* **fix:** dnf 호스트의 자동 업데이트 수정은 아무것도 설치하지 않는 타이머를
  켰습니다. dnf-automatic의 기본 설정이 `apply_updates = no`여서 업데이트를
  내려받기만 하고 설치하지 않기 때문입니다. 이제 `/etc/dnf/automatic.conf`에
  `apply_updates = yes`를 씁니다. 파일 편집이라 롤백할 수 있습니다. 스캔도
  내려받기만 하는 타이머를 보고합니다.
* **check:** 패키지 메타데이터가 만료된 호스트에서는 dnf가 메타데이터를 새로
  받는 동안 첫 dnf 검사가 시간 초과로 중단될 수 있었습니다. 새로 설치한
  Fedora에서는 이 과정이 1분 넘게 걸렸습니다. 이제 dnf 검사에는 5분을 줍니다.

## [3.33.3](https://github.com/seolcu/hostveil/compare/v3.33.2...v3.33.3) (2026-10-07)

3.33.0에서 연 수정 가운데 남아 있던 것들도 이제 실제 프로그램을 상대로
검증합니다. Caddy, Traefik, OpenClaw, Proxmox 패키지 저장소입니다. 그 과정에서
제 역할을 하지 못하던 롤백을 하나 더 찾아 고쳤습니다.

### 버그 수정

* **fix:** Caddy 관리 API를 loopback으로 옮기는 수정을 롤백하면 실패했습니다.
  되돌린 Caddyfile을 reload하면 그 파일에 적힌 관리 주소로 설정을 보내는데,
  그 주소는 다시 외부에 열린 주소입니다. 실행 중인 Caddy는 수정 이후 loopback
  에서만 요청을 받고 있었기 때문에 이를 거부했습니다. 이제 롤백은 되돌린
  파일을 관리 API가 실제로 있는 곳으로 보냅니다.
* **check:** OpenClaw 게이트웨이 프로세스를 `ss`가 보여 주는 이름
  (`openclaw-gatewa`, 커널이 잘라낸 이름)으로도 알아봅니다. 그래서 외부에 열린
  게이트웨이의 근거에 올바른 프로세스가 표시됩니다.

## [3.33.2](https://github.com/seolcu/hostveil/compare/v3.33.1...v3.33.2) (2026-10-07)

실제 호스트 테스트를 방화벽과 k3s 수정까지 넓혔습니다. 그 결과 성공했다고
보고하면서 호스트를 다른 상태로 남기는 수정을 세 가지 더 찾았고, 모두
고쳤습니다.

### 버그 수정

* **fix:** ufw로 외부에 열린 DB나 관리 패널을 막는 수정이, 해당 포트가 이미
  허용돼 있으면 아무 일도 하지 않았습니다. 이 발견이 생기는 흔한 이유가 바로
  그 허용 규칙입니다. ufw는 기존 allow와 조건이 같은 deny를 중복으로 보고
  건너뛰면서도 성공으로 종료합니다. 이제 같은 포트의 allow를 먼저 지우고,
  deny를 다른 모든 규칙보다 앞에 넣습니다.
* **fix:** ufw-docker 규칙을 롤백하면 `after.rules`는 원래대로 돌아왔지만
  규칙은 계속 적용됐습니다. `ufw reload`가 Docker의 `DOCKER-USER` 체인을
  건드리지 않기 때문입니다. 이제 롤백할 때 그 체인도 비웁니다.
* **fix:** k3s Secret 암호화 수정이 실제로는 암호화하지 않았습니다. 이미 운영
  중인 클러스터에서는 설정만으로 부족한데, 검사도 같은 설정을 읽었기 때문에
  고쳐졌다고 보고했습니다. 이제 검사는 k3s에 Secret이 암호화돼 있는지 직접
  묻습니다. 그래서 이전 수정이 적용된 호스트도 다시 잡아냅니다. 수정은 k3s의
  공식 절차를 따릅니다. 활성화, 재시작, 키 교체, 재시작 순서입니다. 키를
  교체한 뒤 설정을 지우면 Secret을 읽을 수 없게 되므로 이 수정은 더 이상
  롤백할 수 없습니다. 중간 단계가 실패하면 되돌리지 않고, 실행한 단계와 남은
  단계를 알려 줍니다.

## [3.33.1](https://github.com/seolcu/hostveil/compare/v3.33.0...v3.33.1) (2026-10-07)

3.33.0에서 설정을 고친 뒤 서비스를 재시작하는 수정들은 지금까지 가짜
명령 실행기에서만 검증됐습니다. 이번에 실제 Docker, systemd, nginx가 있는
호스트에서 이 수정들을 적용하는 종단 간 테스트를 추가했습니다. 그 결과
수정이 설명한 것과 다른 상태로 호스트를 남길 수 있는 경우를 세 가지
찾았고, 모두 고쳤습니다.

### 버그 수정

* **fix:** `dockerd.live-restore` 수정을 롤백해도 데몬은 live-restore가
  켜진 채로 동작했습니다. Docker의 reload는 `daemon.json`에 있는 키만
  반영하고 나머지는 그대로 두기 때문에, 키를 지운 뒤 reload해도 아무것도
  바뀌지 않았습니다. 그런데도 롤백은 성공했다고 보고했습니다. 이제 롤백할
  때 Docker를 재시작합니다. 그 시점에는 live-restore가 아직 켜져 있으므로
  컨테이너는 계속 실행됩니다.
* **fix:** 재시작에 실패한 수정이 Docker를 꺼진 채로 남길 수 있었습니다.
  Hostveil은 원래 `daemon.json`을 되돌리고 다시 재시작했지만, Docker가 스스로
  재시작을 반복하면서 systemd의 시작 횟수 제한을 이미 다 썼기 때문에 다시
  시도한 재시작이 거부됐습니다. 같은 제한 때문에, 다른 수정 직후에 적용한
  정상적인 수정이 실패하기도 했습니다. 이제 Hostveil은 유닛을 재시작하기
  전에 항상 그 유닛의 실패 상태를 초기화합니다.
* **fix:** nginx와 Caddy가 설치돼 있지만 멈춰 있는 호스트에서는 해당 수정이
  실패하고 되돌려졌습니다. 이제 실행 중인 서비스만 reload하고, 멈춰 있는
  서비스는 멈춘 채로 둡니다. 설정 파일은 고쳐 두므로 다음에 시작할 때
  반영됩니다.
* **site:** 점검 항목 페이지의 "각 수정이 실제로 하는 일" 섹션이 SSH 수정
  대부분을 포함한 25개 수정을 Auto로 표시했습니다. 같은 페이지의 표와 실제
  도구는 Review로 표시했습니다. 이제 섹션과 표가 같은 출처에서 만들어집니다.

## [3.33.0](https://github.com/seolcu/hostveil/compare/v3.32.0...v3.33.0) (2026-10-07)

"이렇게 입력하세요"라는 안내로 끝나던 발견 항목 대부분에 이제 수정
버튼이 생겼습니다. 의도적으로 설정한 무언가를 깨뜨릴 수 있는 수정도 더는
Manual로 미루지 않습니다. 무엇이 깨질 수 있는지 경고를 붙여 Review로
제공하고, 직접 골랐을 때만 적용합니다. `fix --all --review`를 포함해
어떤 일괄 적용도 이 수정을 실행하지 않습니다. 수정이 붙은 항목은 183개
중 128개에서 175개로 늘었습니다. 남은 8개는 Hostveil이 대신할 수 있는
동작이 없는 항목입니다. 패치가 아직 없는 CVE, 바꿔야 할 유출된 비밀값,
등록해야 할 2단계 인증 기기 같은 것들입니다.

### 새 기능

* **fix:** Review 수정이 동작 하나만 가질 수 있게 되었습니다. 대신 그
  동작에는 경고가 반드시 붙습니다. 수정을 "개별 실행 전용"으로 표시할
  수도 있고, 그렇게 표시한 수정은 일괄 적용에서 빠집니다. `fix --all`은
  이런 수정을 따로 모아 하나씩 적용하는 명령과 함께 보여 줍니다.
* **fix:** 설정 파일을 고친 뒤 그 파일을 읽는 서비스를 재시작할 수
  있게 되었습니다(`AfterWrite`). 재시작에 실패하면 원래 파일을 되돌리고
  다시 재시작합니다. 새 설정을 거부한 데몬이 꺼진 채로 남지 않고 이전
  설정으로 돌아옵니다. 롤백할 때도 다시 재시작하며, 미리보기에는 파일을
  쓴 뒤 실행할 명령이 표시됩니다.
* **fix:** 컨테이너 항목을 고칠 수 있습니다. `privileged`, 위험한
  capability, 호스트 네트워크·PID·IPC·사용자 네임스페이스 공유,
  `seccomp:unconfined`, `apparmor:unconfined`, Docker 소켓 마운트를
  제거합니다. 민감한 경로는 읽기 전용으로 마운트하고, 루트 파일시스템은
  `/tmp`와 `/run`에 tmpfs를 둔 채 읽기 전용으로 바꾸며, root가 아닌
  사용자로 실행하게 합니다. compose 편집기에는 삭제 기능을 더했고, 결과를
  검증할 수 있을 때는 한 줄짜리 diff로 유지합니다.
* **fix:** 서비스를 깨뜨릴 수 있어 막아 두었던 systemd 보호 옵션 8개를
  고칠 수 있습니다(`PrivateTmp`, `ProtectHome`, `ProtectSystem`,
  `PrivateDevices`, `ProtectKernelTunables`, `ProtectControlGroups`,
  `RestrictNamespaces`, `MemoryDenyWriteExecute`). 모두 되돌릴 수 있는
  drop-in 파일로 적용합니다.
* **fix:** 커널 업데이트 적용에 필요한 재부팅을 예약합니다
  (`shutdown -r +1`, 취소 가능). root 외의 UID 0 계정은 잠그고 만료시키거나
  삭제할 수 있고, 약한 해시로 저장된 비밀번호는 다음 로그인 때 바꾸도록
  만료시킵니다. 계정 검사기는 잠기고 만료된 UID 0 계정을 더는 보고하지
  않습니다.
* **fix:** Docker 데몬 항목 7개를 모두 고칠 수 있고, 수정 과정에서
  Docker를 재시작합니다. `daemon.json`의 `no-new-privileges`,
  `userns-remap`, `live-restore`를 설정하고(키 하나씩, 서식 유지), TCP
  API를 `hosts`나 유닛의 `ExecStart`에서 빼고, 클라이언트 인증서를
  요구하고, 소켓 권한과 docker 그룹 구성원을 정리합니다.
* **fix:** ufw를 우회하는 게시 포트에 ufw-docker 규칙을 적용합니다.
  env_file은 소유자만 읽게 하고, k3s 조인 토큰과 관리자 kubeconfig의
  권한도 좁힙니다.
* **fix:** OpenClaw 샌드박스를 켭니다. 값은 공식 문서에 나온 `non-main`과
  `all` 중에서 고릅니다. loopback 밖에 바인드된 게이트웨이도 고칩니다.
  nginx의 오래된 TLS 버전과 디렉터리 목록은 `nginx -t`로 확인한 뒤
  reload하고, Traefik의 무인증 대시보드와 Caddy 관리 API도 고칩니다.
* **fix:** 시스템 파일의 소유자를 root로 되돌립니다. 체크포인트가 이전
  소유자를 기록하므로 롤백하면 원래대로 돌아갑니다. 그룹은 배포판마다
  다르므로 소유 사용자만 바꿉니다.
* **fix:** 구독이 없는 Proxmox 호스트의 엔터프라이즈 저장소를
  no-subscription 저장소로 바꿉니다. 파일 하나를 제자리에서 다시 씁니다.
* **fix:** 외부에 열린 DB와 관리 패널을 다른 규칙보다 앞선 ufw 규칙으로
  막습니다. 포트 검사기는 ufw 규칙을 ufw가 적용하는 순서대로 읽고,
  ufw가 막는 포트를 더는 외부에서 접근 가능하다고 보고하지 않습니다.
* **fix:** k3s의 익명 인증과 Secret 암호화를 `config.yaml.d` drop-in과
  k3s 재시작으로 고칩니다. 익명 인증은 마지막으로 지정한 값이 `true`일
  때만 켜진 것으로 판단합니다.

## [3.32.0](https://github.com/seolcu/hostveil/compare/v3.31.0...v3.32.0) (2026-10-01)

이제 Hostveil이 여러 호스트를 한 번에 볼 수 있습니다. `hostveil fleet`은
이미 쓰고 있는 SSH로 각 호스트를 스캔해 점수를 나란히 보여 줍니다.
로드맵의 "검토 중" 목록에서 세 번째로 출시된 항목입니다.

### 새 기능

* **cmd:** `hostveil fleet HOST...`를 추가했습니다. 로컬 Hostveil 하나가
  SSH로 각 호스트에서 `hostveil scan --json`을 실행하고, 상태가 나쁜
  순서로 보여 줍니다. 스캔하지 못한 호스트가 이유와 함께 먼저 나오고(점수는
  표시하지 않음), 나머지는 점수 순으로 수정 후 점수, HIGH/MED/LOW, 완전히
  돌지 못한 영역 수와 함께 나옵니다. 원격 호스트에는 Hostveil 말고 아무것도
  설치하거나 설정하지 않고, 서비스로 도는 것도 없습니다. 호스트는 `ssh`에
  쓰는 이름 그대로 적고, 접속은 비대화형이며, `-`로 시작하는 이름은 ssh가
  옵션으로 읽으므로 아무것도 실행하기 전에 거부합니다. `--sudo`는 원격
  스캔을 `sudo -n hostveil scan`으로 실행해 전체를 점검하고, `--json`은
  모든 보고서를 출력하며, `--tui`는 읽기 전용 화면을 엽니다. 수정은
  여전히 각 호스트에서 그 호스트의 미리보기와 롤백으로 적용합니다. 종료
  상태는 `scan`의 규칙을 호스트 전체로 넓힌 것입니다. `fleet`은 sudo로
  자신을 다시 실행하지 않는 유일한 명령입니다. 본인의 SSH 키와 에이전트가
  필요하기 때문입니다.

## [3.31.0](https://github.com/seolcu/hostveil/compare/v3.30.0...v3.31.0) (2026-10-01)

이제 Hostveil이 단일 노드 쿠버네티스 호스트, 즉 박스 하나에서 도는 k3s나
k0s 노드를 독립된 영역으로 점검합니다. 로드맵의 "검토 중" 목록에서 두
번째로 출시된 항목입니다. 이를 위해 점수 축의 가중치를 다시 나눴습니다.

### 새 기능

* **check:** 단일 노드 쿠버네티스 영역을 추가했습니다. k3s나 k0s가
  설치된 곳에서만 동작합니다. k3s 설정은 읽어 들이는 모든 곳을 풀어서
  보며, 마지막 값이 이깁니다. `config.yaml`, 이름 순서대로 읽는
  `config.yaml.d` 드롭인(키가 `+`로 끝나면 이어 붙임), 설치 스크립트가
  쓰는 환경 파일(systemd 또는 openrc), 그리고 systemd 유닛이나
  `/etc/init.d/k3s`의 명령행입니다. 그래서 대부분의 튜토리얼이 설치
  명령에 붙이는 `K3S_KUBECONFIG_MODE=644`도 실제로 들어가는 자리에서
  찾아냅니다. `kube.kubeconfig-readable`은 호스트의 모든 계정이 읽을 수
  있는 클러스터 관리자 kubeconfig(k3s의 `k3s.yaml`, k0s의 `admin.conf`)를
  보고합니다. 그룹 읽기 권한은 의도된 선택이라 표시하지 않습니다.
  `kube.token-readable`은 모든 계정이 읽을 수 있는 k3s 참여 토큰을,
  `kube.anonymous-auth`는 API 서버나 kubelet에 명시적으로 설정된
  `anonymous-auth=true`를, `kube.secrets-unencrypted`는 기본값대로 Secret을
  암호화하지 않고 저장하는 k3s를 보고합니다. 네 항목 모두 Manual입니다.
  명령행을 읽지 못하면 플래그가 없는 것으로 보지 않고 점검하지 못했다고
  보고합니다. 새 축의 가중치는 5이며, 컨테이너가 2점(이런 호스트에서는
  쿠버네티스가 Compose의 자리를 넘겨받습니다), SSH·취약점·호스트
  방화벽이 1점씩 냈습니다. 모든 호스트의 점수가 조금씩 달라질 수
  있습니다.

## [3.30.0](https://github.com/seolcu/hostveil/compare/v3.29.0...v3.30.0) (2026-09-30)

이제 Hostveil이 Proxmox VE 호스트를 독립된 영역으로 점검합니다. 로드맵의
"검토 중" 목록에서 처음으로 출시된 항목입니다. 이를 위해 점수 축의
가중치를 다시 나눴고, 방화벽 영역은 켜져 있는 Proxmox 방화벽을 방화벽이
없는 것으로 잘못 보던 문제를 고쳤습니다.

### 새 기능

* **check:** Proxmox VE 호스트 영역을 추가했습니다. `/etc/pve`가 있는
  호스트에서만 동작합니다. `proxmox.webui-open`은 8006번 웹 인터페이스가
  어느 주소에서든 로그인을 받는 경우(패키지 기본값)를 보고합니다.
  `proxmox.root-no-tfa`는 root@pam에 켜진 2단계 인증이 없는 경우를
  보고합니다. 복구 키만 있는 경우는 인정하지 않고,
  `/etc/pve/priv/tfa.cfg`를 읽지 못한 스캔은 추측하지 않고 점검하지
  못했다고 알립니다. `proxmox.enterprise-repo-unsubscribed`는 활성 구독
  없이 엔터프라이즈 저장소(PVE 또는 Ceph, `.list` 또는 deb822
  `.sources`)가 켜진 경우를 보고합니다. 이때 `apt update`가 거부되어
  Proxmox 자체 패키지는 업데이트가 끊기고, Debian 업데이트만 계속
  들어옵니다. 세 항목 모두 Manual입니다. 새 축의 가중치는 6이며, 앞선 두
  축을 마련할 때와 같은 여섯 축(컨테이너, SSH, 취약점, 노출된 서비스,
  방화벽, AI 에이전트)에서 1점씩 가져왔습니다. 그래서 점수 계산 문서가
  논증하는 동률은 그대로 유지됩니다. 모든 호스트의 점수가 조금씩 달라질
  수 있습니다.

### 버그 수정

* **check:** 켜져 있는 Proxmox VE 방화벽은 INPUT 정책을 ACCEPT로 둔 채
  자체 체인으로 걸러 냅니다. 그래서 방화벽 영역이 방화벽이 켜진
  하이퍼바이저를 방화벽이 없다고 보고했습니다. 이제 `pve-firewall
  status`에 직접 묻습니다. `cluster.fw`의 `policy_in: ACCEPT`는
  `firewall.default-allow`로 보고합니다. Proxmox 호스트에서 방화벽이
  없을 때의 안내는 데이터센터 방화벽을 가리키고, ufw 수정은 플랫폼 자체
  방화벽 밑에서 ufw를 켜는 대신 제안하지 않습니다.

## [3.29.0](https://github.com/seolcu/hostveil/compare/v3.28.0...v3.29.0) (2026-09-30)

AI 에이전트 영역이 이제 Goose도 봅니다. OpenClaw와 Hermes Agent에 이은
세 번째 런타임입니다.

### 새 기능

* **check:** Goose를 에이전트 런타임으로 점검합니다. 셸 명령을 포함한
  모든 도구 호출을 묻지 않고 승인하는 `GOOSE_MODE: auto`는
  `agent.exec-unrestricted`로 보고합니다. auto가 Goose의 기본값이므로
  `GOOSE_MODE`를 아예 설정하지 않은 경우도 같이 보고하며, 값이 기본값에서
  왔다는 사실을 발견 항목에 적습니다. 루프백 밖에서 대기하는 `goose web`은
  `agent.gateway-exposed`로 보고합니다. 주소는 명령행
  플래그로 정해집니다. 그래서 대기 중인 소켓을 프로세스 이름으로
  Goose의 것인지 판별합니다. 키링이 없을 때 Goose가 API 키를 평문으로
  저장하는 `~/.config/goose/secrets.yaml`은 YAML로 읽어, 소유자 외에도
  읽을 수 있으면 보고합니다. Goose의 모드 항목은 Manual입니다. 환경
  변수가 파일보다 우선하고, 흔한 조치는 없는 키를 새로 넣는 일이기
  때문입니다.

## [3.28.0](https://github.com/seolcu/hostveil/compare/v3.27.0...v3.28.0) (2026-09-30)

리버스 프록시 영역이 이제 Caddy도 읽습니다. nginx와 Traefik에 이은 세
번째 프록시이고, 패키지로 설치한 경우와 컨테이너로 띄운 경우를 모두
다룹니다.

### 새 기능

* **check:** proxy 영역에서 Caddy를 점검합니다. 패키지로 설치한 Caddy는
  `/etc/caddy/Caddyfile`에서 `import`를 따라가며 읽고, 컨테이너로 띄운
  Caddy는 Compose 서비스가 바인드 마운트한 Caddyfile을 읽습니다. 새 발견
  항목 `proxy.admin-api-exposed`는 Caddy 관리 API가 루프백이 아닌 주소에서
  대기할 때 발생합니다. 이 API는 인증이 없고 실행 중인 설정 전체를 바꿀 수
  있어서 호스트에서는 HIGH입니다. 컨테이너에서는 관리 포트를 호스트에
  공개했을 때만 HIGH이고, 그렇지 않으면 이웃 컨테이너를 먼저 장악해야
  닿을 수 있으므로 MEDIUM입니다. `file_server browse`는 기존
  `proxy.directory-listing`으로 보고하며, 이 항목은 이제 nginx와 Caddy를
  합쳐 하나로 나옵니다. JSON으로 설정한 Caddy나 Hostveil이 Caddyfile에
  닿을 수 없는 컨테이너는 깨끗하다고 보지 않고 점검하지 못했다고
  보고합니다.

## [3.27.0](https://github.com/seolcu/hostveil/compare/v3.26.2...v3.27.0) (2026-09-30)

Manual과 Unavailable 발견 항목을 이제 색으로 구분할 수 있습니다. 모든
테마에서 각자 차분한 색을 갖고, TUI와 대시보드 모두에 적용됩니다.
대시보드의 "Fix all safe"와 "Fix selected"는 스피너 하나 대신 발견
항목별 진행 상황을 보여 줍니다. 웹사이트는 9월 최종 측정 결과를 인용하고,
한국어 페이지는 문장을 새로 쓰고 본문 서체를 바꿨습니다.

### 새 기능

* **ui:** Manual과 Unavailable 발견 항목에 각자의 색을 부여했습니다.
  지금까지는 같은 회색을 써서 "Hostveil이 자동으로 하지 않는 일"과
  "아직 아무도 고칠 수 없는 일"이 똑같아 보였습니다. 두 색 모두 긴급도와
  관계가 없으므로 심각도 색 대신 채도가 낮은 색을 썼습니다. 심각도 색과
  같은 대비 하한 테스트와 256색 충돌 테스트를 통과해야 합니다. 대시보드에는
  정렬 가능한 발견 항목 목록, 일괄 Fix의 항목별 진행 창, 더 명확한 확인·결과
  창이 추가됐습니다. 진행 창은 새 `POST /api/fix/one`을 쓰며, 적용 대상
  판단은 `Engine.ApplyOne`을 통해 일괄 경로와 같은 규칙을 따릅니다.
* **demo:** AI 공급자 환경 변수를 데모 VM으로 넘깁니다. `demo/run.sh`는
  git에 올라가지 않는 `demo/.env`가 있으면 읽어서(`demo/.env.example`
  참고), 알려진 공급자 변수를 `scan`과 `web`에 전달합니다.
  `vagrant ssh -c`는 호스트 환경을 스스로 넘기지 않습니다.

### 버그 수정

* **model:** Auto 조치 유형의 표시 이름을 모든 곳에서 "Auto-fix" 대신
  "Auto"로 통일했습니다. 네 유형 중 유일한 합성어였고, 버튼
  이름처럼 읽혔습니다.
* **docs:** 웹사이트와 두 README가 8월 측정 대신 9월 11일 최종 측정을
  인용합니다. Hostveil 28 → 58, Lynis 57 → 79, Docker 브리지 도달성
  6 → 1, 롤백 충실도 25/28입니다. 복원되지 않은 경로 세 곳은 빼지 않고
  이유를 설명했습니다.
* **docs:** `CONTRIBUTING.md`가 golangci-lint를 `go run`으로 실행하라고
  안내하고 있었습니다. 이 툴체인에서는 실행이 거부되어 아무것도 검사하지
  않습니다. 이제 CI와 같이 릴리스 바이너리를 내려받습니다.
* **site:** 한국어 페이지의 본문 서체를 나눔명조로 바꿨습니다. 가장 긴
  문서 페이지 다섯 개는 한국어
  문장으로 처음부터 다시 썼습니다.

## [3.26.2](https://github.com/seolcu/hostveil/compare/v3.26.1...v3.26.2) (2026-08-31)

### 버그 수정

* **model:** 업스트림 패치가 없는 취약점(`RemediationUnavailable`)에 주던
  할인을 없앴습니다. 예전에는 고정된 나눗값 때문에 조치 가능한 항목의
  4분의 1만 반영됐는데, 이 숫자 4는 점수 모형의 다른 상수들 (HIGH 하나가
  남은 점수의 정확히 절반을 가져가는 기준, 반복 항목의 조화급수 감쇠)
  과 달리 그럴 만한 근거가 없었습니다. 이제는 다른 발견 항목과 똑같이
  심각도가 정한 무게를 그대로 냅니다. 그 결과로, 고칠 수 없는 CVE가
  하나라도 있는 호스트는 취약점 축에서 영영 100점에 못 미칠 수 있습니다:
  패치가 있든 없든 위험은 똑같이 실재하기 때문입니다. 이 할인을
  설명하던 문서 페이지도 두 언어 모두 함께 고쳤습니다.

## [3.26.1](https://github.com/seolcu/hostveil/compare/v3.26.0...v3.26.1) (2026-08-31)

### 버그 수정

* **fix:** `proxy.no-scan-jail`의 Fix가 실제로 nginx 로그를 감시하도록
  고쳤습니다. 3.26.0에서는 `[nginx-botsearch]\nenabled = true`만 쓰고
  그 밖에는 아무것도 적지 않았습니다. 실제 fail2ban 프로세스로 확인해
  보니, 문서만 보고 짐작했던 것과 달리 이 설정은 아무것도 감시하지
  않았습니다. `auto` 백엔드는 필터에 `journalmatch`가 정의돼 있으면
  jail 자체 `logpath`보다 systemd 저널을 우선하는데, `nginx-botsearch`가
  바로 그런 필터입니다. nginx는 요청 단위 기록을 저널에 남기지 않으므로
  실제로는 아무것도 잡히지 않았습니다. 이제 Fix는 `backend = auto`를
  항상 명시적으로 적습니다. jail을 로그 파일 감시로 전환시키는 것이
  바로 이 줄입니다. access 로그와 error 로그도 항상 둘 다 적어 둡니다.
  조건부로 생략하는 대신 fail2ban 자체 경로 매크로를 기본값으로
  씁니다. 존재하지 않는 경로에 nginx 자체 404로 응답하는 평범한 vhost는
  정적 파일 조회 단계까지 가지 않아, access 로그에만 기록이 남기
  때문입니다.

## [3.26.0](https://github.com/seolcu/hostveil/compare/v3.25.0...v3.26.0) (2026-08-31)

지금까지 Fix의 득실은 일반론으로만 적혀 있었습니다. 이제 Hostveil은 그 판단을
특정 호스트에 맞춰 내릴 수 있습니다. `hostveil ai-context`는 이 호스트가
어떤 용도인지 한 줄로 저장해 둡니다. `hostveil advise`와 `explain --ai`,
TUI의 `v` 키, 새로 생긴 대시보드 버튼은 이 설명을 읽어, 고칠 수 있는
발견 항목마다 득실을 판단합니다. 원하면 AI 의견도 덧붙습니다. 별도로,
존재하지 않거나 취약한 URL로 반복 접근하는 스캔에 대응하는 기능도
추가됐습니다. fail2ban이 설치돼 있어도 nginx를 감시하도록 켜져 있지 않은
경우를 찾아내, nginx-botsearch 감시 규칙을 켜자고 제안합니다. proxy
영역에 등록된 첫 Fix입니다.

### 새 기능

* **ai:** `hostveil ai-context`와 `hostveil advise`를 추가했습니다. 이제
  Fix의 일반적인 득실을 특정 호스트 사정에 맞춰 판단할 수 있습니다.
  `ai-context`는 호스트를 한 줄로 설명한 문구를 저장합니다(테마·레이아웃
  설정과 같은 상태 디렉터리). `advise [--ai]`는 고칠 수 있는 발견 항목마다
  득실을 나열하고, 원하면 저장된 설명에 비추어 발견 항목별 AI 판단도
  덧붙입니다. `explain --ai`도 이제 같은 설명을 자동으로 읽습니다.
  TUI(`v` 키로 여는 판단 화면, `c` 키로 여는 설명 편집)와 대시보드(Advise
  버튼과 편집 가능한 설명 입력창)에서 모두 쓸 수 있으며, 기본이 로컬
  Ollama이고 아무것도 직접 적용하지 않는 기존 AI 계층 위에 얹었습니다.
* **check:** URL/경로 스캔에 자동으로 대응하지 못하는 리버스 프록시를
  찾아내고 고치는 기능을 추가했습니다. `proxy.no-scan-jail`은 fail2ban은
  설치돼 있지만, 존재하지 않거나 취약한 경로로의 반복 요청을 잡아내는
  업스트림 `nginx-botsearch` 감시 규칙이 꺼져 있을 때 발생합니다. `proxy`
  영역에 등록된 첫 Fix로, fail2ban 자체 기본 차단 시간과 더 긴 차단 시간
  중 하나를 고르는 Review 두 개를 제공하며, 미리보기·적용·롤백을 거치는
  평소 경로 그대로 작은 jail.d 드롭인 파일 하나를 씁니다. 새로운 데몬은
  없습니다. 감시와 차단은 fail2ban이 그대로 맡습니다.

## [3.25.0](https://github.com/seolcu/hostveil/compare/v3.24.0...v3.25.0) (2026-08-30)

이제 Hostveil은 스캔 결과를 터미널을 보지 않는 사람에게도 전달할 수
있습니다. `hostveil export` 명령(TUI와 웹 대시보드에서도 사용 가능)은
결과를 동료에게 보여줄 Markdown, Word, PDF로, 다른 프로그램이 읽을 JSON이나
SARIF로 각각 만들어 줍니다. 등록된 모든 Fix는 이제 이미 안내하던 위험
옆에 실제로 얻는 효과도 함께 적습니다. `bugreport`의 네트워크 전송 경로는
사라지고 로컬 전용 `hostveil diagnostics`가 그 자리를 대신하며, 설치
스크립트에는 색상 출력과 시작 배너가 추가됐습니다.

### 새 기능

* **core:** `hostveil export` 명령을 추가했습니다. 스캔 결과를 JSON,
  SARIF, Markdown, DOCX, PDF로 만들어 줍니다. JSON과 SARIF는
  `scan --json`/`--sarif`와 완전히 같은 결과물로, 다른 프로그램이 읽기
  위한 형식입니다. Markdown, DOCX, PDF는 각 발견 항목과 그 수정 방법을
  쉬운 말로 설명합니다. 결과를 직접 읽거나 동료에게 전달할 때 씁니다.
  DOCX와 PDF는 새 의존성 없이 직접 작성했습니다. SARIF를 만들 때 이미
  같은 선택을 했던 것과 같은 이유입니다. CLI, TUI의 `e` 키(새로 만든
  자유 입력 경로 창 포함), 웹 대시보드의 Export 버튼에서 모두 쓸 수
  있습니다.
* **fix:** 등록된 모든 Fix 동작에 `Benefit`을 추가했습니다. 기존
  `Warning` 옆에 미리보기 화면마다 함께 표시됩니다. 약 봉투가 효능과
  부작용을 나란히 적듯, 실제로 얻는 효과를 위험 옆에 적은 것입니다.
  `model.Finding`은 미리보기를 열기 전부터 추천 Fix의 득실을 담고
  있고, 위의 export 보고서에도 함께 나타납니다. `cve.outdated-image`의
  경고 문구는 이제 태그를 다시 받아오는 것이 CVE 수정을 보장하지도,
  공짜이지도 않다는 점을 분명히 말합니다. 지금 안정적으로 돌아가는
  호스트라면 따져볼 만한 실제 비용입니다.
* **cmd:** `bugreport`를 없애고 로컬 전용 `hostveil diagnostics`로
  대체했습니다. `--send` 네트워크 경로(GitHub API 토큰이나 `gh` CLI가
  보고서 전송 시점을 정하던 방식) 자체를 없앴습니다. `diagnostics`는
  버전, OS, 최근 크래시, 마지막 스캔 요약을 파일 하나로 모으고,
  운영자가 직접 이슈에 붙여 넣습니다.
* **install:** 설치 스크립트의 오류·성공·경고 줄에 색을 입혔습니다
  (터미널 여부와 `NO_COLOR`를 확인하며, CLI가 쓰는 팔레트와 같습니다).
  설치를 시작하기 전에 무엇을 설치하는지 알려주는 짧은 배너도
  추가했습니다.

### 버그 수정

* **sitegen:** 한국어 사이트의 checks 페이지에서 Fix 열 링크를
  연결했습니다. 링크를 다시 쓰는 정규식이 영어 "Auto-fix"/"Review"
  라벨에 고정되어 있어서, 영어 페이지에서는 클릭하면 열리던 Fix
  상세가 한국어 페이지에서는 아무 반응이 없었습니다.

## [3.24.0](https://github.com/seolcu/hostveil/compare/v3.23.0...v3.24.0) (2026-08-20)

체커나 fix 밖에서 일어나는 panic은 지금까지 갈 곳이 없었습니다. 지켜보던
터미널에 Go 스택이 그대로 찍히고, 나중에 그걸 모아서 보고할 방법도
없었습니다. 이제는 모든 recover 지점이 크래시 기록을 로컬에 남깁니다.
체커 자신의 recover가 닿지 못하는 두 곳, CVE 스캐너의 병렬 이미지 스캔과
웹 대시보드의 백그라운드 스캔에도 각자 recover가 붙었습니다. 새로 생긴
`hostveil bugreport` 명령은 그 기록과 가려진 스캔 요약을 리포트로
묶습니다. 리포트는 로컬에서 미리 보여 주고, `--send`와 명시적인 확인을
거쳤을 때만 전송합니다.

### 새 기능

* **cmd:** CLI 전체에 크래시 복구를 추가하고 `hostveil bugreport`를 새로
  만들었습니다. 최근 크래시 트레이스와 마지막으로 저장된 스캔의 점수·영역
  상태·발견 항목 ID/심각도를 리포트로 묶습니다. 발견 항목의 설명이나
  근거는 담지 않습니다. 전송은 선택 사항이며 `--send`와 확인을 거쳐야
  하고, `HOSTVEIL_GITHUB_TOKEN`, 이미 인증된 `gh` CLI, 또는 로컬 파일과
  직접 이슈를 여는 안내 중 하나로 이루어집니다. Hostveil이 자체 수집
  서버를 두는 일은 없습니다
  ([#787](https://github.com/seolcu/hostveil/issues/787)).

## [3.23.0](https://github.com/seolcu/hostveil/compare/v3.22.0...v3.23.0) (2026-08-20)

검사 페이지에 이제 각 fix가 실제로 무엇을 하는지 설명이 붙었고, 그 항목을
가리키는 표에서 바로 연결됩니다. 마케팅 사이트는 유일하게 그라데이션이
있던 띠를 걷어내고, 문서에 이미 고정돼 있는 수치로 그리는 차트 컴포넌트로
바꿨습니다. 나머지는 버그 수정 둘입니다. Review 일괄 적용 화면에서
`firewall.inactive` 옆에는 자세한 경고가 뜨는데 sshd를 재시작할 수 있고
롤백 체크포인트도 없는 패키지 업그레이드 옆에는 아무 경고도 없었고, compose
편집기가 다시 읽어들일 수 없는 yaml.v3 재인코딩 결과를 그대로 믿고
있었습니다.

### 새 기능

* **sitegen:** 검사 페이지에 "각 fix가 하는 일" 섹션을 생성합니다. fix
  레지스트리에서 생성 시점에 바로 렌더링하므로, `Label`/`Warning` 문구를
  고치고 `go run ./cmd/sitegen`을 깜빡하면 오래된 설명을 그대로 배포하는
  대신 CI가 실패합니다 ([#785](https://github.com/seolcu/hostveil/issues/785)).
  검사 표의 Fix 열도 해당 항목으로 연결했습니다. 링크는 매 생성마다
  레지스트리와 다시 대조하며, 행에 적힌 라벨을 그대로 믿지 않습니다
  ([#786](https://github.com/seolcu/hostveil/issues/786)).
* **site:** 유일하게 그라데이션이 들어가 있던 `.split-section`/
  `.install-section` 크림색 띠를 어두운 팔레트로 바꿨습니다. 실제 수치로
  그리는 "레저 바" 차트 컴포넌트도 새로 추가했습니다. 홈페이지의 적용
  전/후 수치, 검사 페이지의 Auto/Review/Manual 비율, 측정 페이지의 5단계
  점수 추이 모두 테스트로 값이 고정돼 있습니다
  ([#778](https://github.com/seolcu/hostveil/issues/778)).

### 버그 수정

* **fix:** exec 기반 Review fix 전체에 경고를 답니다. 그동안은 firewall
  쪽 fix만 자세한 경고를 달고 있었고, 패키지 업그레이드나 강화 패키지
  설치 열 개, 자동 업데이트 설치 프로그램 둘 다 경고 없이 미리보기됐습니다.
  `firewall.inactive`/`firewall.default-allow`에도 나머지 레지스트리가
  이미 갖고 있던 실제 검사기 왕복 테스트를 추가했습니다
  ([#783](https://github.com/seolcu/hostveil/issues/783)).
* **compose:** 재인코딩 결과를 다시 읽을 수 있는지 확인한 뒤에야 신뢰하도록
  고쳤습니다. `Doc.Bytes()`는 yaml.v3의 전체 재인코딩 결과가 다시 로드
  가능한지 확인하지 않고 그대로 믿고 있었는데, 퍼징으로 파싱은 되지만
  그대로 다시 쓸 수는 없는 입력을 찾아냈습니다
  ([#782](https://github.com/seolcu/hostveil/issues/782)).

## [3.22.0](https://github.com/seolcu/hostveil/compare/v3.21.0...v3.22.0) (2026-08-19)

이번 주기에는 등록된 검사 항목이 거의 두 배로 늘었습니다. Lynis 기준에 맞춘
커널·계정·패키지·Redis 검사가 새로 들어왔고, 리버스 프록시 영역이 생겼고,
기존 항목 중 상당수가 Review에서 Auto로 승격됐습니다. `explain --ai`는 더 이상
로컬 Ollama만 써야 하는 게 아닙니다. 나머지는 버그 수정입니다. 컨테이너가 자기
소유도 아닌 방화벽을 가진 것처럼 채점되고 있었고, 권한이 필요한 여러 파일 경로가
실제로 있는 것 대신 경로 이름 자체를 믿고 있었고, 느린 스캔이나 느린 fix 적용
중에는 두 UI 모두 화면에 아무것도 알려 주지 않은 채 조용해졌습니다.

### 새 기능

* **fix:** 검사기 자신의 판단이 다른 형제 항목보다 느슨했던 Review 항목 넷을
  Auto로 승격합니다 (`accounts.default-umask`, `ssh.tcpkeepalive`,
  `ssh.clientaliveinterval`, `ports.redis-protected-mode`). 그리고 기존
  fix 메커니즘을 재사용해 Manual이던 항목 일곱을 Review로 등록합니다.
  비밀번호가 빈 계정은 `passwd -l`로 잠그고, `firewall.default-allow`는
  `firewall.inactive`가 쓰던 방식을 그대로 재사용하고, systemd 강화 플래그
  다섯은 이미 있는 범용 드롭인 fix 빌더를 재사용합니다
  ([#774](https://github.com/seolcu/hostveil/issues/774)).
* **ai:** `explain --ai`가 이제 Anthropic이나 OpenAI 호환 API 어디에든 물어볼
  수 있습니다. `HOSTVEIL_AI_PROVIDER=anthropic` 또는
  `HOSTVEIL_AI_PROVIDER=openai`로 고르면 됩니다. 로컬 모델을 제대로 돌리기
  어려운 호스트를 위한 선택지입니다. 기본값은 여전히 Ollama이고, 제공자를
  명시적으로 지정하지 않으면 아무것도 호스트 밖으로 나가지 않습니다. 새 제공자
  둘 다 Anthropic SDK 대신 순수 HTTP로 통신합니다. 이 도구의 나머지 부분이
  지켜 온 무의존성을 그대로 유지하기 위해서입니다.
* **check:** Lynis 기준에 맞춰 SSH·계정·패키지·커널 모듈·컴파일러·Redis 검사와
  fix를 추가해 강화 커버리지를 끌어올립니다. 밀린 보안 업데이트를 20분까지
  기다리는 패키지 작업 타임아웃과 함께 실행 가능한 fix로 승격시켰습니다.
  등록된 검사 항목은 이제 174개입니다 (Auto 71, Review 49, Manual/Unavailable
  54). 시딩된 Ubuntu 측정 VM에서 Auto와 Review fix를 적용하고 활성화한 뒤
  Lynis 자체 점수가 57에서 81로 올랐습니다
  ([#771](https://github.com/seolcu/hostveil/issues/771)).
* **check:** Lynis 기준 커널 검사를 한 차례 더 추가합니다. 되돌릴 수 있는
  드롭인 fix가 딸린 sysctl 검사 17개와 FILE-7524 권한 검사·fix 8개입니다.
  토폴로지에 따라 값이 달라지는 sysctl은 Review로 남기고, 모호할 게 없는
  영구 편집만 Auto로 승격했습니다. 카탈로그는 136개 항목에 이르렀습니다
  (Auto 60, Review 21, Manual 54, Unavailable 1). 업스트림 Lynis로 측정한
  깨끗한 Ubuntu 24.04 VM에서 Auto fix를 활성화한 뒤 점수가 66에서 71로
  올랐습니다.
* **check:** 강화 커버리지를 정적 검사 항목 78개에서 111개로 넓힙니다. 자동
  적용 권한 fix 8개와 Review 단계를 거치는 SSH/sysctl fix 12개를 추가했고,
  자동화가 안전하지 않은 곳마다 이유를 명시한 계정·Compose·systemd 탐지를
  새로 넣었습니다
  ([#769](https://github.com/seolcu/hostveil/issues/769)).
* **check:** 리버스 프록시 영역을 새로 추가합니다. 자체 호스팅하는 사람이
  가장 흔히 갖고 있으면서도 가장 점검받지 않는 구성 요소이기 때문입니다.
  Hostveil이 살펴보는 다른 모든 것은 443에서 응답하는 무언가의 뒤에
  있습니다. 패키지로 설치한 nginx는 `sshd_config`에서 배운 방식 그대로
  `include`를 따라가며 읽고, 컨테이너로 띄운 Traefik은 컨테이너 영역이 이미
  찾아낸 Compose 파일에서 읽습니다. 명확하고 모호하지 않은 항목 셋을
  새로 냈습니다. 인증 없는 Traefik 대시보드, 폐기된 TLS 프로토콜, 디렉터리
  목록 노출입니다. 나머지 셋(평문 HTTP, 보안 헤더 누락, 인증서)은 패키지
  자체 문서에 이유를 적고 의도적으로 제외했습니다. 채점 축 여섯 개가 한
  점씩 내주어 새 축의 자리를 만들었고, 점수 페이지가 이름까지 붙여 가며
  주장하는 동점 관계는 하나도 깨지지 않았습니다
  ([#764](https://github.com/seolcu/hostveil/issues/764)).

### 버그 수정

* **ui:** 대시보드는 리스너를 열기도 전에 첫 스캔을 동기적으로 실행했습니다.
  그래서 화면에 찍힌 주소로 들어가도 첫 스캔이 끝날 때까지, 이미지가 많은
  호스트라면 몇 분 동안, 아무것도 응답하지 않았습니다. 이제는 리스너를 바로
  열고 그 스캔을 재스캔과 똑같이 추적되는 백그라운드 작업으로 돌립니다.
  페이지도 로드되는 순간부터 재스캔 때와 같은 도메인별 진행 상황을
  실시간으로 보여줍니다. TUI에는 거울처럼 반대편 문제가 있었습니다. fix를
  확정하면(Review 미리보기에서 y, 또는 일괄 적용의 a) 엔진이 최종 답을 줄
  때까지 화면이 직전 프레임에 멈춰 있었는데, 적용 후 해당 영역 전체를
  다시 검사하는 Review fix라면(cve.* 항목이 Trivy를 다시 돌리는 경우처럼)
  몇 분이 걸릴 수도 있었습니다. 이제는 키를 누른 순간 바로 경과 시간이
  실시간으로 올라가는 화면을 보여줍니다
  ([#776](https://github.com/seolcu/hostveil/issues/776)).
* **ui:** TUI의 선택적 after-fixes 라벨을 좁은 터미널에서 통째로 보여주거나
  아예 생략하도록 고쳤습니다. 대시보드의 rail 레이아웃이 모바일에서
  접힐 때 도메인 축이 사라지던 것도 복원했습니다. 데모 포트 8787이
  충돌하면 오래된 libvirt SSH 포워딩과 뒤섞여 엉뚱하게 동작하는 대신
  바로 거부하도록 했습니다
  ([#773](https://github.com/seolcu/hostveil/issues/773)).
* **core:** 권한이 필요한 파일 읽기·쓰기·chmod·체크포인트·롤백을 심볼릭
  링크 우회와 동시 파일 교체로부터 강화했습니다. fix는 이제 자신이 다룰
  입력이 그 밑에서 바뀌었으면 낡은 상태로 밀어붙이는 대신 멈추고 재스캔을
  요구합니다. 자체 업데이트 메타데이터와 아카이브는 쓰기 전에 검증하고,
  설치 스크립트는 패키지 매니저가 설치한 버전을 덮어쓰지 않으면서 검증된
  정확한 바이너리만 배치합니다. Ollama 응답과 출처도 범위를 제한하고
  검증합니다. 안전하지 않거나 형식이 잘못된 입력을 거부하게 된 것 말고는
  기존 동작이 달라지지 않았습니다
  ([#772](https://github.com/seolcu/hostveil/issues/772)).
* **check:** 컨테이너가 자기 것도 아닌 방화벽을 가진 것처럼 채점되고
  있었습니다. 포트가 응답할지 결정하는 방화벽은 호스트 소유이고 컨테이너
  안에서는 애초에 보이지 않는데, 스캔을 돌린 적 있는 컨테이너라면 어디든
  안에서 손댈 수도 없는 방화벽에 대해 Hostveil이 가장 심각한 등급의 항목을
  띄우고 있었습니다. 더 나쁜 쪽은 커널 강화 Review fix였습니다.
  `/etc/sysctl.d`를 컨테이너 안에 써 놓고 성공했다고 보고했지만, 그 값을
  실제로 갖고 있는 호스트 커널에는 끝내 닿지 않았습니다.
  `platform.ContainerRuntime`이 한 번 물어보고 그 답을 필요한 모든
  검사기가 공유하도록 했습니다. 방화벽 영역은 이제 건너뛰고(N/A) sysctl
  fix는 Manual로 내려갑니다. 컨테이너가 실제로 감사 대상 호스트 그 자체인
  경우를 위해 `HOSTVEIL_ASSUME_HOST=1`로 둘 다 되돌릴 수 있습니다
  ([#761](https://github.com/seolcu/hostveil/issues/761)).
* **site:** 한국어 페이지는 지금까지 쭉 모노스페이스 대체 글꼴로 그려지고
  있었습니다. Georgia에도 모노스페이스 스택에도 한글 글리프가 없는데,
  둘 다 어떤 배포판도 등록하지 않는 폰트 이름을 요청하고 있었기
  때문입니다. 새로 만든 한국어 전용 스타일시트는 이제 본문에 Noto Serif
  KR을, 라틴
  디자인이 모노스페이스로 그리던 자리에 Noto Sans KR을 씁니다. 각각
  `unicode-range`로 한글 블록에만 걸어 두어 영어 페이지는 이 중 아무것도
  내려받지 않고, 두 문자 체계 사이에서 그대로 옮겨지지 않는 줄 간격·자간·
  줄바꿈 규칙도 함께 손봤습니다
  ([#767](https://github.com/seolcu/hostveil/issues/767)).
* **site:** 리버스 프록시 문서가 새로 들여온 한글 음절 다섯 개(`듦`, `줬`,
  `즘`, `폈`, `폐`)가 배포된 글꼴 서브셋 범위 밖에 있어
  `TestEveryKoreanSyllableOnTheSiteHasAGlyph`가 실패하고 있었습니다.
  서브셋을 다시 빌드해 다섯 글자를 채웠습니다
  ([#768](https://github.com/seolcu/hostveil/issues/768)).

## [3.21.0](https://github.com/seolcu/hostveil/compare/v3.20.2...v3.21.0) (2026-08-16)

실제 서버에서 보낸 오후 하나로 발견 항목 둘이 바뀌었습니다. 하나는 Hostveil이
한 번도 찾아본 적 없던 것이고, 하나는 그렇지 않은 호스트에 대고 보고하고 있던
것입니다.

### 새 기능

* **check:** sudo가 비밀번호 없이 root를 내줄 수 있는데, 아무도 보지 않았습니다
  ([#753](https://github.com/seolcu/hostveil/issues/753)). 계정 영역은 누가
  root가 될 수 있는지를 두 번 물었습니다. 두 번째 UID 0과 빈 비밀번호입니다.
  그런데 사람들이 실제로 부딪히는 경로를 놓치고 있었습니다. 클라우드와 VM
  이미지는 첫 로그인이 되도록 `NOPASSWD: ALL`을 넣어 두고, 그건 대개 몇 년 뒤에도
  그대로 있습니다. 그 계정의 SSH 키를 쥔 사람은 두 번째 자격 증명 없이 즉시
  root입니다.

  sudoers를 읽는 대신 sudo에게 물어봅니다. 그 설정에는 별칭이 있고, LDAP로
  해석될 수도 있는 그룹 지정이 있고, 넷그룹과 include 순서가
  있습니다. 그 전부를 거쳐 실효 값을 다시 유도하는 것은
  `internal/compose.Discover`가 보여 주려고 존재하는 바로 그 실수입니다. 그리고
  제한 없는 경우만 표시합니다. 이름 붙은 명령 하나에 걸린 `NOPASSWD` 규칙은
  평범한 운영입니다.

  뻔한 구현이 틀리는 지점이 셋이고, 각각 그 지점에서 실패하는 테스트가 있습니다.
  한 권한 줄 안에서 `NOPASSWD`는 뒤에 `PASSWD`가 나와 프롬프트를 되살릴 때까지
  유지됩니다. `Defaults !authenticate`는 호스트의 모든 규칙에서 비밀번호를 끄는데
  권한 줄에는 그렇다는 태그가 없습니다. 그리고 `sudo -l -U 누군가`는 sudo 권한이
  아예 없는 계정에 대해서도, "root가 아니면 `-U`를 못 쓴다"에 대해서도 0이 아닌
  값으로 끝나서 상태만으로는 구분되지 않습니다. 그래서 답을 아는 root를 먼저
  물어봅니다. 그 대조 실행이 없으면 root 아닌 스캔이, 물어볼 기회조차 얻지 못한
  채로 "비밀번호 없이 root가 될 수 있는 사람은 없다"고 보고합니다.

  판단해서 수동입니다. 이미지가 그 규칙을 넣어 둔 것은 그 계정에 비밀번호가 없기
  때문이고, 그래서 규칙을 떼면 그 계정이 sudo를 아예 못 쓰게 될 수 있습니다.

### 버그 수정

* **platform:** Debian에서 돌고 있는 ufw가 방화벽 없음으로 읽혔습니다
  ([#755](https://github.com/seolcu/hostveil/issues/755)). Debian은 root가 아닌
  사용자의 `PATH`에서 sbin을 뺐고, `ufw`와 `nft`와 `iptables`는 전부
  `/usr/sbin`에 있습니다. 그래서 설치돼 돌고 있는 방화벽에 대해
  `exec.LookPath`가 실패했고, 방화벽 영역은 찾지 못한 프런트엔드를 설치되지 않은
  것으로 읽었고, 프런트엔드가 전부 없는 것을 "활성 방화벽 없음"으로 읽었습니다.
  이미 돌고 있는 방화벽을 설치하라는, 이 도구에서 가장 심각한 등급의 발견 항목을
  호스트에 건넨 셈입니다. 포트 영역도 같은 실수 위에서 자기 발견 항목을 하나 더
  냈습니다.

  같은 기계에서 몇 분 사이에, 권한 없이는 High 하나와 함께 50/100, root로는
  100/100 깨끗함이었습니다. Hostveil은 자동으로 권한을 올리기 때문에 지금까지
  보이지 않았습니다. `HOSTVEIL_NO_SUDO=1`은 스크립트와 CI를 위해 문서화돼 있고,
  권한 상승은 실패할 수 있고, 컨테이너는 nobody로 돌 수 있습니다.

  `LookPath`가 관리자 디렉터리로 물러나 찾습니다. 경로의 뒤에 붙이고,
  구분자가 들어간 이름에는 적용하지 않습니다. 바이너리를 찾는 것이 수정의
  전부입니다. 탐침은 나머지 절반에 대해서는 이미 조심스러웠기 때문에, 읽을 수
  없는 ufw는 이제 확인하지 못한 영역으로 보고합니다.

### 문서

* **measurements:** 공개된 실측이 열한 릴리스나 낡아 있었고, 3.20.2에서 다시
  측정했습니다 ([#754](https://github.com/seolcu/hostveil/issues/754)). 아울러
  실행한 아키텍처와 무엇을 심었는지에 대한 명세를 기록한 첫 실행입니다. 두 필드
  모두 만들어져 있었지만 결과물을 낸 적이 없었고, 그래서 이전 릴리스는 페이지의
  아키텍처 주장을 고치는 대신 *지워야* 했습니다.

  같은 씨앗인데 점수가 40에서 29로 내려갔고, 페이지가 그 이유를 말합니다.
  Hostveil이 더 많이 찾아냈고, 3.20.1이 기록만 되고 발효되지 않은 수정을 자기
  공으로 세는 것을 그만뒀기 때문입니다. 수치 검사가 볼 수 없는 산문 주장 셋이
  사실이 아니게 돼 있었고 바로잡았습니다. 그중 "모든 숫자가 시작한 자리로
  돌아왔다"는 흥미로운 방식으로 틀려 있었습니다. 방화벽을 켜는 것은 체크포인트가
  없어서 ufw가 롤백을 살아남고, 컨테이너가 공개한 포트 다섯 개는 그것을
  *통과해서* 응답합니다. `firewall.docker-bypass`가, 그것을 한 번도 들어본 적
  없는 계측기 안에서 스스로를 증명한 셈입니다.

* 이 저장소가 스스로에 대해 증명할 수 있는 것을 공개합니다
  ([#757](https://github.com/seolcu/hostveil/issues/757)). 수정 커버리지는 릴리스
  노트 안에만 있었고, 테스트 체계는 어느 README에도 어느 페이지에도 없었고,
  취약하게 시드된 VM은 기여자용 안내로만 적혀 있었습니다. 추가한 숫자는 전부
  코드로 계산합니다. 페이지가
  `data-counted="findings.fixable"`을 달고 테스트가 그것을 수정 레지스트리에
  맞춰 풀기 때문에, 수정이 없던 발견 항목에 수정을 등록하면 페이지가 따라 움직일
  때까지 빌드가 깨집니다.

## [3.20.2](https://github.com/seolcu/hostveil/compare/v3.20.1...v3.20.2) (2026-08-16)

공개돼 있었는데 틀린 것들에 대한 릴리스입니다. 웹사이트의 스크린샷이 Hostveil이
낼 수 없는 발견 항목을 보여주고 있었고, 네 페이지가 바이너리와 어긋나 있었고,
내장 도움말에서 플래그 여섯 개가 빠져 있었고, 동아시아 모호 폭 문자를 넓게
그리는 터미널에서는 미터가 배정된 폭의 두 배로 그려지고 있었습니다.

### 버그 수정

* **tui:** 미터와 추세선을 칸 단위로 그립니다
  ([#749](https://github.com/seolcu/hostveil/issues/749)).
  `internal/ui/tui/alignment_test.go`는 3.16부터 "미터는 룬 수로 만들어져서
  `RUNEWIDTH_EASTASIAN`에서는 모든 스트립이 넘친다, 그건 별도 수정"이라며
  스스로를 건너뛰고 있었습니다. 미터를 이루는 글리프가 전부 그 부류라, 축
  레일과 점수 게이지와 도메인 미터가 모두 터미널 밖으로 밀려 나가 잘렸습니다.
  한국어나 일본어 환경의 운영자가 가장 그럴 법한 모드에서요. 추세선도 같은
  문제였는데 그 스킵이 언급하지 않았습니다. 100칸 터미널이 162칸짜리
  스파크라인을 그리고 있었습니다.

  `█`은 모호 폭인데 `░`는 아니라서, 셀 크기 하나로 나누는 방식도 안 됩니다.
  이제 칸 단위로 배치해 두 모드 모두에서 배정된 폭을 정확히 차지합니다.
  테스트 세 개가 속성 대신 좁은 폭 조건을 검사하고 있었고, 그중 하나는
  룬을 칸으로 재고 있었습니다. 바로 그 테스트가 잡으려던 결함이었습니다. 이제
  CI가 레이아웃 패키지를 그 변수와 함께 한 번 더 돌립니다. 어떤 잡도 그러지
  않았다는 것이, 미터가 있던 모든 릴리스를 이 결함이 살아남은 이유입니다.

* **check:** systemd 드롭인은 이겨야 하고, 이건 확인되지 않고 있었습니다
  ([#750](https://github.com/seolcu/hostveil/issues/750)). `systemd.unit(5)`는
  드롭인을 *어느 디렉터리에 있든* 파일명 사전순으로 적용합니다. `/etc`가
  `/usr`를 이긴다는 규칙은 이름이 같은 파일에만 해당합니다. 그래서 벤더의
  `90-vendor.conf`가, 3.20.0부터 `systemd.no-new-privileges`가 써 온
  `50-hostveil.conf`를 이겼습니다. 지는 드롭인은 `persistSysctl`이 막으려고
  존재하는 바로 그 결과입니다. 파일은 생기고, 수정은 성공을 보고하고,
  체크포인트도 남는데, 값은 다음 `daemon-reload`에 되돌아옵니다.

  이제 점검기가 `DropInPaths`를 읽어, systemd가 실제로 읽어들인 모든 드롭인
  뒤에 오도록 파일명을 정합니다. 그 파일들의 내용이 무엇이든 이깁니다. 이길 수
  있는 이름이 없으면 제안할 것도 없습니다. 수정은 거절하고, 해당 항목의 안내가
  실제로 결정권을 가진 드롭인을 알려 줍니다. 모순 하나도 정리됩니다:
  `dockerd.socket-world-writable`은 우선순위를 해석하지 못한다는 이유로 거절돼
  있었는데, 정작 이 도메인은 묻지도 않고 쓰고 있었습니다.

* **cmd:** 내장 도움말이 바이너리와 어긋나 있었습니다
  ([#742](https://github.com/seolcu/hostveil/issues/742)). `fix --review`,
  `history --scans`, `update --yes`, `uninstall --yes`,
  `HOSTVEIL_NO_UPDATE_CHECK`, 종료 코드 10이 전부 빠져 있었고, `--all` 줄은
  검토 수정을 건드리지 않는다고 했는데 `--review`가 그걸 사실이 아니게 만든
  뒤였습니다. `update`와 `uninstall`에는 플래그 항목 자체가 없었습니다. 사이트의
  플래그 표는 오래전부터 실제 플래그 집합에 고정돼 있었는데, 도움말은 손으로 쓴
  네 개짜리 목록에 고정돼 있었습니다. 이제 둘 다 같은 출처를 따릅니다.

* **docs:** 공개된 스크린샷이 Hostveil이 낼 수 없는 발견 항목을 보여주고
  있었습니다 ([#740](https://github.com/seolcu/hostveil/issues/740)).
  웹사이트와 두 README 맨 위에 있는 `site/assets/tui.png`가 `ssh.maxauth`(진짜
  id는 `ssh.maxauthtries`)와, 발견 항목이 아예 아닌 `fileperms.envfile`을
  보여주고 있었습니다. 전체 모드 픽스처에 네 개가 더 있었습니다.
  `TestSiteFrameIsCurrent`는 그림이 그것을 그린 코드와 일치하는지를 고정할 뿐,
  그림이 말하는 내용이 참인지는 보지 않습니다. 어떤 테스트도 id를 읽지
  않았습니다. 이제 읽습니다. 독자에게 닿는 모든 픽스처에 대해서요.

* **docs:** 바이너리와 어긋나던 페이지들
  ([#741](https://github.com/seolcu/hostveil/issues/741)). 공개된 두 페이지가
  서로 반대되는 업그레이드 안내를 하고 있었고, README 쪽 경로는 `.deb`나
  `.rpm` 설치를 어긋난 상태로 만들 수 있었습니다. `hostveil update`는 3.18에
  나왔는데 어느 README에도 없었습니다. `cli.html`은 실행하면 종료 코드 2가 나는
  `-o` 플래그를 문서화하고 있었습니다. 네 페이지가 `fix --all --review`를
  부정했고, 그중 README는 두 섹션 간격으로 자기모순이었습니다. 환경 변수 표의 행
  다섯 개가 4열 표에 셀 2개만 갖고 있어서 설명이 엉뚱한 열에 렌더됐습니다. 양쪽
  언어 모두에서요. AGENTS.md는 퍼즈 타깃 다섯 개 중 셋만 적고 있었습니다.

### 문서

* **site:** 변경 이력이 웹사이트에 올라갔습니다
  ([#739](https://github.com/seolcu/hostveil/issues/739)). 양쪽 언어로, 그리고
  손으로 쓰는 대신 `CHANGELOG.md`에서 생성하므로 페이지가 파일과 다른 말을 할 수
  없습니다. Markdown 의존성은 추가하지 않았습니다. 변환기는 파일이 쓰는 문법만
  구현하고, 렌더할 수 없는 것을 만나면 파일과 줄 번호를 대며 빌드를 실패시킵니다.

* **site:** 사람들이 설치하는 자리의 공급망 무결성과, Lynis 질문
  ([#745](https://github.com/seolcu/hostveil/issues/745)). 모든 릴리스가
  아카이브마다 SBOM과 서명된 프로버넌스 증명을 담는데, 웹사이트는 CLI 레퍼런스
  바깥에서 둘 다 언급한 적이 없었습니다. 이제 설치 페이지가 체크섬이 증명하는
  것과 증명하지 못하는 것, 그리고 증명이 더해 주는 것을 말합니다. FAQ는 Lynis나
  CIS 벤치마크와 무엇이 다른지 답합니다: 그것들에게 *측정당함*으로써요.

* README가 영어로 시작하고 근거를 앞세웁니다
  ([#746](https://github.com/seolcu/hostveil/issues/746)). Lynis와 CIS Docker
  벤치마크와 호스트 밖 포트 스캔에 대한 실측이 점수 섹션 아래 H3로 65% 지점에
  있었습니다. 이제 접힌 부분 바로 아래 H2입니다. 영어 독자가 처음 만나는 내용이
  번역되지 않은 한국어 수상 문구였습니다. 이제 `CITATION.cff`가 이미 쓰고 있던
  표현 그대로 영어로 적혀 있습니다.

* 3.20.1이 바꾼 것을, 사람들이 찾아볼 자리에
  ([#743](https://github.com/seolcu/hostveil/issues/743)). `Match` 블록 관련
  변경이 문서 없이 나갔고, 평범한 `Match User`가 있는 호스트는 업그레이드하면
  Degraded가 됩니다. `Pending`은 한 문단뿐이었습니다. 둘 다 독자가 실제로 닿는
  페이지들에 적었고, 매일 나가는 업데이트 확인도 README에 밝혔습니다. 아무것도
  호스트를 떠나지 않는다고 하면서 그건 한 번도 언급하지 않았거든요.

* **site:** sitemap과 robots.txt와 링크 카드
  ([#744](https://github.com/seolcu/hostveil/issues/744)). 렌더 루프가 이미
  계산하는 URL에서 생성합니다. `<lastmod>`는 없습니다. 비결정적이거나
  거짓이거든요.

* 소셜 프리뷰 카드와, 주인이 있는 메타데이터
  ([#747](https://github.com/seolcu/hostveil/issues/747),
  [#748](https://github.com/seolcu/hostveil/issues/748)). 저장소에 토픽이 하나도
  없어서 어떤 토픽 페이지에도 나타나지 않았습니다. 이제 `CITATION.cff`의
  키워드가 그 목록이고, 카드는 사이트 자신의 팔레트와 제품 마크의 기하로
  그렸습니다.

## [3.20.1](https://github.com/seolcu/hostveil/compare/v3.20.0...v3.20.1) (2026-08-15)

틀린 것 세 가지, 그중 둘은 공개돼 있던 것입니다. 호스트가 아직 보지도 못한
수정을 인정하던 점수, 자기가 측정했다는 실측치와 어긋나던 공개 수치 네 개,
그리고 `Match` 블록에서 말없이 끝나던 SSH 감사입니다.

### 버그 수정

* **core:** 아직 적용되지 않은 수정은 점수에 반영되지 않습니다
  ([#735](https://github.com/seolcu/hostveil/issues/735)). `applyFix`가
  *호스트를 확인하기도 전에* 항목을 수정됨으로 표시하고 점수를 다시 매겼고,
  `ApplyFix`는 그 뒤에야 재점검했습니다. 그래서 "해당 항목이 아직 그대로
  보고됩니다"라는 메시지가, 이미 그 수정을 인정해 올라간 점수 밑에 찍혔습니다.
  Debian 컨테이너에서 실제 바이너리로 측정한 결과, `sysctl.ptrace-scope`
  드롭인을 적용하자 `/proc/sys`는 전혀 바뀌지 않았는데도 점수가 78 → 80으로
  움직였습니다. 커널이 읽지도 않은 파일을 쓴 대가로 2점입니다.

  `model.Finding.Pending`이 "적용됨"과 "실제로 적용 중"을 분리합니다. 변경이
  호스트에 닿을 때까지 해당 항목은 계속 감점되고, `Fixed`는 "Hostveil이 뭔가를
  적용했다"는 뜻을 그대로 유지합니다: 일괄 적용이 같은 수정을 두 번 하지 않는
  것이 이 구분 덕분입니다. 위험이 아직 서 있는지는 `Finding.Active`에,
  일괄 적용이 손댈 대상인지는 `IsAutoFixable`에 물어보면 됩니다.

  Pending은 `fix.Action.TakesEffectOn`, 즉 수정 스스로의 선언에서 나옵니다.
  그래서 재점검을 하지 않는 일괄 경로도 단건 경로와 같은 답에 도달합니다.
  `VerifyStillPresent`는 이를 승격시키지만 `VerifyUnavailable`은 그러지
  않습니다. "확인할 수 없었다"는 증거가 아니고, 그것을 증거로 치면 재점검이
  재점검하지 않는 쪽보다 비관적이 되어: 하나씩 적용한 사람이 `fix --all`을
  돌린 사람보다 낮은 점수를 받게 됩니다.

  `persistSysctl`에 진작 있었어야 할 `TakesEffectOn`을 붙였습니다. sysctl
  점검기는 `/proc/sys`를 읽는데 수정은 드롭인 파일을 씁니다. 이 필드가 존재하는
  이유가 바로 그 "산출물과 판정 근거의 불일치"인데, 그 사실이 아무것도 손댈 수
  없는 `Warning` 문구 안에 갇혀 있었습니다.

  컨테이너가 많은 호스트에서 `fix --all`은 이제 적용한 내역 옆에 움직이지 않은
  점수를 함께 보고합니다. 그래서 `BatchOutcome`이 어떤 수정이 무엇을 기다리고
  있는지 밝힙니다: 이 문장이 없으면 부정직한 숫자를 설명 불가능한 숫자로
  바꾸는 셈이 됩니다.

  `dockerd` 관련 기록은 지우지 않고 다시 썼습니다. "점수 문제는 해결되지
  않았다"가 이 도메인의 공통 사유였고 이제 해결됐지만, 그렇다고 일곱 항목 중
  어느 하나도 풀리지 않습니다. 다섯은 `daemon.json`에 키를 추가하거나 삭제해야
  하는데 `internal/json5`는 이미 있는 값만 바꾸고, 나머지 둘은 애초에 점수에
  기대고 있지 않았습니다. `socket-world-writable`은 사유가 실제로 무너진
  유일한 항목이고, 그 자리에는 드롭인 우선순위 문제와 `Manual` 선언이 대신
  서 있습니다.

  이 변경은 적용 직후부터 다음 스캔까지의 점수만 바로잡습니다. 새 스캔은 점검기
  결과로 항목을 다시 만들기 때문에 공개된 실측치는 그대로입니다: 측정 하네스는
  매 단계마다 새로 스캔합니다.

* **docs:** 어떤 검사도 읽지 않던 수치들
  ([#736](https://github.com/seolcu/hostveil/issues/736)).
  `measurements.html`은 모든 수치가 커밋된 실측 파일에 고정돼 있고, 그 검사는
  두 번이나 확장됐지만 매번 파일 하나만 읽었습니다. 랜딩 페이지와 README 두
  개는 같은 숫자를 아무 검사 없이 공개하고 있었고, 결국 어긋났습니다. 페이지는
  자기가 **4**로 고정해 둔 값 두 문단 아래에서 "Lynis 경고 **셋** 중 둘"이라고
  말했고, README들은 최신 실측 표 바로 옆에 v3.13.0 수치(체크포인트 33개에 걸쳐
  5개 중 5개, 검토 수정 17건 중 8건)를 달고 있었습니다: 이번 실측은 37개에
  걸쳐 6개 중 6개, 16건 중 7건입니다. 그리고
  [#731](https://github.com/seolcu/hostveil/issues/731)이 "어떤 실측도
  `host.arch`를 기록하지 않는다"는 이유로 페이지에서 지운 ARM64 주장이 다른 네
  파일에 그대로 남아 있었습니다.

  아키텍처 검사는 이제 실측을 인용하는 모든 파일을 읽되 코드 블록은 건너뜁니다.
  측정 대상 호스트에 대한 주장과 릴리스 페이지에 있는 파일 이름은 다른
  진술이기 때문입니다. 랜딩 페이지의 대표 수치 네 개에는 `data-measured`가
  붙어 셀 단위로 검사되고, 속성을 붙일 수 없는 서술형 주장은 실측에서 문장을
  만들어 그대로 있는지 확인합니다: 숫자를 말로 풀어써서 자릿수 검색으로도
  걸리지 않던 사이트 섹션 제목까지 포함해서요.

* **check:** `Match` 블록을 못 본 영역으로 보고합니다
  ([#737](https://github.com/seolcu/hostveil/issues/737)). `sshd_config`
  파서는 첫 `Match`에서 멈추면서 아무것도 기록하지 않았습니다. 멈추는 것 자체는
  옳습니다: sshd는 그 지시어들을 조건에 맞는 접속에만 적용하니까요. 문제는
  말없이 멈추는 것입니다. `Match Address 0.0.0.0/0` 다음에
  `PasswordAuthentication yes`가 오면 존재하는 모든 접속에 비밀번호가
  허용되는데, 도메인은 감사가 완료됐다고 보고했고 출력은 그 블록이 없는 같은
  파일과 바이트 단위로 동일했습니다. 이제 Degraded로 보고하면서 어떤 파일에서
  무엇을 보지 못했는지 밝힙니다. 이 정보는 `check.Coverage`를 거치므로, 읽지
  못한 include와 `Match` 블록이 동시에 있는 설정은
  둘 다 보고합니다.
