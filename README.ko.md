<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="site/assets/banner-ko-dark.png">
    <img src="site/assets/banner-ko-light.png" width="640" alt="Hostveil">
  </picture>
</h1>

[English](README.md) · **한국어**

Hostveil은 셀프호스팅 리눅스 서버의 보안 문제를 찾아 쉬운 말로 설명하고 고쳐
주는 도구입니다. 바이너리 하나로 동작하며 설정 파일이나 클라우드 계정이 필요
없습니다. 수정하기 전에 바뀔 내용을 보여 주고, 바꾸는 파일은 백업해 두었다가
명령 한 줄로 되돌립니다.

[![CI](https://github.com/seolcu/hostveil/actions/workflows/ci.yml/badge.svg)](https://github.com/seolcu/hostveil/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/seolcu/hostveil)](https://github.com/seolcu/hostveil/releases/latest)
[![Go Version](https://img.shields.io/github/go-mod/go-version/seolcu/hostveil)](go.mod)
[![License: GPL-3.0](https://img.shields.io/github/license/seolcu/hostveil)](LICENSE)

[웹사이트](https://hostveil.seolcu.com/ko/) · [문서](https://hostveil.seolcu.com/ko/docs/) · [변경 이력](CHANGELOG.ko.md) · [최신 릴리스](https://github.com/seolcu/hostveil/releases/latest)

> 2026-1 Ajou SoftCon 개발부문 최우수상 수상

<p align="center">
  <img src="site/assets/web.png" width="900"
       alt="Hostveil 웹 대시보드: 0–100 보안 점수, 영역별 점수, 심각도로 묶은 발견 항목">
</p>

---

Jellyfin, Nextcloud, 게임 서버, AI 에이전트를 돌리는 홈 서버는 설치할 때의
기본 설정을 그대로 쓰는 경우가 많고, 그중에는 외부에서 누구나 접근할 수 있게
하는 설정도 있습니다. Hostveil은 이런 설정을 찾아 서버에 0점에서 100점 사이의
점수를 매기고, 문제마다 고치는 방법을 제안합니다.

## 서버에 하는 일

- 스캔은 서버를 바꾸지 않습니다. 설정 파일을 읽고 `docker`, `ss`, `systemctl`
  같은 도구로 상태를 확인합니다.
- 수정은 바뀔 내용이나 실행할 명령을 먼저 보여 주고 확인을 받은 뒤 적용합니다.
- 파일을 바꾸기 전에 원본을 백업하며, `hostveil rollback`으로 되돌립니다. 패키지
  설치처럼 명령을 실행하는 수정은 되돌릴 수 없고 `[not reversible]`로 표시합니다.
- `fix --all`은 접속을 끊을 수 있는 수정을 적용하지 않습니다. 하지만
  `fix --all --review`는 SSH 비밀번호 로그인을 끄거나 방화벽을 켜는 수정도
  적용합니다. 실행하기 전에 SSH 키로 로그인할 수 있는지 확인하십시오.

## 설치

```bash
curl -fsSL https://hostveil.seolcu.com/install.sh | bash
```

[최신 릴리스](https://github.com/seolcu/hostveil/releases/latest)에서 패키지를
받아 설치할 수도 있습니다.

```bash
sudo apt install ./hostveil_<version>_linux_amd64.deb   # 또는 dnf install ./hostveil-<version>.x86_64.rpm
```

Go 1.26 이상이 있으면 `main` 브랜치를 직접 빌드할 수 있습니다.

```bash
go install github.com/seolcu/hostveil/cmd/hostveil@main
```

Docker, `iproute2`, Trivy는 없어도 됩니다. 필요한 도구가 없는 영역은 건너뜁니다.
Trivy를 설치하면 알려진 취약점(CVE)도 스캔합니다. 업그레이드와 제거는
`hostveil update`와 `hostveil uninstall`로 합니다.

릴리스에는 체크섬, SBOM, 서명된 빌드 프로버넌스가 있습니다. 내려받은 파일을
검증하는 방법은 [설치](https://hostveil.seolcu.com/ko/docs/installation) 문서에
있습니다.

## 인터페이스

<p align="center">
  <img src="site/assets/tui.png" width="820"
       alt="Hostveil 터미널 UI: 점수와 영역별 점수, 키보드로 다루는 발견 항목 목록">
</p>

- 웹 대시보드(`hostveil serve`): 처음 쓴다면 여기서 시작합니다. 출력된 URL에
  접근 토큰이 들어 있으므로 그대로 엽니다. root로 실행되며 localhost에서만
  접속할 수 있습니다. 다른 컴퓨터에서 보려면 SSH로 포트를 포워딩합니다.
- TUI(`hostveil`): SSH로 접속한 터미널에서 쓰기 좋습니다.
- CLI(`scan`, `fix`, `rollback` 등): 스크립트, cron, CI에서 씁니다.
  `scan --json`은 결과를 JSON으로 출력합니다.

한 곳에서 적용한 수정을 다른 곳에서 되돌릴 수 있습니다. 대시보드는 영어와
한국어로, TUI와 CLI는 영어로 나옵니다.

TUI와 대시보드에서는 `hostveil`(기본값), `onedark`, `gruvbox`, `nord`,
`catppuccin`, `tokyonight` 테마를 쓸 수 있습니다. TUI에서는 `t`를 누르고
대시보드에서는 상태 표시줄에서 고릅니다. `--theme`이나 `HOSTVEIL_THEME`으로
지정할 수도 있습니다.

터미널에서 [Nerd Font](https://www.nerdfonts.com/)를 쓴다면 `--glyphs nerd`나
`HOSTVEIL_GLYPHS=nerd`로 TUI와 `scan`의 기호를 아이콘으로 바꿀 수 있습니다.
기본값은 `plain`입니다. 테마와 키 목록은
[인터페이스](https://hostveil.seolcu.com/ko/docs/interfaces) 문서에 있습니다.

## 사용법

```bash
hostveil                     # TUI 열기
hostveil scan                # 스캔 결과 출력 (-v 자세히, --json JSON)
hostveil explain <id>        # 발견 항목 설명 (--ai로 AI 설명 추가)
hostveil fix <id>            # 수정 하나를 미리 보고 적용
hostveil fix --all           # 모든 Auto 수정 적용
hostveil fix --all --review  # Review 수정까지 적용
hostveil history             # 적용한 수정과 롤백 ID
hostveil history --scans     # 저장된 스캔의 점수
hostveil rollback <id>       # 수정 되돌리기
hostveil serve               # 127.0.0.1:8787에서 웹 대시보드 실행
hostveil export --format markdown --output report.md  # json, sarif도 가능
hostveil ai-context "개인 미디어 서버"  # AI 설명에 참고할 서버 용도 저장
hostveil addon install triage  # 침해 흔적을 확인하는 애드온 설치
hostveil diagnostics         # 버그 신고에 필요한 정보 출력
hostveil update              # 업데이트
hostveil uninstall           # 제거 (백업은 남김)
```

일부 점검과 시스템 파일 수정에는 root 권한이 필요해서, Hostveil은 `sudo`로
자신을 다시 실행하고 비밀번호를 묻습니다. 스크립트에서 이를 끄려면
`HOSTVEIL_NO_SUDO=1`을 설정합니다. 그러면 root가 필요한 영역은 건너뜁니다.

### CI와 cron용 종료 코드

| 코드 | `hostveil scan`에서의 뜻 |
| --- | --- |
| `0` | 고치지 않은 HIGH 항목이 없습니다. |
| `1` | 고치지 않은 HIGH 항목이 있습니다. |
| `3` | 전혀 점검하지 못한 영역이 있어 결과가 완전하지 않습니다. |

```bash
HOSTVEIL_NO_SUDO=1 hostveil scan --json > report.json || echo "조치 필요"
```

다른 명령은 성공하면 0, 실패하면 1, 사용법이 틀리면 2를 냅니다. `--sarif`는
GitHub code scanning이 읽는 SARIF 2.1.0으로 출력하고, `--only`와 `--skip`은
점검할 영역을 고릅니다. 모든 플래그는
[CLI 레퍼런스](https://hostveil.seolcu.com/ko/docs/cli)에 있습니다.

### 문제 해결

`HOSTVEIL_DEBUG=1 hostveil scan`은 Hostveil이 실행한 명령과 걸린 시간, 실패
여부를 표준 오류에 출력합니다. 명령의 출력에는 비밀번호가 들어 있을 수 있어
기록하지 않습니다. 자주 보는 메시지의 뜻은
[문제 해결](https://hostveil.seolcu.com/ko/docs/troubleshooting) 문서에 있습니다.

## 수정 종류

| 종류 | 뜻 | Hostveil이 적용 |
| --- | --- | --- |
| Auto | 파일을 안전하게 바꾸는 수정입니다. 되돌릴 수 있고 접속을 끊지 않습니다. | 예 |
| Review | 부작용이 있거나 대안이 여러 개입니다. 경고를 읽고 고릅니다. | 예 |
| Manual | 안내를 보고 직접 고칩니다. | 아니오 |
| Unavailable | 패치가 없는 CVE처럼 아직 고칠 방법이 없습니다. | 아니오 |

`fix --all`은 Auto 수정을 적용합니다. `fix --all --review`는 Review 수정의
권장안까지 적용하지만, 서비스를 멈출 위험이 큰 수정은 건너뜁니다. 이런 수정은
ID를 지정해 하나씩 적용합니다.

서비스를 재시작해야 반영되는 수정도 있습니다. 반영될 때까지 점수에서 계속
감점하고 `PEND`로 표시하며, 필요한 명령을 알려 줍니다. 자세한 내용은
[수정 및 롤백](https://hostveil.seolcu.com/ko/docs/fixing) 문서에 있습니다.

## 점수 산정

영역마다 100점에서 시작하고, 발견 항목이 있을 때마다 남은 점수의 일정 비율을
깎습니다.

| 심각도 | 뜻 | 깎는 비율 |
| --- | --- | --- |
| HIGH | 계정이나 권한이 없는 사람도 외부에서 지금 바로 악용할 수 있습니다. | 1/2 |
| MEDIUM | 비밀번호나 로컬 계정을 얻었거나 서비스 하나에 침투한 공격자가 악용할 수 있습니다. | 1/8 |
| LOW | 알려진 공격 경로는 없습니다. 고치면 침해되었을 때 피해가 줄어듭니다. | 1/16 |

전체 점수는 영역 점수의 가중 평균이며, 점수가 낮은 영역의 영향을 크게 받습니다.
점검하지 못한 영역은 N/A로 표시하고 계산에서 제외합니다. 80점 이상이면 양호,
50~79점이면 보통, 25~49점이면 노출, 25점 미만이면 크게 노출된 상태입니다.

고칠 방법이 없는 항목도 똑같이 감점하므로, 패치가 없는 CVE가 있으면 100점이
되지 않을 수 있습니다. 대시보드와 `hostveil scan`은 100점까지 남은 점수의 원인도
보여 줍니다. 계산식과 영역별 가중치는
[점수 산정](https://hostveil.seolcu.com/ko/docs/scoring) 문서에 있습니다.

## 점검 범위

발견 항목의 ID는 `ssh.rootlogin`처럼 영역 이름으로 시작합니다. 이 ID를
`hostveil fix`와 `hostveil explain`에 씁니다.

| 영역 | 발견 항목 | 점검 내용 | 필요한 것 |
| --- | --- | --- | --- |
| Docker / Compose | `compose.*` | Compose 프로젝트, Podman Quadlet, `docker run` 컨테이너에서 노출된 데이터 저장소와 관리자 패널, 특권 모드, Docker 소켓 마운트, 위험한 바인드 마운트, 그대로 적힌 비밀값 | Docker 또는 Podman Quadlet 파일 |
| SSH | `ssh.*` | root와 비밀번호 로그인, 빈 비밀번호, 로그인 시도 제한, 포트와 에이전트 포워딩. 첫 `Match` 줄 뒤의 설정은 읽지 않으며, 이때 영역을 부분 점검으로 표시 | 없음 |
| 방화벽 | `firewall.*` | 방화벽이 켜져 있는지, 공개된 컨테이너 포트가 방화벽을 우회하는지 | 없음 |
| 자동 업데이트 | `updates.*` | 보안 업데이트가 자동으로 설치되는지(apt, dnf), 설치하지 않은 업데이트가 있는지 | 없음 |
| 노출된 서비스 | `ports.*` | Docker 밖에서 실행되며 네트워크에 열린 데이터 저장소와 관리자 패널 등 | `ss` |
| 계정 | `accounts.*` | UID가 0인 다른 계정, 빈 비밀번호, 비밀번호 없이 root 권한을 주는 sudo 규칙 | root |
| 파일 권한 | `fileperms.*` | `/etc/shadow`, SSH 호스트 키 등을 필요 이상으로 많은 계정이 읽거나 바꿀 수 있는지 | 없음 |
| AI 에이전트 런타임 | `agent.*` | OpenClaw, Hermes Agent, Goose의 외부에 열린 게이트웨이, 승인 없는 명령 실행, 다른 계정이 읽을 수 있는 API 키 | 셋 중 하나 |
| 커널 강화 | `sysctl.*` | 로컬 계정이 root 권한을 얻거나 위조된 패킷이 들어오기 쉬운 커널 설정, 쓰지 않는 커널 모듈 | 없음 |
| Docker 데몬 | `dockerd.*` | TCP로 열린 Docker API, Docker 소켓을 쓸 수 있는 계정, 데몬 기본 설정 | Docker |
| 서비스 강화 | `systemd.*` | 직접 설치한 systemd 서비스가 읽고 쓸 수 있는 범위. 배포판 패키지의 유닛은 제외 | systemd |
| 리버스 프록시 | `proxy.*` | nginx, Caddy, Traefik의 열린 관리 화면, 오래된 TLS 버전, 디렉터리 목록 공개 | nginx, Caddy 또는 Docker |
| Proxmox VE 호스트 | `proxmox.*` | 어느 주소에서나 접속되는 웹 인터페이스, 2단계 인증이 없는 root, 업데이트를 받지 못하는 저장소, 격리가 약한 컨테이너 | Proxmox VE |
| 단일 노드 쿠버네티스 | `kube.*` | k3s와 k0s의 관리자 자격 증명과 참여 토큰 권한, 익명 접근, 암호화하지 않은 Secret | k3s 또는 k0s |
| 포렌식 준비도 *(선택)* | `forensic.*` | 침해를 조사할 때 필요한 로그를 90일 동안 보관하는지 | `--with forensic` |
| 백업 준비도 | `backup.*` | 백업 도구가 있는지, 다른 계정이 백업 자격 증명을 읽을 수 있는지. 백업이 복원되는지는 확인하지 않음 | 없음 |
| CVE *(선택)* | `cve.*` | Compose 서비스의 이미지와 서버 패키지에 있는 알려진 취약점 | Trivy |

<!-- hostveil:counts -->
Hostveil은 이 영역들에서 발견 항목 202개를 보고할 수 있습니다. 그중 183개에
수정이 붙어 있습니다. 78개는 무인으로 적용하고, 105개는 차이를 읽은 뒤에만
적용합니다.
<!-- /hostveil:counts -->

나머지는 Manual이거나 Unavailable입니다. 전체 목록은
[점검 항목](https://hostveil.seolcu.com/ko/docs/checks) 문서에 있습니다.

## 측정 결과

2026년 9월 11일에 Nextcloud, Jellyfin, Portainer를 취약한 설정으로 실행하는
Ubuntu VM에서 수정 전후를 측정했습니다. Lynis, Docker의 CIS 벤치마크, Docker
브리지의 컨테이너에서 실행한 TCP 포트 스캔을 함께 썼습니다.

| 측정 항목 | 수정 전 | Auto, Review 수정과 재시작 후 |
| --- | --- | --- |
| Docker 브리지에서 응답한 포트 | 6 | 1 |
| CIS Docker 벤치마크 (통과 / 경고) | 17 / 15 | 20 / 12 |
| Lynis 하드닝 지수 | 57 | 79 |
| Hostveil SSH 영역 | 10/100 | 100/100 |
| Hostveil 점수 | 28 | 58 |

오른쪽 열은 Review 수정까지 적용한 결과이므로 `fix --all`만 실행하면 개선 폭이 더
작습니다. 컨테이너 점수는 0점 근처에 머물렀고 CVE 점수는 오르지 않았습니다.

롤백은 바뀐 경로 28개 중 25개(89%)를 복원했습니다. 계정을 잠그고 패키지를
업그레이드한 명령은 되돌릴 수 없어 `/etc/shadow`, `/etc/issue`,
`/etc/issue.net`에는 변경이 남았습니다. 적용한 Review 수정 40건 중 16건이 이렇게
되돌릴 수 없는 수정이었습니다.

측정 방법과 대조 실험, 주의할 점은
[측정 결과](https://hostveil.seolcu.com/ko/docs/measurements) 문서에, 원본 출력은
[실행 기록](docs/measurements/2026-09-11-cisc-w2026.md)에 있습니다.

## 관련 도구

- [Lynis](https://github.com/CISOfy/lynis)는 관리자를 위한 감사 도구로, 서버를 더
  깊이 점검합니다. 개선할 점을 제안하지만 직접 고치지는 않습니다.
- [docker-bench-security](https://github.com/docker/docker-bench-security)는
  Docker 호스트를 CIS 벤치마크와 비교하며, 찾은 문제를 고치지는 않습니다.
- [Trivy](https://github.com/aquasecurity/trivy)는 이미지와 패키지의 알려진
  취약점을 찾습니다. Hostveil이 CVE를 스캔할 때 Trivy를 실행합니다.

## 테스트

- 모든 풀 리퀘스트에서 취약하게 설정한 Debian 컨테이너에 스캔, 수정, 이력, 롤백을
  실행합니다.
- 매일 밤 퍼즈 타깃 5개로 설정 파일을 읽고 고치는 코드를 시험합니다.
- [`internal/docs/`](internal/docs)의 테스트가 문서와 코드가 일치하는지 확인합니다.

내 서버에 쓰기 전에 [데모 VM](demo/README.md)에서 수정 과정을 볼 수 있습니다.

## AI (선택)

`hostveil explain <id> --ai`는 AI 모델의 설명을 덧붙입니다. 기본값은 서버에서
실행하는 Ollama이므로 데이터가 밖으로 나가지 않습니다. 외부 API를 쓰려면
`HOSTVEIL_AI_PROVIDER`를 `anthropic`이나 `openai`로 정하고 `ANTHROPIC_API_KEY`나
`HOSTVEIL_OPENAI_API_KEY`를 설정합니다. 이때 발견 항목의 제목, 서비스 이름, 설명,
고치는 방법, 수정의 효과와 주의할 점, 저장해 둔 서버 설명을 보냅니다. 여기에는 서버의 경로, 포트, 이미지
이름이 들어 있을 수 있습니다. 점검의 원본 증거는 보내지 않으며, AI는 수정을 적용할
수 없습니다. 설정 방법은 [AI 설명](https://hostveil.seolcu.com/ko/docs/ai) 문서에
있습니다.

## 네트워크 사용

Hostveil은 하루에 한 번 GitHub에서 새 버전을 확인합니다. 요청에 서버 정보는 담지
않으며 `HOSTVEIL_NO_UPDATE_CHECK=1`로 끌 수 있습니다. CVE 스캔을 할 때는 Trivy가
취약점 데이터를 받습니다. 그 밖에는 `update`, `addon install`, `--notify` webhook,
`scan --ssh`, 외부 AI 모델처럼 직접 요청한 기능만 네트워크를 씁니다.

## 로드맵

실선은 출시한 영역, 점선은 일정을 정하지 않은 계획입니다.

```mermaid
graph TD
    v1["3.1.0: AI 에이전트 런타임"] --> v2["3.6.0: 커널 강화"]
    v2 --> v3["3.8.0: Docker 데몬"]
    v3 --> v4["3.9.0: 서비스 강화"]
    v4 --> v5["3.22.0: 리버스 프록시"]
    v5 --> v6["3.30.0: Proxmox VE 호스트"]
    v6 --> v7["3.31.0: 단일 노드 쿠버네티스"]
    v7 --> v8["3.36.0: 포렌식 준비도 (선택)"]
    v8 --> v9["3.40.0: 백업 준비도"]
    v9 -.-> n1["에이전트 런타임 확대"]
    n1 -.-> n2["리버스 프록시 확대"]
    n2 -.-> n3["측정 배포판 확대"]
    n3 -.-> e4(["영어, 한국어 외의 언어"])

    subgraph np["추가하지 않기로 한 기능"]
        x1["플러그인과 룰 파일"]
        x2["AI의 자동 수정"]
        x3["호스팅형 대시보드와 계정"]
        x4["Manual 항목의 자동 수정"]
    end

    classDef shipped fill:#16231f,stroke:#d2bc74,stroke-width:2px,color:#f5ead2
    classDef next fill:#101816,stroke:#d2bc74,stroke-width:2px,stroke-dasharray:6 3,color:#f5ead2
    classDef exploring fill:#0b1512,stroke:#9aa89f,stroke-width:1px,stroke-dasharray:2 3,color:#c8bea7
    classDef notplanned fill:#101816,stroke:#516057,stroke-width:1px,stroke-dasharray:4 3,color:#9aa89f
    classDef npTitle fill:#07100f,stroke:#31413b,color:#9aa89f

    class v1,v2,v3,v4,v5,v6,v7,v8,v9 shipped
    class n1,n2,n3 next
    class e4 exploring
    class x1,x2,x3,x4 notplanned
    class np npTitle
```

항목별 설명은 [로드맵](https://hostveil.seolcu.com/ko/docs/roadmap) 문서에 있습니다.

## 소스에서 빌드하기

```bash
go build ./cmd/hostveil
go test ./...
```

데모 VM과 저장소 구조는 [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md)에, 풀 리퀘스트를
보내는 방법은 [CONTRIBUTING.md](CONTRIBUTING.md)에 있습니다.

## 라이선스

[GPL-3.0](LICENSE)

> Team 내컴퓨터누가해킹했어 ([@gkdms04](https://github.com/gkdms04), [@seolcu](https://github.com/seolcu))
