---
title: enclave-ssh-queue
description: Apple Secure Enclave 기반 macOS 메뉴바 SSH 에이전트 (Touch ID 1회 ON/OFF 토글 · SQLite WAL 트랜잭션 아웃박스 · 마우스 클릭 승인 · 역할별 키 정책 분리)
authors: [coralstay]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-14'
updated_date: '2026-12-19'
---
<!--
[왜] 기존 macOS Secure Enclave SSH 에이전트의 자동 Touch ID 팝업·다중 요청 교착·short read 절단과 5분 반복 인증 불편을 제거하고,
  Touch ID 1회 ON/OFF 토글 + SQLite3 Write-Ahead Logging(선행 쓰기 로그) 트랜잭션 아웃박스 클릭 승인 + 키 역할별 정책 분리 워크플로를 제공한다.
[동작] enclave-ssh-queue 설치·키 역할별 권장 분리 구성·정책별 키 생성(toggle-click / biometry-timed / auto-sign)·메뉴바 앱 실행·아키텍처·명령줄 인터페이스·보안 경계를 안내한다.
[확인] make test(단위 테스트 + SQLite3 아웃박스 + 실제 ssh-add/ssh-keygen -Y sign/verify 종단간 테스트), make lint, GitHub Actions macOS 러너로 검증한다.
[한계] macOS 14 이상 Apple Silicon(또는 T2) 환경의 NIST P-256 키만 지원한다.
-->

# enclave-ssh-queue

**Apple Secure Enclave (애플 보안 엔클레이브)** 하드웨어 키를 직접 제어하면서, SSH 서명 요청이 들어올 때 Touch ID 팝업을 제멋대로 띄우지 않고 **영속 트랜잭션 아웃박스(`SQLite3` Write-Ahead Logging, 선행 쓰기 로그)에 적재한 뒤 Touch ID 1회 ON/OFF 토글 → 마우스 클릭으로 개별·일괄 승인**하는 macOS 메뉴바 SSH 에이전트입니다.

---

## 왜 만들었는가

- macOS `Secure Enclave` 기반 SSH 에이전트에서 여러 세션·터미널이 동시에 서명을 요청하면 Touch ID 창이 겹치거나 취소되면서 대기 상태가 교착될 수 있고, 5분(300초)마다 반복 인증해야 하는 불편이 있습니다.
- `enclave-ssh-queue`는 다음 원칙으로 이 문제를 구조적으로 해결합니다:
  1. **자동 팝업 0건 · 영속 트랜잭션 아웃박스**: 사람 키 요청이 들어오면 Touch ID를 자동으로 띄우지 않고 `outbox.db`(`SQLite3` 선행 쓰기 로그, 권한 `0600`)에 `ENQUEUED` 상태로 원자 적재하며 메뉴바 배지로 알립니다.
  2. **Touch ID 1회 ON/OFF 토글 → 마우스 클릭 승인 (토글 `OFF` 시 승인·거절 전면 잠금)**: 메뉴바 팝오버에서 Touch ID 1회로 승인 토글을 `ON`으로 켜 두면 사용자가 직접 `OFF`로 끄거나 macOS 자리 비움 이벤트(화면 잠금·화면 보호기·디스플레이 절전·시스템 잠자기·빠른 사용자 전환)가 발생할 때까지 유지됩니다. 토글이 `OFF`일 때는 `[승인]`·`[거절]`·`[모두 승인]`·`[모두 거절]`을 모두 비활성화하고 토글을 먼저 켜 달라는 안내 배너를 띄우며, 토글이 `ON`일 때도 **마우스 클릭 `[승인]` 시에만** `ENQUEUED → SIGNING` 원자 단일 점유 후 전용 직렬 큐에서 하드웨어 서명을 실행합니다.
  3. **한 줄 승인 사유 · 클릭 링크 · 함수 단위 1-depth 폭발 반경 추적**: 피어 프로세스 커널 검사(`KERN_PROCARGS2` · `PROC_PIDVNODEPATHINFO` · `PROC_PIDTBSDINFO`), 세션 LLM 최신 요청 문맥(Antigravity · Claude Code 또는 `ENCLAVE_SSH_QUEUE_REASON`/`LINK`), 대상 Git 저장소의 원격 웹 주소·최신 커밋, **`git diff -U0`에서 수정된 함수·파일과 이를 직접 참조하는 1-depth 파일만 정확히 잘라낸 폭발 반경(`BlastRadiusAnalyzer`)**, 시간 제한 `iTerm2` 창·탭 제목을 결합해 아웃박스 카드와 승인 버튼(`승인 (수정 N · 함수 F · 1-depth M)`)에 직접 표시합니다. 또한 `pending-summary.md` · `outbox --pending`으로 세션 LLM도 대기 이유·폭발 반경·링크를 즉시 확인할 수 있습니다.
  4. **연결 전 승인 대기 게이트(`gate.sock` · `ssh-gate`) 및 팝오버 `[리프레시]`**: `enclave-ssh-queue gate install`로 `core.sshCommand`에 연결 전 게이트를 등록하면 `git push`가 GitHub에 접속하기 전에 먼저 아웃박스에서 **유휴 만료 없이 무제한 대기**합니다. 팝오버 `[리프레시]` 버튼(토글 `OFF`에서도 사용 가능)으로 승인 직전 최신 1-depth 폭발 반경·요청 사유를 새로고침할 수 있으며, `[승인]` 시 단일 사용 `PID` 바인딩 티켓 + `execv("/usr/bin/ssh")`로 1회 클릭 푸시를 완결합니다.
  5. **사람·기계(AI) GitHub 키 전 생애주기 모듈 (`identity`)**: `enclave-ssh-queue identity init | apply | verify | status`로 사람 인증·서명 키(`toggle-click` / `biometry-timed`)와 AI 에이전트 서명 키(`auto-sign`)의 생성·`.pub` 내보내기·비파괴 `allowed_signers` / `~/.ssh/config` 갱신·`human-signers` 혼입 차단 검증까지 단일 도구에서 완결합니다.
  6. **이벤트 기반 소켓(`self-pipe`) 및 분할 읽기(`short read`) 방어**: 4바이트 프레임 완전 조립과 `poll([clientFD, wakeReadFD], -1)` 이벤트 기반 대기로 대기 중 중앙 처리 장치 점유율 `0%`, 승인 즉시 `0ms` 응답, 클라이언트 이탈(`EOF`/`POLLHUP`) 즉시 회수를 보장합니다.

---

## 키 역할별 분리 설계 (권장 구성 예시)

한 개의 키로 모든 작업(원격 푸시, 사람 서명, 인공지능 에이전트 자동 커밋)을 겸용하면 승인 피로가 쌓이거나 자동화 도구가 사람 권한을 대리 행사할 위험이 생깁니다. `enclave-ssh-queue`는 **역할별로 키를 나누어 각각 다른 승인 정책을 부여**하는 구성을 권장합니다.

| 키 역할 (예시 이름) | 용도 | 권장 정책 | 동작 및 보안 의도 |
| :--- | :--- | :--- | :--- |
| **원격 저장소 인증 키** (`github-auth`) | `git push` · `git pull` · `ssh` 원격 접속 인증 | `toggle-click` | 호출 빈도가 높으므로 Touch ID 1회 ON/OFF 토글 + 마우스 클릭으로 여러 터미널 요청을 교착 없이 승인합니다. |
| **사람 커밋·승인 서명 키** (`git-signing`) | 사람이 직접 남기는 `git commit -S` · 태그 · 사람 최종 승인(`Plan-Approved` 등) 서명 | `toggle-click` 또는 `biometry-timed` | 사람 전용 허용 목록(`allowed_signers`의 `human` 주체, `human-signers` 등)에만 등록합니다. 동일 사용자 프로세스 우회까지 하드웨어로 차단하려면 `biometry-timed`(하드웨어 `.biometryCurrentSet` 강제)를 선택합니다. |
| **인공지능 에이전트 서명 키** (`ai-antigravity`, `ai-claude-code` 등) | 코딩 에이전트 세션이 자기 책임으로 남기는 커밋 서명 | `auto-sign` | `Secure Enclave` 비추출 하드웨어 키로 대기열 블로킹 없이 즉시 서명하되, 요청 세션·터미널·명령 개요를 `outbox.db`에 `AUTO_APPROVED`로 영구 기록합니다. 사람 승인 허용 목록에는 넣지 않아 사람 게이트를 우회할 수 없습니다. |

> 공개 저장소에는 실제 공개키 원문, `SHA256` 지문, 로컬 가상 머신 주소·호스트명 등 개인 환경 식별자를 기록하지 않으며, 각 키의 역할과 정책 경계만 문서화합니다.

---

## 아키텍처

```mermaid
flowchart LR
    SSH["git / ssh / ssh-keygen"] -->|"AF_UNIX (0600) + self-pipe poll"| SRV["SSHAgentSocketServer (연결 상한 64)"]
    SRV -->|"피어 프로세스·세션·창 이름 추출"| INSP["PeerProcessInspector"]
    INSP --> Q["actor ApprovalQueueCoordinator"]
    Q <-->|"BEGIN IMMEDIATE 원자 상태 전이"| DB["OutboxStore (SQLite3 WAL outbox.db)"]
    UI["메뉴바 팝오버 (Touch ID ON/OFF 토글)"] -->|"단일 실행 + generation 재진입 차단"| U["actor UnlockSessionManager"]
    UI -->|"마우스 클릭 승인"| Q
    Q -->|"전용 직렬 큐 (액터 비블로킹)"| SE["SecureEnclaveKeyStore (Apple Secure Enclave P-256)"]
    SE -->|"ecdsa-sha2-nistp256 서명"| SRV
```

---

## 저장소 구조

```text
enclave-ssh-queue/
├── Package.swift          # Swift 6 패키지 및 실행 타깃 정의 (macOS 14+)
├── Sources/               # Secure Enclave 키스토어 · AF_UNIX 소켓 서버 · SQLite3 WAL 아웃박스 · SwiftUI 메뉴바 · CLI
├── Tests/                 # 순수 정책 · 폭발 반경 · 동시성 · 실제 바이너리 ssh-gate/OpenSSH 종단간 46개 테스트
├── scripts/               # 호스트 스모크 · 릴리스 패키징 · 감사 스크립트
├── docs/                  # 설계·보안·운영 문서 및 docsync 사실 원장(docs/docsync/)
└── Makefile               # make test · smoke-host · release 실행 진입점
```

---

## 빠른 시작

### 1. Homebrew Tap으로 설치 (Apple Silicon, macOS 14+)

```bash
brew tap coralstay/tap
brew trust --cask coralstay/tap/enclave-ssh-queue
brew install --cask coralstay/tap/enclave-ssh-queue
xattr -dr com.apple.quarantine /Applications/EnclaveSSHQueue.app
/Applications/EnclaveSSHQueue.app/Contents/MacOS/enclave-ssh-queue autostart install
/Applications/EnclaveSSHQueue.app/Contents/MacOS/enclave-ssh-queue gate install
```

> 배포 아카이브의 GitHub Actions 빌드 출처 증명(`SLSA v1`)은 아래 명령으로 검증할 수 있습니다:
> ```bash
> gh attestation verify EnclaveSSHQueue-0.5.2-macos-arm64.zip --repo coralstay/enclave-ssh-queue
> ```

### 2. 소스 빌드 및 테스트 (macOS 14+, Apple Silicon / T2, Xcode Command Line Tools)

```bash
make test       # 1~3계층: 순수 정책 · 다국어/대용량 폭발 반경 · 10중 동시성 · 실제 바이너리 ssh-gate execv · OpenSSH 종단간 46개 테스트
make smoke-host # 4계층: 호스트 macOS 실소켓(agent.sock/gate.sock)·신원 18항목·코드 서명·린트·명령줄 감사 일괄 스모크
make release    # 릴리스 바이너리 빌드 (.build/release/enclave-ssh-queue)
make install    # ~/.local/bin/enclave-ssh-queue 설치
make autostart  # ~/Applications/EnclaveSSHQueue.app 설치(강화 런타임 서명) + LaunchAgent 등록 및 즉시 기동
```

### 3. 사람·기계(AI) GitHub 키 세트 일괄 구성 (`identity` 모듈)

```bash
# 1) 선언적 신원 프로파일 생성 (~/.config/enclave-ssh-queue/identities.json)
enclave-ssh-queue identity init --agents ai-antigravity,ai-claude-code

# 2) 누락 키 생성 + .pub 내보내기 + allowed_signers / ~/.ssh/config 비파괴 적용 (미리보기: --dry-run)
enclave-ssh-queue identity apply --register-github

# 3) 키·공개키·allowed_signers·사람/AI 분리 불변식 일괄 검증
enclave-ssh-queue identity verify
```

개별 키를 수동으로 생성하려면 `enclave-ssh-queue keygen --name <이름> --policy toggle-click|auto-sign|biometry-timed`를 사용할 수 있습니다.

---

## 명령줄 인터페이스 (`enclave-ssh-queue`)

| 명령 | 설명 |
| :--- | :--- |
| `enclave-ssh-queue serve [--open-window]` | macOS 메뉴바 아웃박스 화면과 유닉스 도메인 소켓 SSH 에이전트 기동 |
| `enclave-ssh-queue autostart <install\|uninstall\|status>` | macOS 로그인 시 자동 실행(`LaunchAgent` · `KeepAlive`) 등록·해제·상태 확인 |
| `enclave-ssh-queue identity <init\|apply\|verify\|status>` | 사람·기계(AI) GitHub 인증·서명 키 세트 선언적 생성·적용·검증 |
| `enclave-ssh-queue keygen --name <이름> [--policy <정책>]` | Secure Enclave P-256 키 생성 (`toggle-click` \| `auto-sign` \| `biometry-timed`) |
| `enclave-ssh-queue keys [--json]` | 관리 중인 키 목록·승인 정책·`SHA256:` 지문 조회 |
| `enclave-ssh-queue outbox [--pending] [--limit N] [--json]` | 영속 트랜잭션 아웃박스(`outbox.db`) 대기 요청·한줄 사유·링크·감사 이력 조회 |
| `enclave-ssh-queue export-pub <이름>` | 지정한 키의 OpenSSH `.pub` 한 줄 출력 |
| `enclave-ssh-queue delete-key <이름\|UUID>` | 로컬 저장소에서 키 삭제 |
| `enclave-ssh-queue status [--json]` | 소켓 실행 여부 및 노출 중인 공개키 수 점검 |
| `enclave-ssh-queue ssh-config [--name <이름>]` | `~/.ssh/config`용 `Host github.com` 설정 조각 출력 |

---

## 보안 경계 및 한계

- **하드웨어 격리**: 모든 정책의 개인키 원문은 Apple Secure Enclave 칩 내부에 고정되며 밖으로 추출되지 않습니다. 로컬 `~/Library/Application Support/enclave-ssh-queue/keys/*.json`(권한 `0600`)에는 이 Mac의 하드웨어 고유 키로 봉인된 불투명 핸들만 저장되므로 다른 기기에서 복제·재사용할 수 없습니다.
- **소켓·프로세스 보호**: 유닉스 도메인 소켓(`0600`)과 아웃박스 데이터베이스(`0600`)는 본인 계정만 접근할 수 있고, 연결마다 커널 피어 자격 증명(`getpeereid`)으로 동일 유효 사용자 식별자를 검증합니다. `.app` 번들은 `Hardened Runtime (강화 런타임)`(`codesign --options runtime`)으로 서명해 동적 라이브러리 주입과 비인가 디버거 부착을 차단합니다.
- **자리 비움 자동 잠금**: 기본 설정(`화면 잠금·잠자기 시 자동 OFF`)이 켜져 있어 화면 잠금, 화면 보호기 시작, 디스플레이 절전, 시스템 잠자기, 빠른 사용자 전환 5종 이벤트 시 토글이 즉시 `OFF` 되고 `LAContext`가 폐기됩니다.
- **토글 모드 신뢰 경계 (`toggle-click` 대 `biometry-timed`)**:
  - `toggle-click` 키는 애플 Secure Enclave 펌웨어의 300초 강제 만료(`.biometryCurrentSet`)를 피하기 위해 하드웨어 접근 제어에 `[.privateKeyUsage]`를 두고, 물리 Touch ID 검증을 앱의 토글 게이트와 마우스 클릭 승인으로 집행합니다. 따라서 **동일 macOS 로그인 사용자 권한이 이미 악성 코드에 탈취된 상황**에서 `keys/*.json` 핸들을 직접 읽어 호출하는 우회는 막지 못합니다(로컬 동일 사용자 비침해 경계).
  - 동일 사용자 악성 코드의 직접 호출까지 하드웨어 수준에서 차단해야 하는 고위험 키(예: 사람 최종 승인 서명 키)에는 `--policy biometry-timed`를 부여할 수 있습니다. 이 경우 5분 만료 후 클릭 승인 시에만 하드웨어 Touch ID 1회가 요청되며, 전용 직렬 아웃박스 구조 덕분에 다중 요청 교착은 발생하지 않습니다.
- **지원 곡선**: Apple Secure Enclave 하드웨어가 지원하는 NIST P-256 (`ecdsa-sha2-nistp256`)만 지원합니다.

---

## 독립성 및 배포 관계 (`coralstay/homebrew-tap`)

- **완전 독립 모듈 (외부·`dev-toolchain`·`Secretive` 결합 `0`)**: `enclave-ssh-queue`는 제3자 Swift 패키지·`Secretive`·`dev-toolchain`에 어떠한 빌드·런타임·선행 도구 종속성도 갖지 않으며, Apple 기본 내장 프레임워크 9종만으로 사람·기계 GitHub 인증·서명 키 전 생애주기(`identity`)와 아웃박스 에이전트(`serve`)를 단독 완결합니다.
- **배포 채널**: GitHub Release(`v*`, `SLSA v1` 출처 증명 · `SPDX 2.3`) 및 [`coralstay/homebrew-tap`](https://github.com/coralstay/homebrew-tap)(`Casks/enclave-ssh-queue.rb`)으로 독립 배포합니다.

---

## 설계 · 운영 · 보안 문서 (`docs/`)

- **전체 문서 색인**: [`docs/README.md`](./docs/README.md)
- **아키텍처**: [`docs/architecture/ARCHITECTURE.md`](./docs/architecture/ARCHITECTURE.md)
- **트랜잭션 아웃박스 및 동시성 설계**: [`docs/architecture/OUTBOX_AND_CONCURRENCY_DESIGN.md`](./docs/architecture/OUTBOX_AND_CONCURRENCY_DESIGN.md)
- **OpenSSH 프로토콜 및 명령줄 인터페이스**: [`docs/architecture/SSH_AGENT_PROTOCOL_AND_CLI.md`](./docs/architecture/SSH_AGENT_PROTOCOL_AND_CLI.md)
- **2단계 릴리스 및 Homebrew Tap 가이드**: [`docs/operations/RELEASE_AND_HOMEBREW_GUIDE.md`](./docs/operations/RELEASE_AND_HOMEBREW_GUIDE.md)
- **4종 키 이전 가이드 및 장애 런북**: [`docs/operations/MIGRATION_AND_RUNBOOK.md`](./docs/operations/MIGRATION_AND_RUNBOOK.md)
- **STRIDE 위협 모델 및 보안 감사**: [`docs/security/THREAT_MODEL_AND_AUDIT.md`](./docs/security/THREAT_MODEL_AND_AUDIT.md) · [`SECURITY.md`](./SECURITY.md)
- **기여 가이드 · 변경 이력**: [`CONTRIBUTING.md`](./CONTRIBUTING.md) · [`CHANGELOG.md`](./CHANGELOG.md)

## 라이선스

`AGPL-3.0-only` ([`LICENSE`](./LICENSE))
