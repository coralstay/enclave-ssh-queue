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
[왜] 기존 macOS Secure Enclave SSH 에이전트의 자동 Touch ID 팝업·다중 요청 교착·분할 읽기 절단과 5분 반복 인증 불편을 제거하고,
  Touch ID 1회 ON/OFF 토글 + SQLite3 Write-Ahead Logging(선행 쓰기 로그) 트랜잭션 아웃박스 클릭 승인 + 키 역할별 정책 분리 워크플로를 제공한다.
[동작] enclave-ssh-queue의 핵심 구조, 저장소 구성, Homebrew·소스 설치 및 identity 키 구성, 전체 문서 지도, 적용 경계와 라이선스를 요약한다.
[확인] make test(Swift 6 단위·아웃박스·동시성·실제 OpenSSH/ssh-gate 종단간 테스트), make lint, docsync check --strict로 검증한다.
[한계] macOS 14 이상 Apple Silicon(또는 T2) 환경의 NIST P-256 키만 지원하며, 상세 튜토리얼·명령 사전은 docs/GUIDE.md에 분리한다.
-->

# enclave-ssh-queue

- **소개**: Apple Secure Enclave 하드웨어 키를 직접 제어하면서, SSH 서명 요청 시 Touch ID 자동 팝업 대신 영속 트랜잭션 아웃박스(`SQLite3` Write-Ahead Logging, `outbox.db`)에 적재한 뒤 Touch ID 1회 ON/OFF 토글과 마우스 클릭으로 개별·일괄 승인하는 macOS 메뉴바 SSH 에이전트입니다.
- **실측 · 특징**: 제3자 Swift 패키지 의존성 `0`개(macOS 시스템 프레임워크 전용), `self-pipe` 이벤트 소켓 대기 CPU `0%` · 동시 연결 상한 `64`, `BEGIN IMMEDIATE` 단일 점유 및 연결 전 게이트(`gate.sock` · `ssh-gate`) 유휴 만료 `0`건, macOS 14+ Apple Silicon/T2 `NIST P-256` 전용.
- **설치 · 쇼케이스**: `brew tap coralstay/tap && brew install --cask coralstay/tap/enclave-ssh-queue` · [상세 사용 가이드 (`docs/GUIDE.md`)](docs/GUIDE.md) · [릴리스 및 Homebrew 가이드](docs/operations/RELEASE_AND_HOMEBREW_GUIDE.md)
- **설계 · 운영 문서**: [아키텍처](docs/architecture/ARCHITECTURE.md) · [배포 · 릴리스](docs/operations/RELEASE_AND_HOMEBREW_GUIDE.md) · [지속적 통합 (`ci.yml`)](.github/workflows/ci.yml) · [보안 · 위협 모델](docs/security/THREAT_MODEL_AND_AUDIT.md) · [지원 환경 · 한계](docs/compatibility.md) · [이전 · 장애 런북](docs/operations/MIGRATION_AND_RUNBOOK.md) · [전체 문서](docs/README.md)
- **실측 · 근거**: [표준 검증 리포트 (`VERIFICATION.md`)](docs/docsync/VERIFICATION.md) · [참고 규격 (`references/README.md`)](references/README.md) · [보안 정책 (`SECURITY.md`)](SECURITY.md)

---

## 1. 핵심 구조

```mermaid
flowchart LR
    SSH["git / ssh / ssh-keygen"] -->|"AF_UNIX (0600) + self-pipe poll"| SRV["SSHAgentSocketServer (연결 상한 64)"]
    GATE["ssh-gate (core.sshCommand)"] -->|"gate.sock 연결 전 무제한 대기"| Q["actor ApprovalQueueCoordinator"]
    SRV -->|"KERN_PROCARGS2 · 1-depth 폭발 반경"| INSP["PeerProcessInspector · BlastRadiusAnalyzer"]
    INSP --> Q
    Q <-->|"BEGIN IMMEDIATE 원자 단일 점유"| DB["OutboxStore (SQLite3 WAL outbox.db)"]
    UI["메뉴바 팝오버 (Touch ID 1회 ON/OFF 토글)"] -->|"generation 재진입 차단"| U["actor UnlockSessionManager"]
    UI -->|"마우스 클릭 [승인] · [리프레시]"| Q
    Q -->|"전용 직렬 큐 (액터 비블로킹)"| SE["SecureEnclaveKeyStore (Apple Secure Enclave P-256)"]
    SE -->|"ecdsa-sha2-nistp256 서명"| SRV
```

| 키 역할 (예시 이름) | 권장 정책 | 동작 및 보안 의도 |
| :--- | :--- | :--- |
| **원격 저장소 인증 키** (`github-auth`) | `toggle-click` | Touch ID 1회 ON/OFF 토글 + 마우스 클릭 승인, `gate.sock` 사전 대기로 GitHub 유휴 끊김 차단 |
| **사람 커밋·승인 서명 키** (`git-signing`) | `toggle-click` 또는 `biometry-timed` | 사람 전용 `allowed_signers` · `human-signers` 등록. 동일 사용자 우회 차단 시 `biometry-timed` 선택 |
| **인공지능 에이전트 서명 키** (`ai-antigravity`, `ai-claude-code`) | `auto-sign` | 비추출 하드웨어 키 즉시 서명 + `outbox.db` `AUTO_APPROVED` 영구 감사 기록, 사람 게이트와 분리 |

---

## 2. 저장소 구조

```text
enclave-ssh-queue/
├── Package.swift          # Swift 6 패키지 및 실행 타깃 정의 (macOS 14+, 외부 의존성 0개)
├── Sources/               # EnclaveSSHQueueCore(코어 라이브러리) · EnclaveSSHQueueCLI(메뉴바 앱 · CLI)
├── Tests/                 # 7개 스위트 단위 · 정책 · 폭발 반경 · 10중 동시성 · 실제 OpenSSH/ssh-gate 종단간 테스트
├── scripts/               # 4계층 호스트 물리 하드웨어·소켓·게이트·신원·서명·CLI 감사 스모크(smoke_host.py)
├── docs/                  # 상세 가이드(GUIDE.md) · 아키텍처 · 운영 · 보안 · 호환성 · docsync 사실 원장
├── references/            # 적용 외부 표준 규격(OpenSSH · RFC 4251/5656 · SQLite3 · SLSA/SPDX) 및 내부 계약
└── Makefile               # build · release · test · app · autostart · install · lint · smoke-host 진입점
```

---

## 3. 빠른 시작

### Homebrew Tap 설치 (Apple Silicon, macOS 14+)

```bash
brew tap coralstay/tap
brew trust --cask coralstay/tap/enclave-ssh-queue
brew install --cask coralstay/tap/enclave-ssh-queue
xattr -dr com.apple.quarantine /Applications/EnclaveSSHQueue.app
/Applications/EnclaveSSHQueue.app/Contents/MacOS/enclave-ssh-queue autostart install
/Applications/EnclaveSSHQueue.app/Contents/MacOS/enclave-ssh-queue gate install
```

### 소스 빌드 · 검증 및 사람·기계(AI) 키 세트 일괄 구성

```bash
make test                                                           # 1~3계층 단위·동시성·OpenSSH/ssh-gate 종단간 테스트
make smoke-host                                                     # 4계층 호스트 실소켓·신원·코드서명·린트·CLI 감사 스모크
enclave-ssh-queue identity init --agents ai-antigravity,ai-claude-code
enclave-ssh-queue identity apply --register-github                  # 키 생성·.pub·allowed_signers·~/.ssh/config 비파괴 적용
enclave-ssh-queue identity verify                                   # 사람/AI 키 분리 불변식 일괄 검증
```

`SLSA v1` 출처 증명 검증(`gh attestation verify`), 수동 `keygen`, 전체 14개 명령줄 인터페이스 사전(`serve` · `gate` · `blast` · `diff` · `outbox` 등)은 [상세 가이드 (`docs/GUIDE.md`)](docs/GUIDE.md)를 참고합니다.

---

## 4. 문서 지도

| 문서 | 경로 | 내용 |
| :--- | :--- | :--- |
| **상세 사용 가이드** | [`docs/GUIDE.md`](docs/GUIDE.md) | 6대 설계 원칙, 키 역할 분리 상세, 설치·`identity` 절차, 14개 명령줄 사전, 정책별 신뢰 경계 |
| **시스템 아키텍처** | [`docs/architecture/ARCHITECTURE.md`](docs/architecture/ARCHITECTURE.md) | `Core` 대 `CLI` 모듈 경계, 액터·스레드 격리, 의존성 역전, 외부 결합 `0` 구조 |
| **아웃박스 · 동시성 설계** | [`docs/architecture/OUTBOX_AND_CONCURRENCY_DESIGN.md`](docs/architecture/OUTBOX_AND_CONCURRENCY_DESIGN.md) | `SQLite3 WAL` 스키마, `BEGIN IMMEDIATE` 상태 머신, `self-pipe`, `generation` 재진입 방어 |
| **OpenSSH 프로토콜 · CLI** | [`docs/architecture/SSH_AGENT_PROTOCOL_AND_CLI.md`](docs/architecture/SSH_AGENT_PROTOCOL_AND_CLI.md) | 4바이트 프레이밍, `ecdsa-sha2-nistp256`, 커널 피어 검사기, 명령줄 인터페이스 계약 |
| **지원 환경 · 호환성** | [`docs/compatibility.md`](docs/compatibility.md) | macOS 14+ Apple Silicon/T2, NIST P-256·OpenSSH 범위, Git·`iTerm2` 연동, 가상 러너 한계 |
| **릴리스 · Homebrew 가이드** | [`docs/operations/RELEASE_AND_HOMEBREW_GUIDE.md`](docs/operations/RELEASE_AND_HOMEBREW_GUIDE.md) | `ci.yml` · `release.yml` 2단계 무인 릴리스, `SLSA v1`, `SPDX 2.3`, `coralstay/homebrew-tap` 운영 |
| **지속적 통합 워크플로** | [`.github/workflows/ci.yml`](.github/workflows/ci.yml) | `macos-15` 러너 Swift 빌드·종단간 테스트·릴리스 CLI 계약 검증 |
| **키 이전 · 장애 런북** | [`docs/operations/MIGRATION_AND_RUNBOOK.md`](docs/operations/MIGRATION_AND_RUNBOOK.md) | 무잠금(Zero-Lockout) 4종 키 이전 절차 및 5종 운영 장애 진단·복구 |
| **STRIDE 위협 모델 · 보안** | [`docs/security/THREAT_MODEL_AND_AUDIT.md`](docs/security/THREAT_MODEL_AND_AUDIT.md) | STRIDE 6범주 위협 분석, 구현 대조표, 잔여 위협 및 [`SECURITY.md`](SECURITY.md) 제보 정책 |
| **표준 검증 리포트** | [`docs/docsync/VERIFICATION.md`](docs/docsync/VERIFICATION.md) | `docsync v2` 단일 사실 원장(`facts.v1.json`) 기반 기계 검증 요약 |
| **참고 규격 및 출처** | [`references/README.md`](references/README.md) | OpenSSH `PROTOCOL.agent`/`sshsig`, `RFC 4251/5656`, `SQLite3 WAL`, `SLSA v1`, `SPDX 2.3` |
| **전체 문서 색인 · 이력** | [`docs/README.md`](docs/README.md) | 문서 전체 지도 · [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`CHANGELOG.md`](CHANGELOG.md) |

---

## 5. 적용 경계 및 라이선스

- **하드웨어 · 플랫폼 경계**: macOS 14 이상 Apple Silicon 또는 T2 칩의 `Secure Enclave` NIST P-256 (`ecdsa-sha2-nistp256`) 키만 지원합니다. Ed25519·RSA·Linux·Windows 및 다중 데몬 동시 쓰기는 범위 밖입니다([지원 환경 · 호환성](docs/compatibility.md)).
- **신뢰 · 공증 경계**: 모든 개인키 원문은 칩 내부에 고정되며 소켓·데이터베이스 권한(`0600`), `getpeereid`, `Hardened Runtime` 서명, 자리 비움 5종 이벤트 자동 `OFF`로 보호합니다. `toggle-click` 정책은 동일 macOS 사용자 계정이 침해되지 않음을 전제하며, 동일 사용자 악성 코드의 직접 호출까지 하드웨어로 차단하려면 `--policy biometry-timed`를 사용합니다. 유료 Apple Developer ID 공증 전까지는 `gh attestation verify`(`SLSA v1`) 후 `xattr -dr com.apple.quarantine` 절차가 필요합니다.
- **독립성 및 라이선스**: 외부 Swift 패키지·`Secretive`·`dev-toolchain` 결합 `0`의 완전 독립 모듈이며 [`coralstay/homebrew-tap`](https://github.com/coralstay/homebrew-tap)으로 배포합니다. 라이선스는 `AGPL-3.0-only` ([`LICENSE`](LICENSE))입니다.
