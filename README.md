---
title: enclave-ssh-queue
description: 파일럿 프로젝트 — 에이전트와 함께 변경 지점을 안전하게 확인하며 승인하기 위한 Apple Secure Enclave 기반 macOS 메뉴바 SSH 에이전트
authors: [coralstay, ai-antigravity]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-14'
updated_date: '2026-12-24'
---
<!--
[왜] AI 코딩 에이전트와 협업할 때 변경 범위가 한꺼번에 커져 수정 지점을 파악하기 어렵고, 원격 푸시·서명 시점에 실제 변경 파일과 영향 범위를 확인하지 못한 채 승인하게 되는 문제를 해결하기 위해,
  불변 Git 스냅샷 기반 3계층 호출 그래프 영향 범위·3~5파일 슬라이스 검토·P4Merge 불변 Diff 뷰어와 Touch ID 1회 ON/OFF 토글 + SQLite WAL 아웃박스 마우스 클릭 승인을 결합한다.
[동작] enclave-ssh-queue의 파일럿 배경, 핵심 구조, 저장소 구성, 설치 및 신원 키 구성, 설계·운영·기술 스택 추적 문서 지도, 적용 경계와 라이선스를 요약한다.
[확인] make test, make smoke-host, make lint, make tech-stack-check, make docsync-check로 검증한다.
[한계] macOS 14 이상 Apple Silicon(또는 T2) 환경의 NIST P-256 키만 지원하며, 상세 튜토리얼·명령 사전은 docs/GUIDE.md에 분리한다.
-->

# enclave-ssh-queue (바이브코딩)

- **소개**: Swift 언어를 직접 다루지 않는 상태에서 AI 코딩 에이전트와의 협업(바이브코딩)으로 제작 중인 파일럿 프로젝트입니다. AI 코딩 에이전트와 협업하는 과정에서 변경 지점이 한꺼번에 커지거나 원격 푸시·서명 직전에 수정 범위와 호출 영향을 놓치기 쉬운 문제를 풀기 위해 시작했습니다. Apple Secure Enclave 하드웨어 키를 직접 제어하면서, 불변 Git 스냅샷 기반 **3계층 호출 그래프 영향 범위·3~5파일 슬라이스·P4Merge 불변 Diff 뷰어**로 변경 지점을 먼저 검토하고, 영속 아웃박스(`SQLite3` Write-Ahead Logging)에서 Touch ID 1회 ON/OFF 토글과 마우스 클릭으로 개별·일괄 승인하는 macOS 메뉴바 SSH 에이전트입니다.
- **실측 · 특징**: 제3자 Swift 패키지 의존성 `0`개(macOS 시스템 프레임워크 전용), `self-pipe` 이벤트 소켓 대기 CPU `0%` · 동시 연결 상한 `64`, `BEGIN IMMEDIATE` 원자 단일 점유 및 연결 전 게이트(`gate.sock` · `ssh-gate`) 유휴 만료 `0`건, 불변 스냅샷 TOCTOU·심볼릭 링크·옵션 주입 차단, 기술 스택 `20`종 자동 추적(`--check`), `SLSA v1.0`/`SPDX 2.3` 릴리스.
- **설치 · 쇼케이스**: `brew tap coralstay/tap && brew install --cask coralstay/tap/enclave-ssh-queue` · [상세 사용 가이드 (`docs/GUIDE.md`)](docs/GUIDE.md) · [릴리스 및 Homebrew 가이드](docs/operations/RELEASE_AND_HOMEBREW_GUIDE.md)
- **설계 · 운영 문서**: [아키텍처](docs/architecture/ARCHITECTURE.md) · [아웃박스·동시성](docs/architecture/OUTBOX_AND_CONCURRENCY_DESIGN.md) · [프로토콜·CLI](docs/architecture/SSH_AGENT_PROTOCOL_AND_CLI.md) · [CI/CD·검증 가이드](docs/operations/CICD_AND_VERIFICATION_GUIDE.md) · [배포·릴리스](docs/operations/RELEASE_AND_HOMEBREW_GUIDE.md) · [이전·장애 런북](docs/operations/MIGRATION_AND_RUNBOOK.md) · [보안 감사·위협 모델](docs/security/THREAT_MODEL_AND_AUDIT.md) · [지원 환경·한계](docs/compatibility.md) · [기술 스택 추적 (20종)](docs/tech-stack/README.md) · [전체 문서](docs/README.md)
- **실측 · 근거**: [표준 검증 리포트 (`VERIFICATION.md`)](docs/docsync/VERIFICATION.md) · [운영·공급망 리포트 (`OPS_REPORT.md`)](docs/ops-reports/OPS_REPORT.md) · [참고 규격 (`references/README.md`)](references/README.md) · [보안 정책 (`SECURITY.md`)](SECURITY.md)

---

## 1. 핵심 구조

```mermaid
flowchart LR
    SSH["git / ssh / ssh-keygen"] -->|"AF_UNIX (0600) + self-pipe poll"| SRV["SSHAgentSocketServer (연결 상한 64)"]
    GATE["ssh-gate (core.sshCommand)"] -->|"gate.sock 연결 전 무제한 대기"| Q["actor ApprovalQueueCoordinator"]
    SRV -->|"KERN_PROCARGS2 · 불변 Git 영향 범위"| INSP["PeerProcessInspector · BlastRadiusAnalyzer"]
    INSP -->|"3~5파일 슬라이스 · 불변 Diff 스냅샷"| DIFF["ApprovalSlicePolicy · DiffViewerLauncher"]
    INSP --> Q
    Q <-->|"BEGIN IMMEDIATE 원자 단일 점유"| DB["OutboxStore (SQLite3 WAL outbox.db)"]
    UI["메뉴바 팝오버 (P4Merge Diff · Touch ID 1회 토글)"] -->|"generation 재진입 차단"| U["actor UnlockSessionManager"]
    UI -->|"변경 지점 확인 후 [승인] · [리프레시]"| Q
    Q -->|"전용 직렬 큐 (액터 비블로킹)"| SE["SecureEnclaveKeyStore (Apple Secure Enclave P-256)"]
    SE -->|"ecdsa-sha2-nistp256 서명"| SRV
```

| 키 역할 (예시 이름) | 권장 정책 | 동작 및 보안 의도 |
| :--- | :--- | :--- |
| **원격 저장소 인증 키** (`human-auth-github`) | `toggle-click` | 변경 파일·영향 범위·P4Merge Diff 검토 후 Touch ID 1회 ON/OFF 토글 + 마우스 클릭 승인, `gate.sock` 사전 대기로 GitHub 유휴 끊김 차단 |
| **사람 커밋·승인 서명 키** (`human-sign-git`) | `toggle-click` 또는 `biometry-timed` | 사람 전용 `allowed_signers` · `human-signers` 등록. 동일 사용자 우회 차단 시 `biometry-timed` 선택 |
| **인공지능 에이전트 서명 키** (`ai-sign-antigravity`, `ai-sign-claude-code`) | `auto-sign` | 비추출 하드웨어 키 즉시 서명 + `outbox.db` `AUTO_APPROVED` 영구 감사 기록, 사람 게이트와 분리 |

---

## 2. 저장소 구조

```text
enclave-ssh-queue/
├── Package.swift          # Swift 6 패키지 및 실행 타깃 정의 (macOS 14+, 외부 의존성 0개)
├── Sources/               # EnclaveSSHQueueCore(프로토콜·아웃박스·영향 범위·Diff·키) · EnclaveSSHQueueCLI(메뉴바 앱·CLI)
├── Tests/                 # 8개 스위트 단위 · 정책 · 3계층 호출 그래프 · TOCTOU · 10중 동시성 · OpenSSH/ssh-gate 종단간 테스트
├── scripts/               # 4계층 호스트 스모크(smoke_host.py) · 기술 스택 추적 생성/검증기(generate_tech_stack_docs.py)
├── docs/                  # GUIDE · 아키텍처 · 운영/CI/런북 · 보안 · 호환성 · 기술 스택 추적(20종) · 운영/docsync 리포트
├── references/            # 적용 외부 표준 규격(OpenSSH · RFC 4251/5656 · SQLite3 · SLSA/SPDX) 및 내부 계약
└── Makefile               # build · release · test · app · autostart · lint · tech-stack-check · docsync-check · smoke-host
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

### 소스 빌드 · 전체 검증 및 사람·기계(AI) 키 세트 일괄 구성

```bash
make test                                                           # 1~3계층 단위·영향 범위·동시성·OpenSSH/ssh-gate 종단간 테스트
make lint && make tech-stack-check && make docsync-check            # 헤더 · 기술 스택 20종 정합성 · docsync v2.1 엄격 검증
make smoke-host                                                     # 4계층 호스트 실소켓·신원·코드서명·린트·CLI 감사 스모크
enclave-ssh-queue identity init --agents ai-sign-antigravity,ai-sign-claude-code
enclave-ssh-queue identity apply --register-github                  # 키 생성·.pub·allowed_signers·~/.ssh/config 비파괴 적용
enclave-ssh-queue identity verify                                   # 사람/AI 키 분리 불변식 일괄 검증
```

`SLSA v1` 출처 증명 검증(`gh attestation verify`), 수동 `keygen`/`rename-key`, 전체 15개 명령줄 인터페이스 사전(`serve` · `gate` · `blast` · `diff` · `rename-key` · `outbox` 등)은 [상세 가이드 (`docs/GUIDE.md`)](docs/GUIDE.md)를 참고합니다.

---

## 4. 문서 지도

| 문서 | 경로 | 내용 |
| :--- | :--- | :--- |
| **상세 사용 가이드** | [`docs/GUIDE.md`](docs/GUIDE.md) | 6대 설계 원칙, 키 역할 분리 상세, 설치·`identity` 절차, 15개 명령줄 사전, 정책별 신뢰 경계 |
| **시스템 아키텍처** | [`docs/architecture/ARCHITECTURE.md`](docs/architecture/ARCHITECTURE.md) | `Core` 대 `CLI` 모듈 경계, 액터·스레드 격리, 의존성 역전, 외부 결합 `0` 구조 |
| **아웃박스 · 동시성 설계** | [`docs/architecture/OUTBOX_AND_CONCURRENCY_DESIGN.md`](docs/architecture/OUTBOX_AND_CONCURRENCY_DESIGN.md) | `SQLite3 WAL` 스키마, `BEGIN IMMEDIATE` 상태 머신, `self-pipe`, `generation` 재진입 방어 |
| **OpenSSH 프로토콜 · CLI** | [`docs/architecture/SSH_AGENT_PROTOCOL_AND_CLI.md`](docs/architecture/SSH_AGENT_PROTOCOL_AND_CLI.md) | 4바이트 프레이밍, `ecdsa-sha2-nistp256`, 커널 피어 검사기, 명령줄 인터페이스 계약 |
| **기술 스택 추적 허브 (20종)** | [`docs/tech-stack/README.md`](docs/tech-stack/README.md) | Swift 6·Secure Enclave·SQLite3·OpenSSH·변경 지점 검토 엔진·CI/공급망 4단계 추적 및 `--check` |
| **CI/CD · 4계층 검증 가이드** | [`docs/operations/CICD_AND_VERIFICATION_GUIDE.md`](docs/operations/CICD_AND_VERIFICATION_GUIDE.md) | 1~4계층 로컬·호스트 검증, `macos-15` CI 게이트, `v*` 무인 릴리스 파이프라인 |
| **릴리스 · Homebrew 가이드** | [`docs/operations/RELEASE_AND_HOMEBREW_GUIDE.md`](docs/operations/RELEASE_AND_HOMEBREW_GUIDE.md) | 2단계 무인 릴리스, `SLSA v1.0`, `SPDX 2.3`, `coralstay/homebrew-tap` 운영 |
| **키 이전 · 장애 런북** | [`docs/operations/MIGRATION_AND_RUNBOOK.md`](docs/operations/MIGRATION_AND_RUNBOOK.md) | 무잠금(Zero-Lockout) 4종 키 이전 절차 및 5종 운영 장애 진단·복구 |
| **STRIDE 위협 모델 · 보안** | [`docs/security/THREAT_MODEL_AND_AUDIT.md`](docs/security/THREAT_MODEL_AND_AUDIT.md) | STRIDE 6범주 위협 분석, 구현 대조표, 잔여 위협 및 [`SECURITY.md`](SECURITY.md) 제보 정책 |
| **지원 환경 · 호환성** | [`docs/compatibility.md`](docs/compatibility.md) | macOS 14+ Apple Silicon/T2, NIST P-256·OpenSSH 범위, Git·`iTerm2` 연동, 가상 러너 한계 |
| **운영 · 검증 리포트** | [`docs/ops-reports/OPS_REPORT.md`](docs/ops-reports/OPS_REPORT.md) · [`docs/docsync/VERIFICATION.md`](docs/docsync/VERIFICATION.md) | 로컬 데몬 운영·공급망·`$0` 비용 경계 리포트 및 `docsync v2.1` 검증 요약 |
| **참고 규격 · 전체 색인** | [`references/README.md`](references/README.md) · [`docs/README.md`](docs/README.md) | OpenSSH·RFC 4251/5656·SQLite3·SLSA/SPDX 출처, [`CONTRIBUTING.md`](CONTRIBUTING.md), [`CHANGELOG.md`](CHANGELOG.md) |

---

## 5. 적용 경계 및 라이선스

- **하드웨어 · 플랫폼 경계**: macOS 14 이상 Apple Silicon 또는 T2 칩의 `Secure Enclave` NIST P-256 (`ecdsa-sha2-nistp256`) 키만 지원합니다. Ed25519·RSA·Linux·Windows 및 다중 데몬 동시 쓰기는 범위 밖입니다([지원 환경 · 호환성](docs/compatibility.md)).
- **신뢰 · 공증 경계**: 모든 개인키 원문은 칩 내부에 고정되며 소켓·데이터베이스 권한(`0600`), `getpeereid`, `Hardened Runtime` 서명, 자리 비움 5종 이벤트 자동 `OFF`로 보호합니다. `toggle-click` 정책은 동일 macOS 사용자 계정이 침해되지 않음을 전제하며, 동일 사용자 악성 코드의 직접 호출까지 하드웨어로 차단하려면 `--policy biometry-timed`를 사용합니다. 유료 Apple Developer ID 공증 전까지는 `gh attestation verify`(`SLSA v1.0`) 후 `xattr -dr com.apple.quarantine` 절차가 필요합니다.
- **독립성 및 라이선스**: 외부 Swift 패키지·`Secretive`·`dev-toolchain` 결합 `0`의 완전 독립 모듈이며 [`coralstay/homebrew-tap`](https://github.com/coralstay/homebrew-tap)으로 배포합니다. 라이선스는 `AGPL-3.0-only` ([`LICENSE`](LICENSE))입니다.
