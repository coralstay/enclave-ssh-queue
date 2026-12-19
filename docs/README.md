---
title: docs-index
description: enclave-ssh-queue 설계·보안·운영·호환성·상세 가이드·검증 문서 전체 색인
authors: [coralstay]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-17'
updated_date: '2026-12-19'
---
<!--
[왜] 아키텍처·아웃박스 동시성·프로토콜·상세 가이드·호환성·릴리스 배포·이전 런북·위협 모델·검증 리포트를 한곳에서 탐색할 수 있게 묶는다.
[동작] 문서별 경로·목적·대조 대상 소스 파일을 표로 정리한다.
[확인] 링크 대상 모든 문서가 저장소 내에 실재하며 docsync check --strict와 source-header lint --strict를 통과하는지 확인한다.
[한계] 세부 API 시그니처는 각 Swift 소스 파일을 정본으로 한다.
-->

# enclave-ssh-queue 문서 색인 (`docs/`)

`enclave-ssh-queue`의 설계 결정, 동시성 모델, 프로토콜 규격, 상세 사용 가이드, 지원 환경 경계, 자동 릴리스·Homebrew 배포, 4종 키 이전 절차 및 보안 위협 모델을 실제 구현 코드와 1:1로 맞춰 정리한 문서 모음입니다.

| 분류 | 문서 | 다루는 내용 | 대조 소스 |
| :--- | :--- | :--- | :--- |
| **1. 상세 가이드** | [GUIDE.md](./GUIDE.md) | 6대 설계 원칙, 키 역할별 권장 분리, Homebrew·소스 빌드·`identity` 절차, 전체 14개 명령줄 사전, 정책별 보안 경계 | `main.swift`, `Makefile` |
| **2. 아키텍처** | [ARCHITECTURE.md](./architecture/ARCHITECTURE.md) | 모듈 경계(`Core` vs `CLI`), 액터·스레드 격리, 의존성 방향, 종단간 데이터 흐름 | `Package.swift`, `MenuBarAgentApp.swift` |
| **3. 상태·동시성** | [OUTBOX_AND_CONCURRENCY_DESIGN.md](./architecture/OUTBOX_AND_CONCURRENCY_DESIGN.md) | `SQLite3` 선행 쓰기 로그(`outbox.db`) 스키마, 원자적 상태 머신, `self-pipe` 소켓, `generation` 재진입 방어, `iTerm2` 서킷 브레이커 | `OutboxStore.swift`, `ApprovalQueue.swift`, `UnlockSession.swift`, `SSHAgentSocketServer.swift` |
| **4. 프로토콜·인터페이스** | [SSH_AGENT_PROTOCOL_AND_CLI.md](./architecture/SSH_AGENT_PROTOCOL_AND_CLI.md) | OpenSSH 에이전트 메시지 규격, 분할 읽기 조립기, `ecdsa-sha2-nistp256` 와이어 인코딩, 커널 피어 검사기, 명령줄 인터페이스 계약 | `SSHAgentFraming.swift`, `SSHAgentProtocol.swift`, `SSHWireFormat.swift`, `PeerProcessInspector.swift`, `main.swift` |
| **5. 호환성·한계** | [compatibility.md](./compatibility.md) | macOS 14+ Apple Silicon/T2, NIST P-256·OpenSSH 프로토콜 부분집합, Git·`iTerm2` 연동, 가상 러너 대 물리 호스트 경계 | `Package.swift`, `.github/workflows/ci.yml` |
| **6. 릴리스·배포** | [RELEASE_AND_HOMEBREW_GUIDE.md](./operations/RELEASE_AND_HOMEBREW_GUIDE.md) | `ci.yml` · `release.yml` 2단계 무인 릴리스, `SLSA v1` 빌드 출처 증명, `SPDX 2.3`, `coralstay/homebrew-tap` 운영 및 3단계 공증 확장 | `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `Makefile` |
| **7. 이전·장애 런북** | [MIGRATION_AND_RUNBOOK.md](./operations/MIGRATION_AND_RUNBOOK.md) | 4종 키 역할 분리 생성, GitHub·`allowed_signers`·`~/.ssh/config`·셸/에이전트 전환, 장애 진단 런북 | `main.swift`, `OutboxStore.swift` |
| **8. 보안 감사·위협 모델** | [THREAT_MODEL_AND_AUDIT.md](./security/THREAT_MODEL_AND_AUDIT.md) | STRIDE 6범주 위협 분석, 구현된 방어 대조표, 잔여 위협과 `biometry-timed` 완화 전략 | `SecureEnclaveKeyStore.swift`, `SSHAgentSocketServer.swift`, `MenuBarAgentApp.swift`, `Makefile` |
| **9. 검증 리포트** | [VERIFICATION.md](./docsync/VERIFICATION.md) | `docsync v2` 단일 사실 원장(`facts.v1.json`) 기반 표준 문서일치 검증 리포트 | `.docsync.json`, `docs/docsync/facts.v1.json` |

- 참고 규격 및 출처: [`references/README.md`](../references/README.md)
- 루트 정책 문서: [`README.md`](../README.md) · [`SECURITY.md`](../SECURITY.md) · [`CHANGELOG.md`](../CHANGELOG.md) · [`CONTRIBUTING.md`](../CONTRIBUTING.md) · [`LICENSE`](../LICENSE)
