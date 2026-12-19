---
title: enclave-ssh-queue-references
description: enclave-ssh-queue 구현과 보안·프로토콜·배포 검증에 직접 적용된 표준 규격 및 내부 계약 출처 목록
authors: [coralstay, ai-antigravity]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-19'
updated_date: '2026-12-19'
---
<!--
[왜] OpenSSH 와이어 인코딩, Apple Secure Enclave 제어, SQLite3 WAL 단일 점유, POSIX 피어 격리, SLSA/SPDX 배포 산출물이 어떤 규격에 근거하는지 추적 가능하게 남긴다.
[동작] enclave-ssh-queue 코드와 워크플로가 직접 구현·검증하는 외부 기술 표준과 워크스페이스 내부 계약을 표로 정리한다.
[확인] Sources/EnclaveSSHQueueCore/, Tests/EnclaveSSHQueueCoreTests/, .github/workflows/release.yml과 대조해 확인한다.
[한계] 구현이나 검증 파이프라인에 직접 반영되지 않은 일반 참고 문헌은 수록하지 않는다.
-->

# enclave-ssh-queue 참고 규격 및 출처 (`references`)

## 1. 적용 외부 표준 규격

| 영역 | 표준 · 플랫폼 규격 | 적용 모듈 · 워크플로 |
| :--- | :--- | :--- |
| **OpenSSH 에이전트 프로토콜** | OpenSSH `PROTOCOL.agent` (`draft-miller-ssh-agent`, 메시지 코드 `5`/`11`/`12`/`13`/`14`) | `Sources/EnclaveSSHQueueCore/SSHAgentFraming.swift`, `SSHAgentProtocol.swift` |
| **OpenSSH 커밋·객체 서명** | OpenSSH `PROTOCOL.sshsig` (`SSHSIG` 매직·네임스페이스·해시 알고리즘) | `Sources/EnclaveSSHQueueCore/SSHAgentProtocol.swift`, `Tests/.../EndToEndOpenSSHAgentTests.swift` |
| **SSH 와이어 · 타원곡선 서명** | `RFC 4251` (`string` · `mpint` 인코딩), `RFC 5656` (`ecdsa-sha2-nistp256`) | `Sources/EnclaveSSHQueueCore/SSHWireFormat.swift`, `Tests/.../SSHWireAndFramingTests.swift` |
| **하드웨어 키 · 생체인증** | Apple `CryptoKit` (`SecureEnclave.P256.Signing.PrivateKey`), `LocalAuthentication` (`LAContext`, `.biometryCurrentSet`) | `Sources/EnclaveSSHQueueCore/SecureEnclaveKeyStore.swift`, `UnlockSession.swift` |
| **영속 트랜잭션 아웃박스** | `SQLite3` Write-Ahead Logging (`WAL`), `PRAGMA synchronous = FULL`, `BEGIN IMMEDIATE` 단일 점유 | `Sources/EnclaveSSHQueueCore/OutboxStore.swift` |
| **유닉스 소켓 · 피어 커널 검사** | `POSIX.1` (`AF_UNIX`, `poll`, `pipe`, `execv`, `SIGPIPE`), Darwin BSD (`getpeereid`, `LOCAL_PEERPID`, `KERN_PROCARGS2`, `PROC_PIDVNODEPATHINFO`, `PROC_PIDTBSDINFO`) | `Sources/EnclaveSSHQueueCore/SSHAgentSocketServer.swift`, `PreConnectGateServer.swift`, `PeerProcessInspector.swift` |
| **공급망 출처 · 자재 명세서** | `SLSA v1` Build Provenance (`actions/attest-build-provenance@v2`), `SPDX 2.3` SBOM | `.github/workflows/release.yml`, `docs/operations/RELEASE_AND_HOMEBREW_GUIDE.md` |
| **보안 위협 모델링** | STRIDE 6범주 위협 분석(Spoofing · Tampering · Repudiation · Information Disclosure · Denial of Service · Elevation of Privilege) | `docs/security/THREAT_MODEL_AND_AUDIT.md`, `SECURITY.md` |

---

## 2. 워크스페이스 내부 계약

- **표준 문서 포맷 및 문서일치 (`docsync` v2)**: `DOCUMENT_FORMAT_SPEC` (`system_tool` 필수 문서 매트릭스 및 `README.md` 5단 요약·5절 규격)
- **명령줄 블랙박스 계약 (`CLI-01` ~ `CLI-05`)**: `cli-audit` (`NO_COLOR=1` 준수, 미지원 플래그 종료 코드 `2`, `--help`/`--version` 표준 출력)
- **소스·문서 머리말 규약 (`source-header`)**: 7필드 `YAML` 머리말 및 `[왜][동작][확인][한계]` 4절 주석 (`make lint`)
