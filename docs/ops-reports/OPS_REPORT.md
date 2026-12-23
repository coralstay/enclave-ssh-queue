---
title: enclave-ssh-queue 운영 · 릴리스 · 공급망 점검 리포트
description: 'enclave-ssh-queue의 로컬 macOS 데몬 운영 상태, 제3자 의존성 0개 공급망 경계, 릴리스 산출물 및 비용·공증 한계 리포트'
authors: [coralstay, ai-antigravity]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-19'
updated_date: '2026-12-23'
---
<!--
[왜] 클라우드 웹 서비스의 주간 운영 리포트에 대응해, macOS 로컬 데몬형 토이 프로젝트의 운영 경계·공급망·비용·미적용 한계를 투명하게 기록한다.
[동작] 런타임 환경, 제3자 의존성, 배포 채널, 보안·공급망 증명, 비용 경계 및 미검증/유료 공증 경계를 표로 요약한다.
[확인] Package.swift, Makefile, .github/workflows/release.yml, docs/tech-stack/catalog.json 및 scripts/smoke_host.py와 대조한다.
[한계] 클라우드 서버가 없으므로 라이브 HTTP 가용성·TLS 만료 지표는 해당 없으며, 물리 Mac 데몬 상태는 로컬 make smoke-host로 확인한다.
-->

# enclave-ssh-queue 운영 · 릴리스 · 공급망 리포트

> 기준일: `2026-12-23` · 운영 형태: 로컬 macOS 메뉴바 데몬(`LaunchAgent` · `LSUIElement`) 및 CLI · 클라우드 상시 과금: `$0.00/월`

## 1. 운영 · 공급망 요약

| 점검 축 | 현재 상태 | 근거 파일 |
| :--- | :--- | :--- |
| **패키지 버전 · 배포 채널** | `v0.5.2` (`Info.plist`) · GitHub Release + `coralstay/homebrew-tap` Cask | [`Makefile`](../../Makefile), [`.github/workflows/release.yml`](../../.github/workflows/release.yml) |
| **제3자 Swift 패키지 의존성** | `0`개 (macOS 시스템 프레임워크 전용: `CryptoKit`, `Security`, `LocalAuthentication`, `SwiftUI`, `AppKit`, `Darwin`, `SQLite3`) | [`Package.swift`](../../Package.swift) |
| **바이너리 서명 · 공급망 증명** | `Hardened Runtime` (`codesign --verify --deep --strict`), `SLSA v1.0` (`actions/attest-build-provenance`), `SPDX 2.3` SBOM, `SHA256SUMS.txt` | [`.github/workflows/release.yml`](../../.github/workflows/release.yml) |
| **소켓 · 저장소 격리 권한** | `agent.sock`·`gate.sock`·`outbox.db` 권한 `0600`, `getpeereid` 동일 UID 검증, 동시 연결 상한 `64`, 대기 CPU `0%` | [`SSHAgentSocketServer.swift`](../../Sources/EnclaveSSHQueueCore/SSHAgentSocketServer.swift), [`OutboxStore.swift`](../../Sources/EnclaveSSHQueueCore/OutboxStore.swift) |
| **변경 지점 검토 엔진** | 불변 Git 스냅샷(`mkdtemp 0700→0500`, `0400`), 3계층 호출 그래프 영향 범위 역추적, 3~5파일 슬라이스 정책, P4Merge 불변 Diff 뷰어 | [`BlastRadiusAnalyzer.swift`](../../Sources/EnclaveSSHQueueCore/BlastRadiusAnalyzer.swift), [`DiffViewerLauncher.swift`](../../Sources/EnclaveSSHQueueCore/DiffViewerLauncher.swift), [`ApprovalSlicePolicy.swift`](../../Sources/EnclaveSSHQueueCore/ApprovalSlicePolicy.swift) |
| **기술 스택 추적 · 문서 정합성** | 기술 `20`종 4단계 추적(`docs/tech-stack/catalog.json`) + `docsync v2.1` 엄격 검증 | [`docs/tech-stack/README.md`](../tech-stack/README.md), [`docs/docsync/VERIFICATION.md`](../docsync/VERIFICATION.md) |
| **월간 클라우드 운영 비용** | `$0.00/월` (외부 클라우드 서버·데이터베이스 없음, GitHub Actions 공개 저장소 무료 한도) | [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) |

## 2. 알려진 운영 경계 및 미적용 항목

1. **Apple Developer ID 유료 공증(`notarytool`) 미적용**: 현재는 `Hardened Runtime` ad-hoc 서명 + `SLSA v1.0` 출처 증명을 제공하며, 최초 설치 시 `gh attestation verify` 확인 후 `xattr -dr com.apple.quarantine /Applications/EnclaveSSHQueue.app` 절차가 필요합니다.
2. **하드웨어 제약**: macOS 14 이상 Apple Silicon(또는 T2) `Secure Enclave` NIST P-256 키만 지원합니다. GitHub 호스팅 가상 `macos-15` 러너에는 물리 Secure Enclave 칩이 없으므로 하드웨어 서명 경로는 로컬 `make smoke-host`로 검증합니다.
3. **동일 사용자 신뢰 경계**: `toggle-click` 정책은 동일 macOS 사용자 계정이 침해되지 않음을 전제합니다. 동일 사용자 프로세스 우회까지 하드웨어 생체 인증으로 차단해야 하는 키에는 `--policy biometry-timed`를 사용합니다([보안 위협 모델](../security/THREAT_MODEL_AND_AUDIT.md)).
