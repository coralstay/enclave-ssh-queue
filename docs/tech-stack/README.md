---
title: enclave-ssh-queue 기술 스택 · 공식 문서 · 표준·오픈소스 추적 허브
description: 'enclave-ssh-queue의 Swift 6 코어, Apple Secure Enclave 및 macOS 시스템 프레임워크, SQLite3·OpenSSH·변경 지점 검토 엔진, CI/CD·공급망 전 기술 스택 추적 지도'
authors: [coralstay, ai-antigravity]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-19'
updated_date: '2026-12-23'
---
<!--
[왜] enclave-ssh-queue에 적용된 언어·시스템 프레임워크·저장소·프로토콜·CI/CD·공급망 전 기술을 코드·공식 문서·표준/오픈소스 참조로 1:1 추적한다.
[동작] docs/tech-stack/catalog.json 단일 정본에서 영역별 문서와 전체 기술 표를 결정론적으로 렌더링한다.
[확인] python3 scripts/generate_tech_stack_docs.py --check 및 scripts/test_tech_stack_docs.py로 검증한다.
[한계] Apple 비공개 macOS 프레임워크는 공식 Apple Developer Documentation 세부 절만 참조한다.
-->

# enclave-ssh-queue 기술 스택 · 공식 문서 · 표준·오픈소스 추적 허브

이 디렉터리는 `enclave-ssh-queue` 저장소에 적용된 전체 기술 스택을 **우리 코드 → 공식 문서 루트 → 공식 문서 세부 절 → 표준·오픈소스 고정 참조** 4단계로 추적하는 단일 정본 허브입니다.

- **단일 정본 데이터**: [`catalog.json`](catalog.json) (총 **20종 기술** · 공식 문서 세부 절 **24건** · 표준/오픈소스 고정 참조 **14건**)
- **자동 무결성 검증**: `python3 scripts/generate_tech_stack_docs.py --check` (로컬 코드 경로 실존 · 움직이는 브랜치 금지 · 워크플로 액션 커버리지 · 마크다운 1:1 일치)
- **연계 문서**: [시스템 아키텍처 (ARCHITECTURE.md)](../architecture/ARCHITECTURE.md)
- **연계 문서**: [아웃박스 · 동시성 설계 (OUTBOX_AND_CONCURRENCY_DESIGN.md)](../architecture/OUTBOX_AND_CONCURRENCY_DESIGN.md)
- **연계 문서**: [CI/CD 및 4계층 검증 가이드 (CICD_AND_VERIFICATION_GUIDE.md)](../operations/CICD_AND_VERIFICATION_GUIDE.md)
- **연계 문서**: [STRIDE 위협 모델 및 보안 감사 (THREAT_MODEL_AND_AUDIT.md)](../security/THREAT_MODEL_AND_AUDIT.md)

---

## 1. 영역별 상세 추적 문서

| 영역 문서 | 포함 기술 수 | 다루는 범위 |
| :--- | ---: | :--- |
| [01. Swift 6 코어 · Apple Secure Enclave · macOS 시스템 계층](01-swift-security-and-os.md) | 7 | 제3자 Swift 패키지 0개를 유지하며 Swift 6, SwiftPM, CryptoKit, Security.framework, LocalAuthentication, SwiftUI, AppKit, Darwin POSIX 커널 API로 하드웨어 키 격리와 메뉴바 승인 UX를 구현한 핵심 계층 |
| [02. 영속 아웃박스 · OpenSSH 프로토콜 · 에이전트 변경 지점 검토 엔진](02-storage-protocol-and-review-engine.md) | 6 | SQLite3 WAL 아웃박스, OpenSSH PROTOCOL.agent·sshsig·ssh-gate, RFC 4251/5656 ECDSA 와이어 포맷, 불변 Git 스냅샷·3계층 호출 그래프 영향 범위·3~5파일 슬라이스 검토 엔진, XCTest/Swift Testing 및 호스트 스모크 계층 |
| [03. 지속적 통합(CI) · 릴리스 · 공급망 증명 · 문서 일관성](03-ci-release-and-supply-chain.md) | 7 | GitHub Actions macos-15 워크플로, Apple codesign Hardened Runtime, SLSA v1.0 출처 증명, SPDX 2.3 SBOM, Homebrew Cask Tap, docsync v2.1, source-header·actionlint·Gitleaks 정적 게이트 |

---

## 2. 전체 기술 스택 한눈에 보기

| 영역 | 기술 | 버전 / 고정 기준 | 역할 요약 | 공식 문서 | 상세 추적 카드 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 01. Swift 6 코어 · Apple Secure Enclave · macOS 시스템 계층 | **Swift 6 & Swift Concurrency** | `swift-tools-version: 6.0` | 엄격 동시성(actor 격리 · Sendable)으로 대기열·잠금 해제 세션·소켓 상태의 데이터 경합을 컴파일 시점에 차단 | [공식 문서](https://docs.swift.org/swift-book/documentation/the-swift-programming-language/concurrency/) | [상세 추적](01-swift-security-and-os.md#swift-6--swift-concurrency-swift-tools-version-60) |
| 01. Swift 6 코어 · Apple Secure Enclave · macOS 시스템 계층 | **Swift Package Manager** | `6.0 (외부 패키지 의존성 0개)` | EnclaveSSHQueueCore(순수 코어 라이브러리) · EnclaveSSHQueueCLI(메뉴바 앱/CLI) · EnclaveSSHQueueCoreTests 3타깃 분리 빌드 | [공식 문서](https://www.swift.org/documentation/package-manager/) | [상세 추적](01-swift-security-and-os.md#swift-package-manager-60-외부-패키지-의존성-0개) |
| 01. Swift 6 코어 · Apple Secure Enclave · macOS 시스템 계층 | **Apple CryptoKit & Security.framework (Secure Enclave)** | `macOS 14+ SDK` | Apple Secure Enclave 칩 내부에 비추출 NIST P-256 키를 생성·보관하고 ecdsa-sha2-nistp256 서명을 수행 | [공식 문서](https://developer.apple.com/documentation/cryptokit/secureenclave) | [상세 추적](01-swift-security-and-os.md#apple-cryptokit--securityframework-secure-enclave-macos-14-sdk) |
| 01. Swift 6 코어 · Apple Secure Enclave · macOS 시스템 계층 | **Apple LocalAuthentication (LAContext)** | `macOS 14+ SDK` | Touch ID 1회 ON/OFF 승인 토글 및 biometry-timed 하드웨어 생체 인증 정책 게이트 구현 | [공식 문서](https://developer.apple.com/documentation/localauthentication/lacontext) | [상세 추적](01-swift-security-and-os.md#apple-localauthentication-lacontext-macos-14-sdk) |
| 01. Swift 6 코어 · Apple Secure Enclave · macOS 시스템 계층 | **SwiftUI (MenuBarExtra · Popover)** | `macOS 14+ SDK` | 대기열 카드, Touch ID 토글, 영향 범위 배지, 사람/AI 분리 키 관리와 P4Merge 불변 Diff 실행을 macOS 메뉴바 팝오버로 제공 | [공식 문서](https://developer.apple.com/documentation/swiftui/menubarextra) | [상세 추적](01-swift-security-and-os.md#swiftui-menubarextra--popover-macos-14-sdk) |
| 01. Swift 6 코어 · Apple Secure Enclave · macOS 시스템 계층 | **AppKit (NSWorkspace · 자리 비움 5종 감시)** | `macOS 14+ SDK` | 화면 잠금·화면 보호기·디스플레이 절전·시스템 잠자기·빠른 사용자 전환 5종 이벤트 시 승인 토글을 자동 OFF로 잠금 | [공식 문서](https://developer.apple.com/documentation/appkit/nsworkspace) | [상세 추적](01-swift-security-and-os.md#appkit-nsworkspace--자리-비움-5종-감시-macos-14-sdk) |
| 01. Swift 6 코어 · Apple Secure Enclave · macOS 시스템 계층 | **Darwin / POSIX Kernel API (AF_UNIX · poll · self-pipe · sysctl)** | `macOS Darwin XNU` | 0600 UNIX 도메인 소켓, self-pipe poll 대기(CPU 0%), getpeereid 권한 검증, KERN_PROCARGS2 피어 프로세스 검사, O_NOFOLLOW 심볼릭 링크 탈출 차단 | [공식 문서](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/) | [상세 추적](01-swift-security-and-os.md#darwin--posix-kernel-api-af_unix--poll--self-pipe--sysctl-macos-darwin-xnu) |
| 02. 영속 아웃박스 · OpenSSH 프로토콜 · 에이전트 변경 지점 검토 엔진 | **SQLite3 (WAL · BEGIN IMMEDIATE · FULLMUTEX)** | `macOS 시스템 libsqlite3` | 승인 대기열과 감사 원장(outbox.db, 권한 0600)을 WAL 모드와 BEGIN IMMEDIATE 원자 단일 점유로 영속화 | [공식 문서](https://www.sqlite.org/wal.html) | [상세 추적](02-storage-protocol-and-review-engine.md#sqlite3-wal--begin-immediate--fullmutex-macos-시스템-libsqlite3) |
| 02. 영속 아웃박스 · OpenSSH 프로토콜 · 에이전트 변경 지점 검토 엔진 | **OpenSSH Agent Protocol · sshsig · ssh-gate** | `OpenSSH PROTOCOL.agent / sshsig` | 4바이트 프레이밍, 분할 읽기 완전 조립, REQUEST_IDENTITIES/SIGN_REQUEST 처리 및 core.sshCommand 연결 전 게이트 연동 | [공식 문서](https://www.openssh.com/specs.html) | [상세 추적](02-storage-protocol-and-review-engine.md#openssh-agent-protocol--sshsig--ssh-gate-openssh-protocolagent--sshsig) |
| 02. 영속 아웃박스 · OpenSSH 프로토콜 · 에이전트 변경 지점 검토 엔진 | **SSH Wire Format & ECDSA NIST P-256 (RFC 4251 · RFC 5656)** | `IETF RFC 4251 / RFC 5656` | Secure Enclave DER(X9.62) 서명을 OpenSSH mpint 쌍(r, s)과 ecdsa-sha2-nistp256 공개키 블롭으로 결정론적 변환 | [공식 문서](https://datatracker.ietf.org/doc/html/rfc5656) | [상세 추적](02-storage-protocol-and-review-engine.md#ssh-wire-format--ecdsa-nist-p-256-rfc-4251--rfc-5656-ietf-rfc-4251--rfc-5656) |
| 02. 영속 아웃박스 · OpenSSH 프로토콜 · 에이전트 변경 지점 검토 엔진 | **Git 불변 스냅샷 · 3계층 하이브리드 호출 그래프 · 3~5파일 슬라이스 검토 엔진** | `Git 2.47+ · libIndexStore · javap · Python ast · TypeScript Compiler API` | 불변 ls-tree/cat-file 스냅샷, 3계층 호출 그래프(Tier 2 SEMANTIC 컴파일러 인덱스/바이트코드 · Tier 1 AST · Tier 3 LEXICAL), 1~2 depth 역추적, 3~5파일 슬라이스 정책, TOCTOU 차단 P4Merge Diff 뷰어로 에이전트 변경 지점을 검증 | [공식 문서](https://git-scm.com/docs) | [상세 추적](02-storage-protocol-and-review-engine.md#git-불변-스냅샷--3계층-하이브리드-호출-그래프--35파일-슬라이스-검토-엔진-git-247--libindexstore--javap--python-ast--typescript-compiler-api) |
| 02. 영속 아웃박스 · OpenSSH 프로토콜 · 에이전트 변경 지점 검토 엔진 | **XCTest & Swift Testing (8대 테스트 스위트)** | `Swift 6.0 Toolchain` | 순수 프로토콜·정책·3계층 호출 그래프·TOCTOU 보안·10중 동시성·실제 OpenSSH/ssh-gate 바이너리 종단간 8개 스위트 자동 검증 | [공식 문서](https://developer.apple.com/documentation/testing) | [상세 추적](02-storage-protocol-and-review-engine.md#xctest--swift-testing-8대-테스트-스위트-swift-60-toolchain) |
| 02. 영속 아웃박스 · OpenSSH 프로토콜 · 에이전트 변경 지점 검토 엔진 | **Python 3 표준 라이브러리 호스트 스모크 · 문서 검증기** | `Python 3.9+ (외부 패키지 0개)` | 4계층 호스트 실소켓·신원·코드 서명 스모크(smoke_host.py) 및 기술 스택 정합성 생성·검증기 구현 | [공식 문서](https://docs.python.org/3/library/index.html) | [상세 추적](02-storage-protocol-and-review-engine.md#python-3-표준-라이브러리-호스트-스모크--문서-검증기-python-39-외부-패키지-0개) |
| 03. 지속적 통합(CI) · 릴리스 · 공급망 증명 · 문서 일관성 | **GitHub Actions (macos-15 CI · 태그 기반 무인 릴리스)** | `macos-15 · SHA 고정 액션` | 매 푸시/PR마다 macos-15-intel(timeout-minutes: 30) Swift 빌드·테스트·기술 스택·docsync 검증을 실행하고 v* 태그로 macos-15 ARM64 무인 릴리스 수행 | [공식 문서](https://docs.github.com/en/actions) | [상세 추적](03-ci-release-and-supply-chain.md#github-actions-macos-15-ci--태그-기반-무인-릴리스-macos-15--sha-고정-액션) |
| 03. 지속적 통합(CI) · 릴리스 · 공급망 증명 · 문서 일관성 | **Apple codesign (Hardened Runtime · .app 번들)** | `macOS Command Line Tools` | EnclaveSSHQueue.app 번들을 Hardened Runtime(--options runtime)으로 서명하고 deep/strict 무결성 검증 | [공식 문서](https://developer.apple.com/documentation/security/hardened_runtime) | [상세 추적](03-ci-release-and-supply-chain.md#apple-codesign-hardened-runtime--app-번들-macos-command-line-tools) |
| 03. 지속적 통합(CI) · 릴리스 · 공급망 증명 · 문서 일관성 | **SLSA v1.0 Build Provenance (actions/attest-build-provenance)** | `SLSA v1.0 · actions/attest-build-provenance` | 배포용 macOS arm64 아카이브에 GitHub Actions OIDC 서명 기반 SLSA 빌드 출처 증명서 부착 | [공식 문서](https://slsa.dev/spec/v1.0/) | [상세 추적](03-ci-release-and-supply-chain.md#slsa-v10-build-provenance-actionsattest-build-provenance-slsa-v10--actionsattest-build-provenance) |
| 03. 지속적 통합(CI) · 릴리스 · 공급망 증명 · 문서 일관성 | **SPDX 2.3 SBOM (Software Bill of Materials)** | `SPDX-2.3` | 릴리스 아카이브의 SHA-256·라이선스(AGPL-3.0-only)·purl·외부 Swift 패키지 0개 사실을 기계 가독 JSON으로 봉인 | [공식 문서](https://spdx.github.io/spdx-spec/v2.3/) | [상세 추적](03-ci-release-and-supply-chain.md#spdx-23-sbom-software-bill-of-materials-spdx-23) |
| 03. 지속적 통합(CI) · 릴리스 · 공급망 증명 · 문서 일관성 | **Homebrew Cask & Tap (coralstay/homebrew-tap)** | `Homebrew 4.x` | GitHub Release 아카이브와 SHA-256을 coralstay/homebrew-tap Cask에 동기화해 1회 설치·업그레이드 제공 | [공식 문서](https://docs.brew.sh/Cask-Cookbook) | [상세 추적](03-ci-release-and-supply-chain.md#homebrew-cask--tap-coralstayhomebrew-tap-homebrew-4x) |
| 03. 지속적 통합(CI) · 릴리스 · 공급망 증명 · 문서 일관성 | **docsync (오프라인 문서 일관성 · 가독성 검증 엔진)** | `v2.1.0 (pinned SHA 72af3e402252)` | 프로젝트 유형(system_tool)별 필수 문서 매트릭스, 5단 요약·5절 README 포맷, 상대 링크·표 구문 및 사실 원장을 검증 | [공식 문서](https://github.com/coralstay/docsync) | [상세 추적](03-ci-release-and-supply-chain.md#docsync-오프라인-문서-일관성--가독성-검증-엔진-v210-pinned-sha-72af3e402252) |
| 03. 지속적 통합(CI) · 릴리스 · 공급망 증명 · 문서 일관성 | **source-header · actionlint · Gitleaks** | `source-header e3b8c121 · actionlint 1.7.12 · Gitleaks 8.x` | 소스·문서 YAML 머리말 및 4절 주석([왜][동작][확인][한계]), GitHub Actions 문법, 비밀 키 유출을 차단 | [공식 문서](https://github.com/coralstay/source-header) | [상세 추적](03-ci-release-and-supply-chain.md#source-header--actionlint--gitleaks-source-header-e3b8c121--actionlint-1712--gitleaks-8x) |
