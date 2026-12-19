---
title: enclave-ssh-queue 기술 스택 — 01. Swift 6 코어 · Apple Secure Enclave · macOS 시스템 계층
description: '제3자 Swift 패키지 0개를 유지하며 Swift 6, SwiftPM, CryptoKit, Security.framework, LocalAuthentication, SwiftUI, AppKit, Darwin POSIX 커널 API로 하드웨어 키 격리와 메뉴바 승인 UX를 구현한 핵심 계층'
authors: [coralstay, ai-antigravity]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-19'
updated_date: '2026-12-19'
---
<!--
[왜] 01. Swift 6 코어 · Apple Secure Enclave · macOS 시스템 계층 영역의 기술 채택 근거, 실제 사용 코드 경로, 공식 문서 세부 절 및 표준·오픈소스 참조를 고정한다.
[동작] docs/tech-stack/catalog.json에서 영역별 기술 카드를 결정론적으로 렌더링한다.
[확인] python3 scripts/generate_tech_stack_docs.py --check로 카탈로그와 마크다운 1:1 일치를 검증한다.
[한계] 외부 문서 URL 도달 가능성은 오프라인 --check 범위 밖이다.
-->

# 01. Swift 6 코어 · Apple Secure Enclave · macOS 시스템 계층

> 상위 허브: [enclave-ssh-queue 기술 스택 추적 허브](README.md) · 단일 정본: [`catalog.json`](catalog.json)

제3자 Swift 패키지 0개를 유지하며 Swift 6, SwiftPM, CryptoKit, Security.framework, LocalAuthentication, SwiftUI, AppKit, Darwin POSIX 커널 API로 하드웨어 키 격리와 메뉴바 승인 UX를 구현한 핵심 계층

---

## Swift 6 & Swift Concurrency (`swift-tools-version: 6.0`)

- **분류**: 언어 · 동시성 런타임
- **역할**: 엄격 동시성(actor 격리 · Sendable)으로 대기열·잠금 해제 세션·소켓 상태의 데이터 경합을 컴파일 시점에 차단
- **공식 문서 루트**: [https://docs.swift.org/swift-book/documentation/the-swift-programming-language/concurrency/](https://docs.swift.org/swift-book/documentation/the-swift-programming-language/concurrency/)
- **오픈소스 · 표준 저장소**: [https://github.com/swiftlang/swift](https://github.com/swiftlang/swift) (`swift-6.0-RELEASE`)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`Package.swift`](../../Package.swift) | swift-tools-version: 6.0 및 macOS 14 타깃 고정 |
| [`Sources/EnclaveSSHQueueCore/ApprovalQueue.swift`](../../Sources/EnclaveSSHQueueCore/ApprovalQueue.swift) | actor ApprovalQueueCoordinator로 동시 요청 직렬화 및 세대 보호 |
| [`Sources/EnclaveSSHQueueCore/UnlockSession.swift`](../../Sources/EnclaveSSHQueueCore/UnlockSession.swift) | actor UnlockSessionManager로 Touch ID ON/OFF 토글 세대 재진입 방어 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| Swift Concurrency (Actors & Sendable) | [링크](https://docs.swift.org/swift-book/documentation/the-swift-programming-language/concurrency/) | 액터 격리와 Sendable 불변 값 전달로 공유 가변 상태의 데이터 레이스를 컴파일 단계에서 제거 |

### 3. 표준 · 오픈소스 고정 참조

| 항목 | 고정 참조 | 근거 |
| :--- | :--- | :--- |
| swiftlang/swift 6.0 릴리스 태그 | [참조](https://github.com/swiftlang/swift/releases/tag/swift-6.0-RELEASE) | Swift 6 엄격 동시성 언어 모드 기준선 |

---

## Swift Package Manager (`6.0 (외부 패키지 의존성 0개)`)

- **분류**: 빌드 · 모듈 경계
- **역할**: EnclaveSSHQueueCore(순수 코어 라이브러리) · EnclaveSSHQueueCLI(메뉴바 앱/CLI) · EnclaveSSHQueueCoreTests 3타깃 분리 빌드
- **공식 문서 루트**: [https://www.swift.org/documentation/package-manager/](https://www.swift.org/documentation/package-manager/)
- **오픈소스 · 표준 저장소**: [https://github.com/swiftlang/swift-package-manager](https://github.com/swiftlang/swift-package-manager) (`swift-6.0-RELEASE`)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`Package.swift`](../../Package.swift) | 제3자 패키지 0개, 코어·CLI·테스트 타깃 선언 |
| [`Makefile`](../../Makefile) | swift build / swift test / swift build -c release 및 모듈 캐시 격리 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| Swift Package Manager 공식 문서 | [링크](https://www.swift.org/documentation/package-manager/) | 외부 의존성 0개의 결정론적 단일 패키지 그래프 구성 |

### 3. 표준 · 오픈소스 고정 참조

| 항목 | 고정 참조 | 근거 |
| :--- | :--- | :--- |
| swift-package-manager 6.0 릴리스 태그 | [참조](https://github.com/swiftlang/swift-package-manager/releases/tag/swift-6.0-RELEASE) | SwiftPM 6.0 빌드·테스트 드라이버 기준 |

---

## Apple CryptoKit & Security.framework (Secure Enclave) (`macOS 14+ SDK`)

- **분류**: 하드웨어 암호화 · 키 저장소
- **역할**: Apple Secure Enclave 칩 내부에 비추출 NIST P-256 키를 생성·보관하고 ecdsa-sha2-nistp256 서명을 수행
- **공식 문서 루트**: [https://developer.apple.com/documentation/cryptokit/secureenclave](https://developer.apple.com/documentation/cryptokit/secureenclave)
- **소스 공개 경계**: `apple_system_framework` (비공개 운영체제 시스템 프레임워크 — 공식 문서 및 규격 참조)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`Sources/EnclaveSSHQueueCore/SecureEnclaveKeyStore.swift`](../../Sources/EnclaveSSHQueueCore/SecureEnclaveKeyStore.swift) | Secure Enclave 키 생성·조회·정책별(toggle-click/biometry-timed/auto-sign) 서명 실행 |
| [`Sources/EnclaveSSHQueueCore/IdentityManager.swift`](../../Sources/EnclaveSSHQueueCore/IdentityManager.swift) | 사람 인증·서명 키와 AI 에이전트 서명 키 분리 생성 및 .pub 내보내기 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| CryptoKit SecureEnclave API | [링크](https://developer.apple.com/documentation/cryptokit/secureenclave) | 개인키 원문이 Secure Enclave 실리콘 외부로 유출되지 않는 하드웨어 키 생성 및 ECDSA P-256 서명 |
| Security.framework Keychain Services | [링크](https://developer.apple.com/documentation/security/keychain_services) | SecAccessControl 플래그(.biometryCurrentSet 등)와 키체인 메타데이터 영속화 |

---

## Apple LocalAuthentication (LAContext) (`macOS 14+ SDK`)

- **분류**: 생체 인증
- **역할**: Touch ID 1회 ON/OFF 승인 토글 및 biometry-timed 하드웨어 생체 인증 정책 게이트 구현
- **공식 문서 루트**: [https://developer.apple.com/documentation/localauthentication/lacontext](https://developer.apple.com/documentation/localauthentication/lacontext)
- **소스 공개 경계**: `apple_system_framework` (비공개 운영체제 시스템 프레임워크 — 공식 문서 및 규격 참조)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`Sources/EnclaveSSHQueueCore/UnlockSession.swift`](../../Sources/EnclaveSSHQueueCore/UnlockSession.swift) | Touch ID 1회 평가 후 ON/OFF 토글 상태 전이 및 세대 무효화 |
| [`Sources/EnclaveSSHQueueCore/SecureEnclaveKeyStore.swift`](../../Sources/EnclaveSSHQueueCore/SecureEnclaveKeyStore.swift) | biometry-timed 키 서명 시 LAContext 결합 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| LAContext 생체 인증 평가 | [링크](https://developer.apple.com/documentation/localauthentication/lacontext) | 자동 팝업 없이 사용자가 명시적으로 ON 토글을 클릭할 때만 Touch ID 평가 실행 |

---

## SwiftUI (MenuBarExtra · Popover · Diff Inspector) (`macOS 14+ SDK`)

- **분류**: 데스크톱 사용자 인터페이스
- **역할**: 대기열 카드, Touch ID 토글, 1-depth 폭발 반경 배지, 내장 Diff 시트를 macOS 메뉴바 팝오버로 제공
- **공식 문서 루트**: [https://developer.apple.com/documentation/swiftui/menubarextra](https://developer.apple.com/documentation/swiftui/menubarextra)
- **소스 공개 경계**: `apple_system_framework` (비공개 운영체제 시스템 프레임워크 — 공식 문서 및 규격 참조)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`Sources/EnclaveSSHQueueCLI/MenuBarAgentApp.swift`](../../Sources/EnclaveSSHQueueCLI/MenuBarAgentApp.swift) | MenuBarExtra 및 상태 배지 진입점 |
| [`Sources/EnclaveSSHQueueCLI/QueuePopoverView.swift`](../../Sources/EnclaveSSHQueueCLI/QueuePopoverView.swift) | 승인·거절·리프레시·일괄 승인 카드 UI 및 토글 OFF 잠금 배너 |
| [`Sources/EnclaveSSHQueueCLI/DiffInspectorSheet.swift`](../../Sources/EnclaveSSHQueueCLI/DiffInspectorSheet.swift) | 변경 파일·1-depth 참조 파일 사전 파싱 내장 Diff 뷰어 시트 |
| [`Sources/EnclaveSSHQueueCLI/QueueViewModel.swift`](../../Sources/EnclaveSSHQueueCLI/QueueViewModel.swift) | 메인 액터 상태 바인딩 및 비동기 아웃박스 폴링·갱신 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| SwiftUI MenuBarExtra | [링크](https://developer.apple.com/documentation/swiftui/menubarextra) | LSUIElement 백그라운드 메뉴바 앱으로 Dock 점유 없이 대기열 팝오버 상주 |

---

## AppKit (NSWorkspace · 자리 비움 5종 감시) (`macOS 14+ SDK`)

- **분류**: 운영체제 이벤트 · 자동 잠금
- **역할**: 화면 잠금·화면 보호기·디스플레이 절전·시스템 잠자기·빠른 사용자 전환 5종 이벤트 시 승인 토글을 자동 OFF로 잠금
- **공식 문서 루트**: [https://developer.apple.com/documentation/appkit/nsworkspace](https://developer.apple.com/documentation/appkit/nsworkspace)
- **소스 공개 경계**: `apple_system_framework` (비공개 운영체제 시스템 프레임워크 — 공식 문서 및 규격 참조)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`Sources/EnclaveSSHQueueCLI/MenuBarAgentApp.swift`](../../Sources/EnclaveSSHQueueCLI/MenuBarAgentApp.swift) | NSWorkspace 및 NSDistributedNotificationCenter 자리 비움 5종 알림 구독 |
| [`Sources/EnclaveSSHQueueCore/DiffViewerLauncher.swift`](../../Sources/EnclaveSSHQueueCore/DiffViewerLauncher.swift) | 안전 인자 전달(on run argv) 기반 외부 뷰어(VS Code·iTerm2+nvim·TextEdit) 실행 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| NSWorkspace 시스템 절전·세션 전환 알림 | [링크](https://developer.apple.com/documentation/appkit/nsworkspace) | 자리 비움 시 승인 세션을 즉시 무효화해 물리 접근 위험 축소 |

---

## Darwin / POSIX Kernel API (AF_UNIX · poll · self-pipe · sysctl) (`macOS Darwin XNU`)

- **분류**: 커널 IPC · 피어 신원 검사
- **역할**: 0600 UNIX 도메인 소켓, self-pipe poll 대기(CPU 0%), getpeereid 권한 검증, KERN_PROCARGS2 피어 프로세스 검사, O_NOFOLLOW 심볼릭 링크 탈출 차단
- **공식 문서 루트**: [https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/)
- **오픈소스 · 표준 저장소**: [https://github.com/apple-oss-distributions/xnu](https://github.com/apple-oss-distributions/xnu) (`xnu-10063.101.15`)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`Sources/EnclaveSSHQueueCore/SSHAgentSocketServer.swift`](../../Sources/EnclaveSSHQueueCore/SSHAgentSocketServer.swift) | AF_UNIX 0600 소켓, 연결 상한 64, self-pipe poll, getpeereid UID 검증 |
| [`Sources/EnclaveSSHQueueCore/PreConnectGateServer.swift`](../../Sources/EnclaveSSHQueueCore/PreConnectGateServer.swift) | gate.sock 연결 전 무제한 승인 대기 및 PID 바인딩 단일 사용 티켓 |
| [`Sources/EnclaveSSHQueueCore/PeerProcessInspector.swift`](../../Sources/EnclaveSSHQueueCore/PeerProcessInspector.swift) | KERN_PROCARGS2 · PROC_PIDVNODEPATHINFO · PROC_PIDTBSDINFO 피어 명령·작업 경로 추출 |
| [`Sources/EnclaveSSHQueueCore/BlastRadiusAnalyzer.swift`](../../Sources/EnclaveSSHQueueCore/BlastRadiusAnalyzer.swift) | O_NOFOLLOW 기반 심볼릭 링크 탈출 차단 정규 파일 읽기 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| POSIX poll(2) & self-pipe 패턴 | [링크](https://pubs.opengroup.org/onlinepubs/9699919799/functions/poll.html) | 타임아웃 폴링 없이 클라이언트 소켓과 wakeup 파이프를 동시 감시해 대기 CPU 0%와 0ms 즉시 응답 달성 |

### 3. 표준 · 오픈소스 고정 참조

| 항목 | 고정 참조 | 근거 |
| :--- | :--- | :--- |
| apple-oss-distributions/xnu 릴리스 태그 | [참조](https://github.com/apple-oss-distributions/xnu/releases/tag/xnu-10063.101.15) | macOS 커널 sysctl(KERN_PROCARGS2)·libproc·UNIX 도메인 소켓 구현 기준 |
