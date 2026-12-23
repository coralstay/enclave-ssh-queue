---
title: ARCHITECTURE
description: enclave-ssh-queue 전체 시스템 아키텍처·모듈 경계·액터 및 스레드 격리 설계
authors: [coralstay]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-17'
updated_date: '2026-12-23'
---
<!--
[왜] Secure Enclave 하드웨어 제어·OpenSSH 프로토콜·SQLite3 아웃박스·macOS 메뉴바 화면을 분리해 결정론적 테스트와 무교착 동시성을 동시에 달성하는 구조를 설명한다.
[동작] 2개 타깃(EnclaveSSHQueueCore, EnclaveSSHQueueCLI)의 책임 경계, 의존성 역전 프로토콜, 스레드/액터 실행 모델을 도식과 표로 기술한다.
[확인] Package.swift 및 Sources/ 아래 전 파일의 실제 import·타입 구조와 대조해 작성한다.
[한계] macOS 14 이상 Apple Silicon/T2 단일 머신 로컬 아키텍처에 한정되며 원격 키 공유나 분산 에이전트는 범위 밖이다.
-->

# 시스템 아키텍처 (`ARCHITECTURE`)

## 1. 핵심 설계 목표

1. **다중 요청 교착의 구조적 제거**: 동시에 여러 터미널·세션에서 SSH 서명이 들어와도 생체인증 창을 자동 팝업하거나 기존 인증을 취소하지 않습니다.
2. **하드웨어·화면·코어의 엄격한 분리**: OpenSSH 와이어 프로토콜, `SQLite3` 트랜잭션 아웃박스, 대기열 코디네이터, 토글 세션을 순수 코어 라이브러리(`EnclaveSSHQueueCore`)에 격리해 물리 `Secure Enclave`가 없는 GitHub Actions 가상 macOS 러너에서도 실제 `/usr/bin/ssh-add` · `/usr/bin/ssh-keygen` 종단간 테스트를 결정론적으로 실행합니다.
3. **제3자 의존성 `0`개**: 오직 macOS 기본 프레임워크(`CryptoKit`, `LocalAuthentication`, `Security`, `AppKit`, `SwiftUI`, `SQLite3`, `Darwin`, `Foundation`)만 링크해 공급망 공격 표면과 빌드 마찰을 최소화합니다.

---

## 2. 모듈 및 계층 경계

```mermaid
flowchart TB
    subgraph CLI["EnclaveSSHQueueCLI (명령형 셸 · AppKit / SwiftUI)"]
        MAIN["main.swift<br/>명령줄 진입 · autostart · identity · keygen · rename-key · outbox"]
        APP["MenuBarAgentApp.swift<br/>NSStatusItem · NSPopover · 5종 자리비움 감지"]
        VM["QueueViewModel.swift<br/>@MainActor 상태 바인딩 · 토글 OFF 잠금 가드"]
        VIEW["QueuePopoverView.swift<br/>아웃박스 카드 · 영향 범위 · 사람/AI 키 관리 · 감사 기록"]
    end

    subgraph CORE["EnclaveSSHQueueCore (코어 라이브러리 · 하드웨어/UI 추상화)"]
        SRV["SSHAgentSocketServer.swift<br/>AF_UNIX(0600) agent.sock · getpeereid · self-pipe poll"]
        GATE["PreConnectGateServer.swift<br/>AF_UNIX(0600) gate.sock · 연결 전 무제한 대기 · execv PID 승계"]
        PROTO["SSHAgentFraming / Protocol / WireFormat<br/>4B 프레임 조립 · OpenSSH ECDSA P-256"]
        INSP["PeerProcessInspector.swift<br/>KERN_PROCARGS2 · 세션 LLM 한 줄 사유 · 링크"]
        BLAST["BlastRadiusAnalyzer.swift<br/>git diff -U0 수정 함수 추출 · 1-depth 역추적"]
        QUEUE["ApprovalQueueCoordinator (actor)<br/>정책 분기 · 단일 PID 티켓 · 리프레시 · 직렬 서명 큐"]
        OUTBOX["OutboxStore.swift<br/>SQLite3 WAL outbox.db (0600) · pending-summary.md"]
        UNLOCK["UnlockSessionManager (actor)<br/>Touch ID 단일 실행 · generation 재진입 차단"]
        KEY["SecureEnclaveKeyStore.swift<br/>SigningKeyStore · BiometricUnlocker 구현"]
        IDENT["IdentityManager.swift<br/>사람·기계 GitHub 키 선언형 수명주기"]
    end

    MAIN --> APP & KEY & OUTBOX & IDENT & GATE
    APP --> SRV & GATE & QUEUE & VM & OUTBOX
    VM --> QUEUE & KEY
    VIEW --> VM
    SRV --> PROTO & INSP & QUEUE
    GATE --> INSP & QUEUE
    QUEUE --> OUTBOX & UNLOCK & KEY & BLAST
    IDENT --> KEY
```

---

## 3. 스레드 · 액터 격리 모델

| 실행 컨텍스트 | 담당 컴포넌트 | 책임과 블로킹 규칙 |
| :--- | :--- | :--- |
| **`@MainActor` (UI 주 스레드)** | `MenuBarAgentAppDelegate`, `QueueViewModel`, `QueuePopoverView` | 메뉴바 배지 갱신, 팝오버 열기/닫기, 5종 macOS 자리 비움 알림 수신, 버튼 클릭 전달. 블로킹 I/O 절대 금지. |
| **`actor UnlockSessionManager`** | `UnlockSession.swift` | Touch ID 인증 단일 실행(`inFlightTask` 합류)과 단조 증가 `generation` 번호로 잠금·인증 경합 차단. |
| **`actor ApprovalQueueCoordinator`** | `ApprovalQueue.swift` | 대기 요청 상태, `OutboxStore` 전이 조율, 정책 분기(`auto-sign` 대 `toggle-click`/`biometry-timed`). 실제 하드웨어 서명은 액터 밖으로 위임. |
| **전용 직렬 `DispatchQueue` (`hardwareSignQueue`)** | `ApprovalQueue.swift` 내부 | `Secure Enclave` 하드웨어 서명 호출을 직렬 실행해 액터 스레드 풀 고갈과 동시 하드웨어 경합을 차단. |
| **연결별 백그라운드 `DispatchQueue` (상한 64)** | `SSHAgentSocketServer.swift` | 유닉스 도메인 소켓 `poll([clientFD, wakeReadFD], -1)` 이벤트 대기 및 프레임 송수신. 대기 중 중앙 처리 장치 점유율 `0%`. |
| **비동기 메타데이터 보강 작업** | `PeerProcessInspector.swift` · `BlastRadiusAnalyzer.swift` | 커널 정보(동기·즉시)로 아웃박스 카드를 먼저 띄운 뒤, `iTerm2` 창·탭 제목 조회(`osascript`, 시간 제한 + 서킷 브레이커)와 `git diff -U0` 수정 함수·1~2 depth 참조 파일(영향 범위) 역추적을 백그라운드로 비동기 갱신. |

---

## 4. 의존성 역전(테스트 가능성 경계)

`ApprovalQueueCoordinator`와 `UnlockSessionManager`는 구체 macOS 하드웨어 구현에 직접 결합하지 않고 아래 두 프로토콜에 의존합니다.

- `SigningKeyStore` (`SecureEnclaveKeyStore.swift`):
  - 실운영 구현: `SecureEnclaveKeyStore` (Apple `Secure Enclave` P-256)
  - 테스트 대역: `InMemoryP256KeyStore` (소프트웨어 `CryptoKit.P256`으로 실제 OpenSSH 검증 호환 서명 생성)
- `BiometricUnlocker` (`UnlockSession.swift`):
  - 실운영 구현: `MacOSBiometricUnlocker` (`LAContext.evaluatePolicy` / `evaluateAccessControl`)
  - 테스트 대역: `MockBiometricUnlocker` (지연·재진입·취소 시나리오 결정론적 제어)

---

## 5. 외부 저장소와의 의존 경계 (결합 `0`)

| 대상 저장소 | 관계 방향 | 설명 |
| :--- | :--- | :--- |
| **`enclave-ssh-queue` → 외부** | **종속 없음 (`0`)** | 제3자 Swift 의존성·`Secretive`·`dev-toolchain` 참조 `0`건. Apple 기본 프레임워크만으로 사람·기계 GitHub 키 관리(`IdentityManager.swift`)와 아웃박스 에이전트를 단독 완결. |
| **`coralstay/homebrew-tap` → `enclave-ssh-queue`** | 단방향 배포 채널 | GitHub Release(`v*`) 아카이브와 `SHA-256`을 Cask(`Casks/enclave-ssh-queue.rb`)로 배포. |
| **`coralstay/dev-toolchain`** | **완전 분리 (`0`)** | `dev-toolchain`은 언어 런타임·`@oss`·`~/githubs/bin`만 관리하고 SSH·서명 키 선행 의존을 두지 않음. |
