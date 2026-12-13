---
title: enclave-ssh-queue
description: Apple Secure Enclave 기반 macOS 메뉴바 SSH 에이전트 (Touch ID 1회 잠금 해제 · 마우스 클릭 승인 대기열)
authors: [coralstay]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-14'
updated_date: '2026-12-14'
---
<!--
[왜] 기존 macOS Secure Enclave SSH 에이전트의 자동 Touch ID 팝업·다중 요청 교착(#892)·short read 절단을 제거하고,
  대기열 적재 후 Touch ID 1회 잠금 해제 + 마우스 클릭 승인 워크플로를 제공한다.
[동작] enclave-ssh-queue 설치·키 생성·메뉴바 앱 실행·아키텍처·CLI 명령·보안 한계를 안내한다.
[확인] make test(실제 ssh-add·ssh-keygen -Y sign/verify 종단간 테스트)와 source-header lint --strict로 검증한다.
[한계] macOS 14 이상 Apple Silicon(또는 T2) 환경의 NIST P-256 키만 지원한다.
-->

# enclave-ssh-queue

**Apple Secure Enclave (애플 보안 엔클레이브)** 하드웨어 키를 직접 제어하면서, SSH 서명 요청이 들어올 때 Touch ID 팝업을 제멋대로 띄우지 않고 **대기열(Queue)에 쌓아둔 뒤 Touch ID 1회 잠금 해제 → 마우스 클릭으로 개별·일괄 승인**하는 macOS 메뉴바 SSH 에이전트입니다.

---

## 왜 만들었는가

- 기존 macOS Secure Enclave SSH 에이전트(Secretive 등)는 서명 요청이 들어오는 즉시 시스템 전역에 Touch ID 창을 띄우며, 2건 이상이 겹치거나 비대화형 프로세스가 중간에 취소되면 **다중 요청 대기열 교착**이 발생합니다.
- 또한 4바이트 길이 헤더와 본문이 분할 전송(`short read`)될 때 연결이 끊기는 문제가 보고된 바 있습니다.
- `enclave-ssh-queue`는 다음 원칙으로 이 문제를 구조적으로 해결합니다:
  1. **자동 팝업 0건**: 서명 요청(`SSH_AGENTC_SIGN_REQUEST`)이 들어오면 Touch ID를 자동으로 띄우지 않고 메뉴바 배지 숫자와 함께 대기열에 적재합니다.
  2. **Touch ID 1회 잠금 해제 → 마우스 클릭 승인**: 사용자가 원할 때 메뉴바 팝오버에서 `1분 / 3분 / 5분` 세션을 골라 Touch ID로 1회 잠금 해제(`LAContext` + `evaluateAccessControl` + `touchIDAuthenticationAllowableReuseDuration`)한 뒤, 목록의 호출 프로세스·요청 종류를 확인하고 마우스 클릭으로 개별 또는 일괄 승인합니다.
  3. **즉시 잠금 및 이탈 자동 회수**: `즉시 잠금`(또는 창 닫기 시 자동 잠금, 타이머 만료)을 누르면 `LAContext.invalidate()`가 즉시 호출됩니다. 클라이언트가 `Ctrl+C`나 타임아웃으로 끊어지면 `poll()` + `MSG_PEEK` 감시가 즉시 해당 항목을 대기열에서 제거합니다.
  4. **유료 Apple Developer 인증서 불필요**: `CryptoKit.SecureEnclave.P256.Signing.PrivateKey`의 하드웨어 암호화 핸들(`dataRepresentation`)을 `0600` 원자 파일로 보관하므로 순수 `swift build`만으로 즉시 빌드·실행할 수 있습니다.

---

## 아키텍처

```mermaid
flowchart LR
    SSH["git push / ssh / ssh-keygen"] -->|"UNIX Socket (0600)<br/>4바이트 프레임 완전 조립"| SRV["SSHAgentSocketServer<br/>(연결당 전용 스레드 + EOF 감시)"]
    SRV -->|"요청 적재 (자동 팝업 없음)"| Q["ApprovalQueueCoordinator<br/>(FIFO 대기열 · 감사 기록)"]
    UI["macOS 메뉴바 팝오버 (SwiftUI)"] -->|"1) Touch ID 1회 잠금 해제"| SESS["UnlockSessionManager<br/>(단일 실행 LAContext · 최대 5분)"]
    UI -->|"2) 마우스 클릭 [승인] / [거절]"| Q
    Q -->|"승인 + 유효 LAContext"| SE["SecureEnclaveKeyStore<br/>(Apple Secure Enclave P-256)"]
    SE -->|"ecdsa-sha2-nistp256 서명"| SRV
```

---

## 빠른 시작

### 1. 빌드 및 테스트 (macOS 14+, Apple Silicon / T2, Xcode Command Line Tools)

```bash
make test      # 단위 테스트 + 실제 /usr/bin/ssh-add 및 ssh-keygen -Y sign/verify 종단간 테스트
make release   # 릴리스 바이너리 빌드 (.build/release/enclave-ssh-queue)
make install   # ~/.local/bin/enclave-ssh-queue 설치
```

### 2. Secure Enclave 키 생성 및 GitHub 등록

```bash
enclave-ssh-queue keygen --name github-auth
# 출력된 ecdsa-sha2-nistp256 AAAA... 한 줄을 GitHub Settings -> SSH and GPG keys에 등록
```

### 3. 상주 macOS `.app` 프로그램 설치 및 로그인 시 자동 실행 (권장)

터미널 창을 닫아도 Secretive처럼 항상 우측 상단 메뉴바에 켜져 있게 하려면 `.app` 번들로 설치하고 `LaunchAgent` 자동 실행을 등록합니다.

```bash
make autostart
# -> ~/Applications/EnclaveSSHQueue.app 설치 + ~/Library/LaunchAgents/com.coralstay.enclave-ssh-queue.plist 등록 및 즉시 기동
# 해제: ~/Applications/EnclaveSSHQueue.app/Contents/MacOS/enclave-ssh-queue autostart uninstall
```

*(단발 테스트만 하고 싶을 때는 터미널에서 `enclave-ssh-queue serve --open-window`로 바로 실행할 수 있습니다.)*

### 4. 실제 `git push` / `ssh`에 연결하기

메뉴바 아이콘이 켜져 있더라도, `~/.ssh/config`가 기존 Secretive 소켓을 가리키고 있으면 `git push`는 계속 기존 에이전트로 갑니다. 아래 설정을 적용해야 `enclave-ssh-queue` 대기열로 들어옵니다.

```bash
# 1) 생성한 공개키 파일 저장
enclave-ssh-queue export-pub github-auth > ~/.ssh/enclave_ssh_queue_github-auth.pub

# 2) ~/.ssh/config 에 넣을 Host github.com 설정 조각 확인
enclave-ssh-queue ssh-config --name github-auth
```

다른 터미널에서 테스트:

```bash
export SSH_AUTH_SOCK="$HOME/Library/Application Support/enclave-ssh-queue/agent.sock"
ssh-add -L
ssh -T git@github.com
```

메뉴바의 열쇠 아이콘에 대기 숫자(`1`)가 표시되면 클릭해 팝오버를 열고, **Touch ID로 잠금 해제** 후 **[승인]** 버튼을 마우스로 클릭하면 됩니다.

---

## 명령줄 인터페이스 (`enclave-ssh-queue`)

| 명령 | 설명 |
| :--- | :--- |
| `enclave-ssh-queue serve [--open-window]` | macOS 메뉴바 대기열 UI와 SSH 에이전트 소켓 서버 기동 |
| `enclave-ssh-queue autostart <install\|uninstall\|status>` | macOS 로그인 시 자동 실행(`LaunchAgent` · `KeepAlive`) 등록·해제·상태 확인 |
| `enclave-ssh-queue keygen --name <이름> [--no-biometry]` | Apple Secure Enclave P-256 키 생성 및 OpenSSH 공개키 출력 |
| `enclave-ssh-queue keys [--json]` | 관리 중인 키 목록과 `SHA256:` 지문 조회 |
| `enclave-ssh-queue export-pub <이름>` | 지정한 키의 OpenSSH `.pub` 한 줄 출력 |
| `enclave-ssh-queue delete-key <이름\|UUID>` | 로컬 저장소에서 키 삭제 |
| `enclave-ssh-queue status [--json]` | 소켓 실행 여부 및 노출 중인 공개키 수 점검 |
| `enclave-ssh-queue ssh-config [--name <이름>]` | `~/.ssh/config`용 `Host github.com` 설정 조각 출력 |

---

## 보안 경계 및 한계

- **하드웨어 격리**: 개인키 원문은 Apple Secure Enclave 밖으로 추출되지 않습니다. 로컬 저장 파일(`~/Library/Application Support/enclave-ssh-queue/keys/*.json`, 권한 `0600`)에는 이 Mac의 Secure Enclave UID로 암호화된 핸들(`dataRepresentation`)만 들어 있으며 다른 기기로 이관할 수 없습니다.
- **최대 세션 시간**: Apple `LocalAuthentication` 정책에 따라 1회 잠금 해제 세션은 최대 300초(5분)를 넘길 수 없으며, `즉시 잠금` 또는 만료 시 `LAContext.invalidate()`로 즉시 파기됩니다.
- **원격 서버 타임아웃**: `ssh` 클라이언트가 이미 원격 서버(예: `github.com:22`)와 연결을 연 상태에서 서명을 기다리므로, 원격 서버의 인증 대기 시간(보통 30~120초) 안에 마우스로 승인해야 합니다. 원격이나 클라이언트가 먼저 끊으면 대기열 항목은 자동으로 사라집니다.
- **지원 곡선**: Apple Secure Enclave 하드웨어가 지원하는 NIST P-256 (`ecdsa-sha2-nistp256`)만 지원합니다.

## 라이선스

`AGPL-3.0-only` ([`LICENSE`](./LICENSE))
