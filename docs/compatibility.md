---
title: compatibility
description: enclave-ssh-queue 지원 운영체제·하드웨어·암호화 곡선·OpenSSH/Git/터미널 호환성 및 명시적 제외 범위
authors: [coralstay, ai-antigravity]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-19'
updated_date: '2026-12-19'
---
<!--
[왜] 커널 피어 검사·Apple Secure Enclave·OpenSSH 에이전트 프로토콜에 의존하는 네이티브 도구의 지원 환경과 의도적 미지원 경계를 단일 표로 고정한다.
[동작] 운영체제·하드웨어·암호화 곡선·OpenSSH 프로토콜 부분집합·클라이언트 및 CI 가상 러너 대 물리 호스트 경계를 정리한다.
[확인] Package.swift, Makefile, .github/workflows/ci.yml, SSH_AGENT_PROTOCOL_AND_CLI.md, THREAT_MODEL_AND_AUDIT.md와 대조해 확인한다.
[한계] macOS 14 이상 Apple Silicon/T2 단일 호스트 로컬 환경 기준이며 외부 기관 호환성 인증은 포함하지 않는다.
-->

# 지원 환경 및 호환성 경계 (`compatibility`)

## 1. 운영체제 · 하드웨어 · 도구 체인 매트릭스

| 항목 | 지원 기준 | 비고 · 근거 |
| :--- | :--- | :--- |
| **운영체제** | macOS 14 (Sonoma) 이상 | `Package.swift` `platforms: [.macOS(.v14)]` |
| **하드웨어 보안 칩** | Apple Silicon (M 시리즈) 또는 T2 칩 (`Secure Enclave`) | 물리 키 생성(`keygen`)과 하드웨어 서명 실행에 필수 |
| **아키텍처 배포본** | `macos-arm64` (`EnclaveSSHQueue.app`) | `.github/workflows/release.yml` · `coralstay/homebrew-tap` |
| **소스 빌드 도구 체인** | Swift 6.0 이상 (`Xcode Command Line Tools`) | `Package.swift` `swift-tools-version: 6.0` |
| **외부 패키지 의존성** | `0`개 (macOS 기본 프레임워크 9종 전용) | `AppKit`, `Combine`, `CryptoKit`, `Darwin`, `Foundation`, `LocalAuthentication`, `Security`, `SQLite3`, `SwiftUI` |
| **Linux · Windows · 비-T2 Intel** | 미지원 | Apple `Secure Enclave` · `LocalAuthentication` · Darwin `KERN_PROCARGS2` 전용 |

---

## 2. 암호화 곡선 및 OpenSSH 프로토콜 호환성

| 영역 | 지원 범위 | 미지원 · 차단 동작 |
| :--- | :--- | :--- |
| **서명 알고리즘** | NIST P-256 (`ecdsa-sha2-nistp256`) | Ed25519 · RSA · FIDO2 보안 키 미지원 (`Secure Enclave` 하드웨어 제약) |
| **OpenSSH 에이전트 메시지** | `11` (`SSH_AGENTC_REQUEST_IDENTITIES`), `13` (`SSH_AGENTC_SIGN_REQUEST`) | 동적 키 추가(`17`), 삭제(`18`), 스마트카드 확장 등은 `SSH_AGENT_FAILURE (5)` 반환 (`Fail-Closed`) |
| **페이로드 분류** | `SSHSIG` (Git 커밋·태그 서명), SSH 사용자 인증(`publickey` + `ssh-connection`) | 미분류 페이로드는 일반 서명 요청으로 분류해 아웃박스에 표시 |
| **프레이밍 경계** | 4바이트 빅엔디언 길이 접두사, 분할 읽기(`short read`) 완전 조립 | `length == 0` 또는 `length > 1 MiB` 프레임 즉시 연결 종료 |
| **동시성 · 데몬 모델** | 단일 호스트 단일 데몬(`SQLite3 WAL`, 동시 소켓 연결 상한 `64`) | 다중 데몬 동시 쓰기·원격 네트워크 키 공유 미지원 |

---

## 3. 클라이언트 · 터미널 · 연동 환경 호환성

- **OpenSSH 바이너리**: macOS 기본 `/usr/bin/ssh`, `/usr/bin/ssh-add`, `/usr/bin/ssh-keygen -Y sign/verify`와 종단간 상호운용을 자동 테스트로 검증합니다.
- **Git 연결 전 게이트 (`gate.sock` · `ssh-gate`)**: `git config --global core.sshCommand`를 통해 `git push`/`pull`/`fetch`가 원격 TCP 연결을 열기 전에 무제한 대기하며, 데몬이 중지된 경우 `/usr/bin/ssh`로 직접 폴백합니다.
- **터미널 및 세션 문맥 보강**:
  - `iTerm2`: 자동화 권한이 허용되면 시간 제한 `osascript`(서킷 브레이커 내장)로 실제 창·탭 제목을 비동기 보강하며, 권한이 거부되거나 타 터미널 사용 시에도 커널 `ITERM_SESSION_ID` 좌표(`wNtNpN`)·`tty`로 정상 동작합니다.
  - 코딩 에이전트 세션: `ANTIGRAVITY_CONVERSATION_ID`, `CLAUDE_SESSION_ID`, `ENCLAVE_SSH_QUEUE_REASON`, `ENCLAVE_SSH_QUEUE_LINK` 환경 변수와 세션 로그 요약을 지원합니다.
- **불변 Diff 뷰어 (`diff`)**: 외부 GUI 뷰어는 `P4Merge`(`/Applications/p4merge.app`, `brew install --cask p4v`) 단독 고정이며(`--stdout` 표준출력 지원), 경로 탈출·심볼릭 링크·제어 문자를 차단합니다.

---

## 4. 가상 러너(CI) 대 물리 호스트 및 배포 제한

| 구분 | 범위와 한계 | 대응 방식 |
| :--- | :--- | :--- |
| **GitHub Actions `macos-15` 가상 러너** | 물리 `Secure Enclave` 칩과 로그인 `LaunchAgent` 세션 부재 | `SigningKeyStore` / `BiometricUnlocker` 추상화(`InMemoryP256KeyStore`, `MockBiometricUnlocker`)로 1~3계층 단위·동시성·실제 OpenSSH 종단간 테스트를 결정론적으로 검증 |
| **호스트 물리 Mac 실운영** | 실제 `Secure Enclave` 키·`agent.sock`·`gate.sock`·`codesign` 점검 필요 | `make smoke-host`(`scripts/smoke_host.py`) 4계층 호스트 스모크로 일괄 확인 |
| **Apple Developer ID 공증 (`notarytool`)** | 유료 인증서 연동 전까지 Ad-hoc `Hardened Runtime` 서명 배포 | `gh attestation verify`(`SLSA v1`) 및 `SHA256SUMS.txt` 검증 후 `xattr -dr com.apple.quarantine`으로 격리 해제 |
| **동일 사용자 침해 경계** | `toggle-click` 정책은 동일 macOS 사용자 계정의 악성 코드 우회를 하드웨어로 차단하지 않음 | 고위험 키에 `--policy biometry-timed` 적용 시 하드웨어 `.biometryCurrentSet` 강제 ([보안 위협 모델](./security/THREAT_MODEL_AND_AUDIT.md)) |
