---
title: THREAT_MODEL_AND_AUDIT
description: enclave-ssh-queue STRIDE 위협 모델링·방어 구현 대조표 및 잔여 위협 감사 보고서
authors: [coralstay]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-17'
updated_date: '2026-12-23'
---
<!--
[왜] 로컬 하드웨어 SSH 에이전트의 공격 표면을 STRIDE 6범주로 체계적으로 점검하고 방어된 위협과 잔여 위협의 경계를 투명하게 기록한다.
[동작] 신뢰 경계 정의, STRIDE 위협 분석표, 코드 대조 매트릭스, 정책 선택별 잔여 위험 비교를 정리한다.
[확인] 실제 소스 구현·파일 권한(0600/0700)·강화 런타임 서명 검증·단위/종단간 테스트로 대조한다.
[한계] 정적·동적 코드 대조 기반 자체 보안 감사이며 외부 기관 침투 테스트를 대체하지 않는다.
-->

# 보안 위협 모델 및 감사 (`THREAT_MODEL_AND_AUDIT`)

## 1. 신뢰 경계 (Trust Boundaries)

```text
[비신뢰 외부 / 원격] ──(Git/SSH)──▶ [로컬 Mac 호스트: 타 사용자 / 네트워크]
                                          │ (커널 UID 격리: 0600/0700 + getpeereid)
                                          ▼
                                   [동일 로그인 사용자 세션]
                                     ├── 일반 프로세스 / AI 에이전트 (소켓 클라이언트)
                                     ├── EnclaveSSHQueue.app (Hardened Runtime + 토글·클릭 게이트)
                                     └── Apple Secure Enclave 칩 (하드웨어 비추출 개인키 격리)
```

- **보장 경계**: 타 기기 복제 차단, 타 로컬 사용자 차단, 물리 자리 비움 차단, 소켓 클라이언트(폭주 에이전트 포함)의 사람 키 무단 서명 차단, 프로세스 주입 차단.
- **전제 경계 (`toggle-click` 정책)**: 동일 로그인 macOS 사용자 계정이 악성 코드에 이미 장악되지 않았음을 전제합니다. 동일 사용자 악성 코드의 파일 직접 호출까지 하드웨어로 차단해야 하는 키는 `--policy biometry-timed`를 사용합니다.

---

## 2. STRIDE 위협 모델링 및 구현 대조

| STRIDE 범주 | 위협 시나리오 | 방어 기제 및 코드 위치 | 판정 |
| :--- | :--- | :--- | :--- |
| **Spoofing (위장)** | 다른 로컬 사용자 프로세스가 `agent.sock`에 접속해 서명 요청 | 디렉터리 `0700` · 소켓 `0600` · `accept()` 직후 커널 `getpeereid`로 `euid == geteuid()` 불일치 즉시 차단 (`SSHAgentSocketServer.swift`) | **차단** |
| **Spoofing (위장)** | AI 에이전트가 사람 승인 서명(`Plan-Approved` 등)을 위조 | 사람 키(`toggle-click`)와 AI 키(`auto-sign`)를 물리적으로 분리하고 `human-signers` 허용 목록에 사람 서명 키(`human-sign-git`) 지문만 등록 | **차단** |
| **Tampering (변조)** | 동적 라이브러리(`DYLD_INSERT_LIBRARIES`) 주입 또는 디버거 부착으로 토글 게이트 우회 | `Makefile`에서 `codesign --force --options runtime --sign -` 강화 런타임 서명 적용 및 `codesign --verify --deep --strict` 검증 | **차단** |
| **Tampering (변조)** | 동시 `[승인]` 더블클릭·일괄 승인 경합으로 동일 요청 이중 서명 | `OutboxStore.claimForSigning()`에서 `BEGIN IMMEDIATE` 트랜잭션의 `WHERE id = ? AND status = 'ENQUEUED'` 단일 점유(`sqlite3_changes() == 1`) | **차단** |
| **Repudiation (부인)** | 어떤 세션·터미널이 언제 `auto-sign` 또는 사람 키로 서명했는지 추적 불가 | 모든 서명(`APPROVED`, `AUTO_APPROVED`, `REJECTED`, `DISCONNECTED`, `FAILED`)을 피어 프로세스·세션·`iTerm2` 창·명령 개요와 함께 `outbox.db`에 영구 기록 (`OutboxStore.swift`, `PeerProcessInspector.swift`) | **차단** |
| **Information Disclosure (정보 노출)** | 디스크 백업·악성 동기화로 개인키 파일이 외부 유출되어 타 기기에서 악용 | `SecureEnclave.P256.Signing.PrivateKey`로 개인키 원문 칩 내부 고정, `keys/*.json`(`0600`)에는 이 Mac 하드웨어 고유 키로 봉인된 불투명 핸들만 저장 (`SecureEnclaveKeyStore.swift`) | **차단** |
| **Denial of Service (서비스 거부)** | 다수 클라이언트가 대량 연결·초대형 프레임·분할 읽기로 데몬 마비 또는 CPU 100% 점유 | 연결 상한 `64`, 프레임 `1 MiB` 상한, `FrameBuffer` 완전 조립, 대기열 상한 `Fail-Closed`, `poll([clientFD, wakeReadFD], -1)` 대기 CPU `0%`, `iTerm2` 서킷 브레이커 (`SSHAgentSocketServer.swift`, `SSHAgentFraming.swift`, `PeerProcessInspector.swift`) | **차단** |
| **Elevation of Privilege (권한 상승)** | 자리 비움 중 물리 접근자가 켜 둔 Touch ID 토글을 악용 | 화면 잠금·화면 보호기·디스플레이 절전·시스템 잠자기·빠른 사용자 전환 **5종 이벤트 시 자동 `OFF`** 및 `LAContext.invalidate()` (`MenuBarAgentApp.swift`) + `generation` 세대 번호 재진입 차단 (`UnlockSession.swift`) | **차단** |
| **Elevation of Privilege (잔여 위협)** | **동일 로그인 사용자 권한을 이미 탈취한 악성 프로세스**가 `keys/*.json` 핸들을 직접 읽어 `CryptoKit`으로 서명 호출 | `toggle-click` 정책은 300초 하드웨어 제한 해제를 위해 `[.privateKeyUsage]`만 사용하므로 파일 직접 호출은 막지 못함. **완화**: 고위험 키에 `--policy biometry-timed` 부여 시 `.biometryCurrentSet` 하드웨어 생체인증이 강제되어 파일 탈취로도 서명 불가. | **정책 선택 (문서화)** |

---

## 3. 자동화 검증 근거 요약

- **단위 · 아웃박스 · 동시성 회귀**: `ApprovalQueueAndSessionTests.swift` (토글 무제한 유지·`generation` 재진입 차단·300초 레거시 만료·`BEGIN IMMEDIATE` 단일 점유·고아 복구·`KERN_PROCARGS2` 파싱·`Fail-Closed` 상한)
- **실제 OpenSSH 바이너리 종단간 회귀**: `EndToEndOpenSSHAgentTests.swift` (`/usr/bin/ssh-add -L`, `/usr/bin/ssh-keygen -Y sign/verify`, 4바이트 분할 읽기, 클라이언트 이탈 즉시 `DISCONNECTED` 회수)
- **공급망 무결성**: 제3자 Swift 의존성 `0`개, `SPDX 2.3` 자재 명세서, GitHub Actions `SLSA v1` 빌드 출처 증명(`gh attestation verify` 통과)
