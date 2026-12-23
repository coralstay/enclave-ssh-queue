---
title: SECURITY
description: enclave-ssh-queue 보안 정책·신뢰 경계·키 정책별 위협 분석 및 취약점 제보 절차
authors: [coralstay]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-17'
updated_date: '2026-12-23'
---
<!--
[왜] Secure Enclave 기반 SSH 에이전트의 보안 보장 범위, 의도적 트레이드오프, 잔여 위협과 취약점 제보 경로를 투명하게 공개한다.
[동작] 지원 버전, 하드웨어·소켓·프로세스 방어 경계, 3종 키 정책 비교, 잔여 위협과 완화 옵션, 비공개 제보 절차를 명시한다.
[확인] 실제 소스 코드(SecureEnclaveKeyStore.swift, SSHAgentSocketServer.swift, MenuBarAgentApp.swift, Makefile)와 1:1 대조한다.
[한계] 외부 제3자 침투 테스트 결과는 포함하지 않으며, 코드 기반 위협 분석과 자동 회귀 검증을 근거로 한다.
-->

# Security Policy

## 지원 버전

| 버전 | 보안 패치 지원 |
| :--- | :--- |
| `0.5.x` | 지원 중 (`0.5.2` 최신) |
| `0.4.x` 이하 | 지원 종료 (`0.5.x` 이상으로 업그레이드 권장) |

---

## 방어하는 위협과 구현 근거

1. **개인키 원문 유출 및 타 기기 복제 차단**:
   - 모든 키(`toggle-click`, `auto-sign`, `biometry-timed`)는 `SecureEnclave.P256.Signing.PrivateKey`로 Apple Silicon / T2 `Secure Enclave` 칩 내부에서 생성됩니다([`SecureEnclaveKeyStore.swift`](./Sources/EnclaveSSHQueueCore/SecureEnclaveKeyStore.swift)).
   - `~/Library/Application Support/enclave-ssh-queue/keys/*.json`(권한 `0600`)에는 이 Mac 고유 하드웨어 키로 봉인된 불투명 핸들(`dataRepresentation`)만 저장되므로 다른 기기에서 복호화·재사용할 수 없습니다.
2. **타 로컬 사용자 및 무단 소켓 접근 차단**:
   - 소켓 디렉터리(`0700`), 유닉스 도메인 소켓(`agent.sock`, `0600`), 아웃박스 데이터베이스(`outbox.db`, `0600`)를 본인 사용자 전용으로 제한합니다.
   - 소켓 수락(`accept`)마다 커널 피어 자격 증명(`getpeereid`)을 조회해 동일 유효 사용자 식별자(`geteuid()`)가 아니면 즉시 연결을 종료합니다([`SSHAgentSocketServer.swift`](./Sources/EnclaveSSHQueueCore/SSHAgentSocketServer.swift)).
3. **자리 비움·물리 접근 차단 (5종 이벤트 자동 `OFF`)**:
   - 기본값(`lockOnScreenLock = true`)으로 화면 잠금(`com.apple.screenIsLocked`), 화면 보호기 시작(`com.apple.screensaver.didstart`), 디스플레이 절전, 시스템 잠자기, 빠른 사용자 전환 시 Touch ID 승인 토글을 즉시 `OFF` 하고 `LAContext`를 폐기합니다([`MenuBarAgentApp.swift`](./Sources/EnclaveSSHQueueCLI/MenuBarAgentApp.swift)).
4. **백그라운드 프로세스·에이전트의 사람 키 오남용 차단**:
   - `toggle-click` / `biometry-timed` 키는 토글이 `ON`이어도 자동 서명되지 않으며, 사용자가 메뉴바 아웃박스 카드(세션 식별자·`iTerm2` 창 이름·명령 개요)를 확인하고 마우스로 `[승인]`을 클릭해야만 `SQLite3` `BEGIN IMMEDIATE` 단일 점유를 거쳐 서명됩니다.
   - `auto-sign` 키는 사람 전용 허용 목록(`human-signers`)에서 분리해 사람 최종 승인 서명을 대체하지 못하도록 설계하며, 모든 서명을 `outbox.db`에 `AUTO_APPROVED`로 영구 기록합니다.
5. **프로세스 주입·디버거 부착 차단**:
   - macOS `.app` 번들을 `Hardened Runtime (강화 런타임)`(`codesign --force --options runtime --sign -`)으로 서명해 `DYLD_INSERT_LIBRARIES` 주입과 비인가 디버거 부착을 차단합니다([`Makefile`](./Makefile)).

---

## 정직하게 밝히는 잔여 위협과 완화 선택지

| 잔여 위협 | 발생 조건 | 완화 방법 |
| :--- | :--- | :--- |
| **동일 사용자 악성 프로세스의 키 핸들 직접 호출** | `toggle-click` 키는 애플 펌웨어 300초 제한(`.biometryCurrentSet`)을 피하기 위해 하드웨어 속성에 `[.privateKeyUsage]`만 사용하므로, 같은 macOS 로그인 사용자 권한을 이미 탈취한 악성 코드가 `keys/*.json`을 읽어 `CryptoKit`으로 직접 서명 호출 가능 | 고위험 키(예: 사람 최종 승인 서명 키 `human-sign-git`)에는 `--policy biometry-timed`를 지정하면 하드웨어 `.biometryCurrentSet`가 강제되어 동일 사용자 프로세스가 파일을 훔쳐도 Touch ID 없이는 `Secure Enclave`가 서명을 거부합니다(직렬 아웃박스 덕분에 멀티 인증 교착은 여전히 0건). |
| **화면 잠금 전 장시간 유휴 상태** | 화면 보호기·잠금 대기 시간이 길 때 토글을 `ON`으로 둔 채 자리를 비운 경우 | 토글이 `ON`이어도 마우스 클릭 없이는 서명되지 않으며, macOS 화면 잠금 시간을 짧게 두거나 메뉴바 팝오버의 `창 닫을 때 자동 OFF` 옵션을 켤 수 있습니다. |
| **미공증(Ad-hoc 서명) Gatekeeper 경고** | Apple Developer ID 유료 인증서 공증 전 배포본 | GitHub Release 자산의 `SHA256SUMS.txt`와 `gh attestation verify` 빌드 출처 증명을 검증한 뒤 `xattr -dr com.apple.quarantine`으로 격리 속성을 해제합니다. |

상세 STRIDE 위협 모델과 코드 대조표는 [`docs/security/THREAT_MODEL_AND_AUDIT.md`](./docs/security/THREAT_MODEL_AND_AUDIT.md)를 참고하세요.

---

## 취약점 제보

보안 취약점을 발견하면 공개 이슈 대신 [GitHub Security Advisories](https://github.com/coralstay/enclave-ssh-queue/security/advisories/new)로 비공개 제보해 주세요. 재현 절차, 영향받는 버전, macOS 버전을 함께 적어 주시면 우선 확인합니다.
