---
title: SSH_AGENT_PROTOCOL_AND_CLI
description: OpenSSH 에이전트 와이어 프로토콜·분할 읽기 조립기·피어 프로세스 커널 검사기 및 명령줄 인터페이스 규격
authors: [coralstay]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-17'
updated_date: '2026-12-23'
---
<!--
[왜] OpenSSH 바이너리(ssh, ssh-add, ssh-keygen)와의 바이트 수준 상호운용 규격과 명령줄 인터페이스의 입출력·종료 코드 계약을 명세한다.
[동작] 프레임 조립 규칙, 지원 메시지 코드, ECDSA P-256 서명 인코딩, 커널 피어 검사 절차, 전체 서브커맨드 표를 기술한다.
[확인] SSHWireAndFramingTests, EndToEndOpenSSHAgentTests(실제 /usr/bin/ssh-add·ssh-keygen), cli-audit(5/5 PASS)로 검증한다.
[한계] OpenSSH 에이전트 확장(키 추가/제거/스마트카드) 요청은 Fail-Closed(SSH_AGENT_FAILURE)로 거부하며 Secure Enclave P-256만 지원한다.
-->

# OpenSSH 에이전트 프로토콜 및 명령줄 인터페이스 (`SSH_AGENT_PROTOCOL_AND_CLI`)

## 1. OpenSSH 에이전트 와이어 프레이밍 (`SSHAgentFraming`)

모든 메시지는 빅엔디언 4바이트 부호 없는 길이 접두사(`uint32`)와 본문으로 구성됩니다.

```text
+--------------------+----------------------------------+
| uint32 length (4B) | payload (1B msg_type + body ...) |
+--------------------+----------------------------------+
```

- **분할 읽기(`short read`) 완전 조립**: 유닉스 도메인 소켓 `read()`가 1바이트 또는 4바이트 단위로 쪼개져 도착해도 `FrameBuffer`에 누적해 전체 `4 + length` 바이트가 완성될 때까지 조립합니다.
- **실패 시 기본 차단(`Fail-Closed`) 경계**:
  - `length == 0` 또는 `length > 1 MiB` (`1_048_576`바이트) 프레임은 즉시 `FrameError`로 연결을 종료합니다.
  - 누적 버퍼 상한 초과 시 메모리 고갈을 차단합니다.

---

## 2. 지원 메시지 및 ECDSA P-256 서명 형식 (`SSHAgentProtocol`, `SSHWireFormat`)

| 요청 코드 | 메시지 이름 | 동작 |
| :--- | :--- | :--- |
| `11` | `SSH_AGENTC_REQUEST_IDENTITIES` | 관리 중인 모든 `Secure Enclave` 공개키 목록을 `SSH_AGENT_IDENTITIES_ANSWER (12)`로 동기 반환 |
| `13` | `SSH_AGENTC_SIGN_REQUEST` | 공개키 블롭·페이로드·플래그를 파싱해 아웃박스/정책 분기 후 `SSH_AGENT_SIGN_RESPONSE (14)` 또는 `SSH_AGENT_FAILURE (5)` 반환 |
| 그 외 | 키 동적 추가(`17`), 삭제(`18`) 등 | `Secure Enclave` 외부 키 주입을 차단하기 위해 `SSH_AGENT_FAILURE (5)` 반환 |

- **공개키 와이어 포맷 (`ecdsa-sha2-nistp256`)**:
  `string("ecdsa-sha2-nistp256") || string("nistp256") || string(0x04 || X(32B) || Y(32B))`
- **서명 와이어 포맷 (`SSH_AGENT_SIGN_RESPONSE`)**:
  `CryptoKit` 원시 64바이트 `(r || s)`를 각각 선행 `0x00` 제거 및 최상위 비트 `0x80` 패딩 규칙이 적용된 부호 없는 다정밀 정수(`mpint`)로 인코딩해 `string("ecdsa-sha2-nistp256") || string(mpint(r) || mpint(s))`로 포장합니다.
- **페이로드 분류 (`PayloadInspector`)**:
  - 앞 6바이트가 `SSHSIG` 매직이면 Git 커밋/태그 서명(`SSHSIG`, 네임스페이스·해시 알고리즘 추출)으로 분류
  - SSH 사용자 인증(`publickey` + `"ssh-connection"`) 패턴이면 원격 접속 인증(`ssh` / `git push`)으로 분류

---

## 3. 피어 프로세스 커널 검사기 (`PeerProcessInspector`)

소켓 연결 시 커널에서 `LOCAL_PEERPID`를 읽고, **최대 10단계 부모 프로세스 체인**을 별도의 화면 녹화·손쉬운 사용 권한 없이 macOS 커널 인터페이스로 탐색합니다.

1. **`KERN_PROCARGS2` (`sysctl`, 256 KiB 상한)**: 실행 인자(`argv`)와 환경 변수(`ANTIGRAVITY_CONVERSATION_ID`, `CLAUDE_SESSION_ID`, `AI_AGENT`, `ITERM_SESSION_ID`, `ITERM_PROFILE`, `TERM_PROGRAM`, `PWD`) 추출
2. **`PROC_PIDVNODEPATHINFO`**: 프로세스의 실제 현재 작업 디렉터리(`cwd`) 추출
3. **`PROC_PIDTBSDINFO`**: 부모 프로세스 식별자(`ppid`)와 제어 터미널 장치(`e_tdev` → `devname()` → `ttysNNN`) 추출
4. **세션·창·한 줄 사유·클릭 링크 요약 규칙**:
   - 세션 식별자 우선순위: `ANTIGRAVITY_CONVERSATION_ID` (`agy:<8자>`) → `CLAUDE_SESSION_ID` (`claude:<8자>`) → `ITERM_SESSION_ID` → `tty`
   - 터미널 창 이름: `ITERM_SESSION_ID`의 `wNtNpN` 좌표·프로필·`tty`로 즉시 표기 후, 백그라운드 시간 제한 `osascript`로 실제 `iTerm2` 창·탭 제목을 비동기 보강
   - **한 줄 승인 사유 (`reasonSummary`)**: `ENCLAVE_SSH_QUEUE_REASON` → 세션 LLM 최근 요청(Antigravity `transcript.jsonl` / Claude Code `.jsonl` 끝부분 512 KiB) + 대상 Git 저장소(`git -C` 포함) 최신 커밋(`.git/logs/HEAD`) → 명령 요약 순으로 구성
   - **클릭 링크 (`contextLinkURL`, `sessionLinkURL`)**: `ENCLAVE_SSH_QUEUE_LINK` → `.git/config` 원격 GitHub 저장소/브랜치 주소(`https://github.com/<owner>/<repo>/tree/<branch>`) → 세션 로그 `file://` 링크. 허용 스킴(`https`, `http`, `file`) 외 위험 URL은 차단(`Fail-Closed`)

---

## 4. 명령줄 인터페이스 계약 (`main.swift`)

`cli-audit` 블랙박스 계약 감사(`CLI-01`~`CLI-05`)를 통과합니다(`NO_COLOR=1` 시 이스케이프 시퀀스 0개, 미지원 플래그 종료 코드 `2`).

| 명령 | 주요 옵션 | 출력 · 종료 코드 |
| :--- | :--- | :--- |
| `enclave-ssh-queue serve` | `[--open-window]` `[--socket <경로>]` `[--audit-retention-days <일수>]` | 메뉴바 아웃박스 화면·유닉스 도메인 소켓 서버·24시간 주기 감사 로그 보존 정리 기동(기본 `90`일, `0` 비활성화) |
| `enclave-ssh-queue autostart <install\|uninstall\|status>` | — | `~/Library/LaunchAgents/com.coralstay.enclave-ssh-queue.plist` 등록·해제·상태 확인 |
| `enclave-ssh-queue gate <install\|uninstall\|status>` | `[--json]` | Git 연결 전 승인 대기 게이트(`core.sshCommand`) 등록·해제·점검 |
| `enclave-ssh-queue ssh-gate [ssh 인자...]` | — | `core.sshCommand` 진입점(`gate.sock` 승인 대기 후 동일 `PID`로 `/usr/bin/ssh` `execv`, 일반 거절 종료 코드 `1`, 분할 요청 시 `ENCLAVE_ACTION=SPLIT_AND_REPUSH` 출력 후 종료 코드 `3`) |
| `enclave-ssh-queue blast` | `[--repo]` `[--staged\|--unpushed\|--head]` `[--depth 1\|2]` `[--max-files N]` `[--max-refs M]` `[--work <이름>]` `[--plan-split]` `[--fail-on-large]` `[--json]` | 수정 파일·수정 함수·1~2 depth 영향 범위 및 3~5파일 분할 계획 출력(예산 초과 시 종료 코드 `3`) |
| `enclave-ssh-queue diff <상대경로>` | `[--repo]` `[--staged\|--unpushed\|--head]` `[--viewer p4merge]` `[--ref]` `[--stdout]` | 불변 `0400` Git 스냅샷 Diff를 P4Merge 또는 표준출력으로 표시 |
| `enclave-ssh-queue identity <init\|apply\|verify\|status>` | `[--config]` `[--agents]` `[--human-signing-policy]` `[--dry-run]` `[--register-github]` `[--json]` | 사람·기계(AI) GitHub 인증·서명 키 세트 선언적 관리 및 분리 불변식 검증 |
| `enclave-ssh-queue keygen` | `--name <이름>` `[--policy toggle-click\|auto-sign\|biometry-timed]` | Secure Enclave P-256 키 생성 및 OpenSSH `.pub` 출력 |
| `enclave-ssh-queue keys` | `[--json]` | 관리 중인 키 목록·정책·`SHA256:` 지문 조회 |
| `enclave-ssh-queue rename-key` | `--from <기존이름\|UUID>` `--to <새이름>` | 하드웨어 개인키와 `SHA256:` 지문을 유지한 채 기존 키 표시 이름·주석 제자리 변경 |
| `enclave-ssh-queue outbox` | `[--pending]` `[--limit N \| --all \| --date YYYY-MM-DD]` `[--json]` | `outbox.db` 대기 요청·일별/전체 누적 감사 이력(100건 상한 없음) 조회 |
| `enclave-ssh-queue outbox prune` | `(--older-than-days N \| --all-completed)` `[--json]` | 만료 또는 전체 완료 감사 기록 삭제(진행 중 `ENQUEUED`/`SIGNING` 행 보호) |
| `enclave-ssh-queue export-pub <이름>` | — | 지정 키의 OpenSSH `.pub` 한 줄 출력 |
| `enclave-ssh-queue delete-key <이름\|UUID>` | — | 로컬 키 저장소에서 키 삭제 |
| `enclave-ssh-queue status` | `[--json]` `[--socket <경로>]` | 소켓 실행 여부 및 노출 공개키 개수 출력(미실행 시 종료 코드 `1`) |
| `enclave-ssh-queue ssh-config` | `[--name <이름>]` `[--socket <경로>]` | `~/.ssh/config` `Host github.com` 설정 조각 출력 |
| `enclave-ssh-queue --version` / `--help` | — | 버전(`enclave-ssh-queue 0.6.0`) / 도움말 출력(종료 코드 `0`) |
