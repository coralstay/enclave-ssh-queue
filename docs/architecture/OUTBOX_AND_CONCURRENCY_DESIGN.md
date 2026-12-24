---
title: OUTBOX_AND_CONCURRENCY_DESIGN
description: SQLite3 WAL 트랜잭션 아웃박스 스키마·상태 머신·self-pipe 이벤트 소켓 및 동시성 불변식 설계
authors: [coralstay]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-17'
updated_date: '2026-12-24'
---
<!--
[왜] 다중 터미널 동시 서명 요청에서 중복 서명·고아 요청·폴링 CPU 낭비·액터 재진입 레이스를 원천 차단하는 데이터 모델과 동시성 불변식을 명문화한다.
[동작] outbox.db 테이블·상태 전이 머신·BEGIN IMMEDIATE CAS·일별/전체 감사 이력 조회·주기/수동 보존 정리·self-pipe 소켓 수명주기·generation 방어를 기술한다.
[확인] Tests/EnclaveSSHQueueCoreTests/ 단위·정책·동시성·실제 바이너리 종단간 테스트 및 scripts/smoke_host.py로 불변식을 실측 검증한다.
[한계] 단일 호스트 단일 데몬 프로세스(SQLite3 WAL, busy_timeout=5000ms)를 전제로 하며 다중 데몬 동시 쓰기는 지원하지 않는다.
-->

# 트랜잭션 아웃박스 및 동시성 설계 (`OUTBOX_AND_CONCURRENCY_DESIGN`)

## 1. 영속 트랜잭션 아웃박스 (`OutboxStore`, `outbox.db`)

### 저장 위치 및 권한
- 경로: `~/Library/Application Support/enclave-ssh-queue/outbox.db` (파일 권한 `0600`, 디렉터리 `0700`)
- 저널 모드: `PRAGMA journal_mode = WAL;` (`SQLite3` Write-Ahead Logging, 선행 쓰기 로그), `PRAGMA synchronous = FULL;`, `PRAGMA busy_timeout = 5000;`
- 명령줄 조회·정리: `enclave-ssh-queue outbox [--pending] [--limit N | --all | --date YYYY-MM-DD] [--json]`, `enclave-ssh-queue outbox prune (--older-than-days N | --all-completed) [--json]`
- 감사 이력 누적 및 보존 정책: 완료 이력은 100건 상한 없이 `outbox.db`에 누적되며, 팝오버 `감사 기록` 탭은 하루 단위(`◀`/`▶`/`오늘`)로 전수 표시하고 `모든 기록 보기` 창에서 누적 전체 이력을 검색·필터링합니다. 데몬 기동 시 및 24시간 주기 타이머로 보존 기간(`--audit-retention-days`, 기본 `90`일, `0` 비활성화) 초과 완료 행을 자동 정리하고, 팝오버·창의 `30일 이전 삭제`·`모든 기록 삭제` 버튼(Touch ID 토글 ON + 2단계 확인)으로 수동 정리할 수 있습니다. 진행 중(`ENQUEUED`·`SIGNING`) 행은 모든 정리 경로에서 절대 삭제되지 않습니다.
- 대기 스냅샷 파일: 대기 요청 변동마다 `pending-summary.md` · `pending-summary.json`(권한 `0600`)을 원자 교체해 세션 LLM이나 훅에서도 한 줄 사유와 링크를 즉시 읽을 수 있습니다.

### 스키마 (`outbox_requests`, v0.2 → v0.3 무손실 자동 마이그레이션)
| 컬럼 | 타입 | 설명 |
| :--- | :--- | :--- |
| `id` | `TEXT PRIMARY KEY` | 요청 고유 `UUID` |
| `status` | `TEXT NOT NULL` | 상태 머신 값 (`ENQUEUED`, `SIGNING`, `APPROVED`, `AUTO_APPROVED`, `REJECTED`, `DISCONNECTED`, `FAILED`, `ABORTED_ON_RESTART`) |
| `key_id` · `key_name` · `key_fingerprint` · `key_policy` | `TEXT NOT NULL` | 요청 대상 키 식별자·이름·지문·정책(`toggle-click` / `auto-sign` / `biometry-timed`) |
| `summary_title` · `summary_detail` · `command_summary` · `working_directory` | `TEXT NOT NULL` | 서명 유형(`SSHSIG` / `SSH 사용자 인증`), 명령·작업 폴더 |
| `session_id` · `terminal_window` · `caller_kind` · `peer_pid` · `peer_label` | `TEXT` / `INTEGER` | 세션 식별자(`agy:<8자>`, `claude:<8자>`, `iterm:...`, `tty:...`), `iTerm2` 창·탭 제목, 피어 프로세스 |
| `reason_summary` · `context_link_url` · `session_link_url` | `TEXT NOT NULL DEFAULT ''` | **v0.3 추가**: 한 줄 승인 사유 요약(환경 변수·세션 LLM 최신 요청·Git 커밋), 클릭 가능한 저장소/사용자 링크 및 세션 로그 `file://` 링크 |
| `blast_radius_summary` · `blast_radius_json` | `TEXT NOT NULL DEFAULT ''` | **v0.3 추가**: `git diff -U0` 기반 수정 파일·수정 함수 및 1-depth 참조 파일 역추적 요약과 구조화 JSON(`BlastRadiusReport`), 승인 버튼 배지·펼치기 목록에 연동 |
| `created_at` · `updated_at` · `failure_reason` | `REAL` / `TEXT` | 적재·갱신 시각(Unix epoch) 및 실패·회수 사유 |

### 원자적 상태 전이 머신 (`BEGIN IMMEDIATE` 비교 후 교체)

```mermaid
stateDiagram-v2
    [*] --> AUTO_APPROVED: auto-sign AI 키 즉시 서명 성공
    [*] --> FAILED: auto-sign AI 키 서명 실패
    [*] --> ENQUEUED: toggle-click / biometry-timed 적재

    ENQUEUED --> SIGNING: 마우스 [승인] 클릭 (BEGIN IMMEDIATE 단일 점유)
    ENQUEUED --> REJECTED: 마우스 [거절] 클릭
    ENQUEUED --> DISCONNECTED: 클라이언트 EOF / Ctrl+C
    ENQUEUED --> ABORTED_ON_RESTART: 데몬 재기동 고아 정리

    SIGNING --> APPROVED: Secure Enclave 서명 성공
    SIGNING --> FAILED: 하드웨어 오류 / 토큰 무효화
    SIGNING --> ABORTED_ON_RESTART: 서명 중 비정상 종료 후 재기동
```

- **단일 점유 불변식 (`claimForSigning`)**:
  `UPDATE outbox_requests SET status = 'SIGNING', updated_at = ? WHERE id = ? AND status = 'ENQUEUED'`를 `BEGIN IMMEDIATE` 트랜잭션 안에서 실행하고 `sqlite3_changes() == 1`인 경우에만 서명을 진행합니다. 따라서 사용자가 `[승인]`을 더블클릭하거나 `일괄 승인`과 개별 승인이 겹쳐도 **정확히 1회만 서명**됩니다.
- **재기동 고아 복구 (`recoverOrphansOnStartup`)**:
  데몬 시작 시 `status IN ('ENQUEUED', 'SIGNING')`로 남아 있던 이전 실행의 미완료 행을 일괄 `ABORTED_ON_RESTART`로 정리해 유령 대기 항목이 영구 잔류하지 않게 합니다.
- **이탈 멱등 회수 (`cancelDisconnectedRequest`)**:
  이미 처리 완료된 요청 식별자를 `resolvedIDsSet`에 기록해, 클라이언트가 승인과 거의 동시에 연결을 끊더라도 이중 취소나 `preCancelledIDs` 메모리 누수가 발생하지 않습니다.

---

## 2. 이벤트 기반 유닉스 도메인 소켓 (`self-pipe` + `poll`)

- **기존 폴링 방식의 문제 제거**: 대기 중 `50ms` 주기로 `poll`을 반복 깨우는 방식 대신, 요청마다 익명 파이프(`WakePipeSignal`, `pipe()`)를 열어 `poll([clientFD, wakeReadFD], -1)`로 무한 대기합니다.
  - **대기 중 중앙 처리 장치 점유율**: `0%`
  - **승인·거절 응답 지연**: `wakeReadFD`에 1바이트를 쓰는 즉시 깨어나 `0ms` 내 응답
  - **클라이언트 이탈 감지**: 터미널에서 `Ctrl+C`를 누르면 `clientFD`의 `POLLHUP`/`POLLIN(EOF)`가 즉시 발생해 `signTask.cancel()` 단일 취소 경로를 타고 `DISCONNECTED`로 회수됩니다.
- **소켓 안전 가드**:
  - 동시 연결 상한 `maxConcurrentConnections = 64` 초과 시 즉시 연결 거절(`Fail-Closed`)
  - 공개키 목록 조회(`SSH_AGENTC_REQUEST_IDENTITIES`)는 락 보호 동기 클로저(`identitiesProvider`)로 즉시 응답해 `DispatchSemaphore` 스레드 풀 고갈 위험을 제거
  - `WakePipeSignal`은 원시 파일 디스크립터 정수 대신 `ObjectIdentifier` 참조 집합과 락으로 관리해 파일 디스크립터 재사용 레이스 방지

---

## 3. 액터 재진입 방어 (`UnlockSessionManager`)

Swift `actor`는 `await` 지점에서 재진입을 허용합니다. 사용자가 Touch ID 인증 창이 떠 있는 동안(또는 화면이 잠기는 순간) 토글 `OFF`(`lockNow()`)가 들어오면, 뒤늦게 완료된 이전 Touch ID 성공 결과가 잠금 상태를 덮어쓰는 레이스가 발생할 수 있습니다.

- **해결**: 단조 증가 세대 번호 `generation: UInt64`를 유지합니다.
  1. `unlockToggle()` 시작 시 현재 세대 `startedGen = generation`을 캡처하고, 이미 인증 중이면 `inFlightTask`에 합류해 중복 Touch ID 프롬프트를 막습니다.
  2. `lockNow()` 호출 시 `generation &+= 1`로 세대를 올리고 활성 `AuthSessionToken`을 즉시 `invalidate()`합니다.
  3. 인증 `await`가 돌아왔을 때 `generation != startedGen`이면 방금 받은 토큰을 즉시 `invalidate()`하고 `UnlockSessionError.cancelledDuringAuthentication`을 던져 잠긴 상태를 절대 덮어쓰지 않습니다.

---

## 4. `iTerm2` 제목 조회 서킷 브레이커 (`ITermTitleCircuitBreaker`)

- `osascript`를 통한 `iTerm2` 창·탭 제목 조회는 보조 메타데이터 보강이므로 핵심 서명 경로를 절대 막지 않습니다.
- 먼저 커널 정보(`ITERM_SESSION_ID`의 `wNtNpN` 좌표 · `ITERM_PROFILE` · `tty`)로 즉시 아웃박스 카드를 생성합니다.
- 백그라운드 `osascript` 호출에 짧은 실행 시간 제한을 두고, 연속 실패(예: 자동화 권한 거부 또는 `iTerm2` 응답 없음)가 임계치에 도달하면 서킷 브레이커가 일정 시간 조회를 건너뛰어 지연 누적을 차단합니다.
