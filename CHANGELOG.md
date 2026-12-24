---
title: CHANGELOG
description: enclave-ssh-queue 버전별 변경 이력
authors: [coralstay]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-17'
updated_date: '2026-12-24'
---
<!--
[왜] enclave-ssh-queue 주요 릴리스별 기능 추가·동시성 수정·보안 경계 변경 이력을 일관된 단일 문서로 기록한다.
[동작] 시맨틱 버저닝 태그(v0.2.0, v0.1.0)별 핵심 변경 사항을 요약한다.
[확인] git log 및 make test 검증 결과와 대조해 기록한다.
[한계] 세부 커밋 해시와 전체 패치 내용은 git 이력을 참고한다.
-->

# Changelog

## v0.6.0 (2026-12-24)

### 주요 추가 기능
- **3계층 하이브리드 호출 그래프 영향 범위 및 P4Merge 불변 Diff 뷰어 (`#1`, `#4`, `#6`, `#7`, `#8`)**:
  - Swift `IndexStore` · Java `javap` 바이트코드(Tier 2) → Python `ast` · TypeScript Compiler API · 중괄호 구문(Tier 1) → 어휘 스캔(Tier 3) 3계층 하이브리드 호출 그래프 엔진을 도입했습니다.
  - 3~5파일 `[업무이름] (i/N)` 승인 슬라이스 예산 정책과 `0400` 불변 스냅샷 기반 `P4Merge` 1클릭 `상세보기 (P4Merge)` 버튼을 추가했습니다.
- **무평문 아웃박스 및 결정론적 Git 사유 요약 (`#3`)**:
  - `outbox.db`와 `pending-summary.json`에서 평문 LLM 대화 원문 및 전체 Diff JSON 저장을 제거하고, 결정론적 Git 사유 요약과 민감 경로 태그만 기록합니다.
- **사람/AI 키 이름 통일 및 제자리 이름 변경 (`#9`)**:
  - `<주체>-<용도>-<대상>` 키 명명 체계(`human-auth-github`, `human-sign-git`, `ai-sign-antigravity`, `ai-sign-claude-code`)와 하드웨어 키·지문을 유지한 제자리 이름 변경(`rename-key` CLI 및 팝오버 인라인 편집), 사람/AI 2섹션 키 관리 탭을 추가했습니다.
- **구조화 분할 요청 게이트 피드백 (`#10`)**:
  - 대규모 `ssh-gate` 카드에 `[분할 요청]` 버튼(`SPLIT_REQUESTED`, 종료 코드 `3`)을 추가해 `ENCLAVE_ACTION=SPLIT_AND_REPUSH` 3~5파일 분할 계획을 호출 세션 표준 오류로 반환합니다.
- **하루 단위 감사 로그 · 전체 보기 창 · 주기/수동 보존 정리 (`#11`)**:
  - 100건 표시 상한을 제거하고 `감사 기록` 탭을 하루 단위(`◀` · `yyyy-MM-dd (오늘)` · `▶` · `오늘`)로 전환했습니다.
  - 독립 `모든 기록 보기` 창(검색·상태 필터·`yyyy-MM-dd HH:mm:ss`), `30일 이전 삭제`·`모든 기록 삭제` 버튼(Touch ID 토글 ON + 2단계 확인, 진행 중 행 보호), 24시간 주기 자동 정리(`--audit-retention-days`, 기본 `90`일), `outbox --date/--all/prune` 명령을 추가했습니다.
- **도착 macOS 알림 배너 및 원격 Git 읽기/쓰기/고위험 푸시 배지 (`#12`)**:
  - 팝오버가 닫혀 있을 때 새 승인 요청 도착 시 `UserNotifications` 배너 알림(클릭 시 팝오버 열기, 중복·연속 요청 스로틀링, 고위험 푸시 우선 알림)을 발송합니다.
  - `읽기 · 동기화`(`git-upload-pack`), `쓰기 · 푸시`(`git-receive-pack`), `고위험 푸시`(`--force`, `--tags`, 보호 브랜치, 원격 삭제) 배지와 경고 배너를 추가했습니다.

### 안정성 · 리팩토링 · 검증
- **기계적 분해 및 단일 스레드 `poll(2)` 프로세스 러너 (`#5`, `#10`)**:
  - 대형 파일을 역할 단위로 분해하고, `HardenedProcessRunner`의 다중 `DispatchQueue.global()` 파이프 리더를 단일 스레드 비차단 `poll(2)` 루프로 교체해 `libdispatch` 스레드 풀 고갈 교착을 제거했습니다.
- **20종 기술 추적 카탈로그 및 `docsync v2.1` 검증 (`#2`)**:
  - 8개 스위트 `55/55` Swift 테스트, `gitleaks` 비밀 키 감사, `tech-stack` 단위 테스트를 오프라인 `docsync v2.1` 스냅샷으로 고정했습니다.

---

## v0.5.2 (2026-12-18)

### 안정성 수정
- **`SIGPIPE` 시그널 방어 (`SSHAgentSocketServer` · `PreConnectGateServer`)**:
  - 유닉스 소켓·내부 `self-pipe`(`WakePipeSignal`)에 피어가 먼저 닫힌 직후 쓰기가 발생하더라도 프로세스가 `SIGPIPE(13)`으로 비정상 종료되지 않도록 서버 시작 시 `signal(SIGPIPE, SIG_IGN)`을 설정하고, 연결 상한 테스트 클라이언트에도 `SO_NOSIGPIPE`를 적용했습니다.

---

## v0.5.1 (2026-12-17)

### 동시성 · 지속적 통합 안정성 수정
- **Swift 협동 스레드 풀 고갈 교착 원천 제거 (`ApprovalQueue`, 1~3계층 테스트 스위트)**:
  - `ApprovalQueueCoordinator`의 `git diff`(폭발 반경)·`osascript`(`iTerm2` 제목)·리프레시 서브프로세스를 `Task.detached` 대신 전용 비협동 `DispatchQueue`(`metadataIOQueue`)로 격리해 코어 수가 적은 환경에서도 협동 스레드 풀 고갈을 원천 차단했습니다.
  - 종단간 테스트(`EndToEndOpenSSHAgentTests`, `IdentityAndReasonContextTests`, `CLIBinaryAndGateE2ETests`)의 모든 블로킹 서브프로세스·유닉스 소켓 대기를 `runOffCooperativePool`로 분리해 3코어 `macos-15` GitHub Actions 러너에서도 26/26 테스트가 2초 이내 완료되도록 수정했습니다.
- **워크플로 안전 시간 상한**: `ci.yml` · `release.yml` 작업에 `timeout-minutes: 15`를 명시했습니다.

---

## v0.5.0 (2026-12-17)

### 주요 추가 기능
- **순수 정책 엔진 분리 (`QueueActionPolicy`)**:
  - `QueueViewModel`의 버튼 활성·차단 규칙(토글 `OFF` 시 승인·거절·일괄 승인·일괄 거절 전면 차단 + 읽기 전용 `[리프레시]`만 허용, Touch ID 인증 중 창 닫힘 보호, 화면 잠금 시 즉시 잠금)을 `EnclaveSSHQueueCore`의 순수 정책 모듈로 분리해 AppKit 없이 전수 단위 테스트를 고정했습니다.
- **커밋·푸시 전 1-depth 폭발 반경 사전 점검 명령 (`enclave-ssh-queue blast`) 및 대규모 변경 주의 배지**:
  - `enclave-ssh-queue blast [--repo <경로>] [--staged | --unpushed | --head] [--max-files N] [--max-refs M] [--fail-on-large] [--json]`으로 커밋·푸시 전 1-depth 폭발 반경과 소프트 예산 초과(종료 코드 `3`)를 자동 점검할 수 있습니다.
  - 수정 파일 8개 초과 또는 1-depth 참조 15개 초과 시 아웃박스 카드에 `대규모 주의` 시각 경고를 표시합니다.
- **4계층 테스트 피라미드 완성 및 호스트 물리 하드웨어 스모크 (`make smoke-host`, `scripts/smoke_host.py`)**:
  - **1~2계층**: `QueueActionPolicy` 전 상태 조합, 다국어(Swift·Python·TypeScript·Go·Rust·Java·Kotlin) 1-depth 대 2/3-depth 차단, `120 KiB` 대용량 diff 파이프 비교착 회귀, 10중 동시 요청 `approveAll`/개별 승인 경합(중복 서명 `0`건), 30초 게이트 티켓 만료 회수, 동시 연결 상한(Fail-Closed) 테스트 추가.
  - **3계층**: 실제 컴파일된 `enclave-ssh-queue ssh-gate` 바이너리가 `gate.sock` 승인 후 POSIX `execv`로 동일 `PID`를 승계해 `agent.sock` 서명까지 1회 클릭 완주하는 2-프로세스 종단간 테스트, 거절·`-V` 우회·데몬 중지 폴백·명령줄 계약(`blast`, `outbox`, `status`, 잘못된 옵션 종료 코드 `2`) 테스트 추가.
  - **4계층**: `make smoke-host`(`scripts/smoke_host.py`)로 호스트 macOS의 실제 소켓 2종·게이트 설정·신원 18항목·코드 서명·헤더 린트·명령줄 감사를 1회 명령으로 일괄 점검합니다.

### 검증
- `swift build && swift test` 1~3계층 전 항목 **26/26 통과** + 호스트 macOS `make smoke-host` **8/8 통과**.

---

## v0.4.0 (2026-12-17)

### 주요 추가 기능
- **연결 전 승인 대기 게이트 (`PreConnectGateServer`, `gate.sock`, `enclave-ssh-queue gate install` / `ssh-gate`)**:
  - `git config --global core.sshCommand "<enclave-ssh-queue> ssh-gate"`를 통해 `git push`/`fetch`/`pull`이 GitHub `TCP` 연결을 열기 **전에** 먼저 아웃박스에 적재하고 `self-pipe` + `poll(-1)`로 무제한(중앙 처리 장치 점유율 `0%`) 대기합니다.
  - GitHub 서버 측 `LoginGraceTime`(약 120초) 자체가 시작되지 않으므로 5분·30분 뒤에 승인하러 와도 유휴 끊김 `0`건으로 원래 터미널·에이전트의 `git push`가 종료 코드 `0`으로 완료됩니다.
  - `[승인]` 클릭 시 단일 사용 `PID` 바인딩 승인 티켓(`GateApprovalGrant`, 30초 만료·잠금 시 즉시 회수)을 발급하고, `ssh-gate`가 POSIX `execv("/usr/bin/ssh", ...)`로 같은 프로세스 식별자(`PID`)를 유지한 채 교체 실행하므로 **추가 승인 팝업 없이 1회 클릭으로** `Secure Enclave` 서명과 푸시가 완결됩니다.
  - `ssh -V` / `-G` / `-O` 프로브와 데몬 중지 시 자동 우회, `Ctrl+C` 이탈 즉시 `DISCONNECTED` 회수, `getpeereid` 동일 사용자 검증을 적용했습니다.
- **메뉴바 아웃박스 `[리프레시]` 기능 (`ApprovalQueueCoordinator.refreshPending`)**:
  - 팝오버 상단 `[리프레시]` 버튼·카드별 새로고침 버튼·팝오버 열림 시 자동 새로고침을 추가했습니다.
  - Touch ID 토글이 `OFF`일 때도 읽기 전용 `[리프레시]`는 항상 활성화되어, 승인 직전에 최신 `git diff -U0` 함수 단위 1-depth 폭발 반경·최신 거대 언어 모델 요청 사유·`iTerm2` 창 제목·피어 프로세스 생존 여부를 즉시 갱신(종료된 고아 프로세스 자동 정리)합니다.

### 검증
- 기존 16개 테스트 + 연결 전 게이트 단일 티켓 왕복·2회차 재사용 차단·토글 잠금 시 티켓 즉시 회수·`refreshPending` 최신 폭발 반경/커밋 사유 갱신 및 종료 PID 자동 정리 테스트 **18/18 통과**.

---

## v0.3.0 (2026-12-17)

### 주요 추가 기능
- **범용 사람·기계(AI) GitHub 키 관리 모듈 (`IdentityManager`, `enclave-ssh-queue identity`)**:
  - `identity init | apply | verify | status` 서브커맨드로 사람 키(`human-auth`, `human-signing`)와 기계(AI) 키(`agent-signing`)의 선언적 프로파일(`~/.config/enclave-ssh-queue/identities.json`)을 생성·적용·검증합니다.
  - 마커 블록 기반 비파괴 갱신으로 기존 `allowed_signers` 과거 키와 `~/.ssh/config` 타 호스트 설정을 보존하며, 반복 실행 시 바이트 멱등성을 보장합니다.
  - `human-signers` 파일에 `auto-sign` AI 키 지문이 혼입되면 `identity verify`가 실패(`Fail-Closed`)하는 보안 불변식을 강제합니다.
  - 외부 도구 체인(`dev-toolchain` 등)에 대한 선행 결합을 완전히 제거(결합 `0`)해 독립 신원·서명 모듈로 완결했습니다.
- **아웃박스 한 줄 승인 사유 요약 · 클릭 링크 · 함수 단위 1-depth 폭발 반경(Blast Radius) 추적 · 토글 `OFF` 잠금 가드**:
  - 승인 요청 시 `ENCLAVE_SSH_QUEUE_REASON` / `ENCLAVE_SSH_QUEUE_LINK` 환경 변수, Antigravity(`transcript.jsonl`) · Claude Code(`.jsonl`) 세션 로그 끝부분의 최신 요청 문맥, 대상 Git 저장소(`git -C` 포함)의 브랜치·최신 커밋·원격 웹 링크를 자동 추출해 아웃박스 카드에 **한 줄 사유**와 **클릭 링크(`저장소 열기` · `세션 로그`)**를 표시합니다.
  - **함수 단위 1-depth 폭발 반경 추적 (`BlastRadiusAnalyzer`)**: 미푸시 커밋(`@{u}..HEAD`) 또는 스테이지(`--cached`)의 `git diff -U0` 헝크에서 수정된 파일과 **수정된 함수·타입 심볼**을 추출하고, 그 함수·파일을 직접 참조하는 **1-depth 파일만** 정확히 잘라(2-depth 전이 차단, `*.bak`/바이너리 제외) **승인 버튼(`승인 (수정 N · 함수 F · 1-depth M)`)과 펼치기 1-depth 파일 링크 목록**에 직접 표시합니다.
  - **토글 `OFF` 엄격 잠금 (`Fail-Closed`) + 안내 배너**: Touch ID 승인 토글이 `OFF`일 때는 `[승인]`·`[거절]`·`[모두 승인]`·`[모두 거절]`을 모두 비활성화하고, 상단 오렌지 안내 배너로 `"Touch ID 승인 토글이 OFF 상태입니다. 승인·거절하려면 먼저 위 'Touch ID로 켜기'로 토글을 켜 주세요."` 메시지를 표시합니다.
  - 허용 스킴(`https://`, `http://`, `file://`) 외 위험 링크(`javascript:`, `data:` 등)와 경로 탈출 세션 식별자를 차단합니다.
  - `outbox.db` 스키마를 `v0.2 → v0.3`으로 무손실 자동 마이그레이션(`ALTER TABLE`)하고, 대기 요청 변동마다 `pending-summary.md` · `pending-summary.json`(`0600`)을 원자 갱신해 세션 LLM이나 훅에서도 `enclave-ssh-queue outbox --pending`으로 대기 사유·폭발 반경·링크를 즉시 읽을 수 있습니다.

### 검증
- 단위 · `IdentityManager` 비파괴 멱등성/AI 혼입 차단 · `BlastRadiusAnalyzer` 함수 단위 1-depth 역추적 및 2-depth 차단 · `v0.2 → v0.3` 스키마 마이그레이션 · 세션 사유/링크 추출 · 실제 `/usr/bin/ssh-add` · `ssh-keygen -Y sign/verify` 종단간 테스트 **16/16 통과**.

---

## v0.2.0 (2026-12-17)

### 주요 추가 기능
- **영속 트랜잭션 아웃박스 (`OutboxStore`, `SQLite3` Write-Ahead Logging)**:
  - 서명 요청을 `outbox.db`(권한 `0600`)에 영구 기록하고 `BEGIN IMMEDIATE` 기반 원자적 상태 전이(`ENQUEUED → SIGNING → APPROVED/FAILED`, `REJECTED`, `DISCONNECTED`, `AUTO_APPROVED`, `ABORTED_ON_RESTART`)로 단일 점유와 재시작 복구를 보장합니다.
  - 명령줄 조회 명령 `enclave-ssh-queue outbox [--limit N] [--json]`을 추가했습니다.
- **Touch ID 1회 ON/OFF 수동 토글 및 5종 자리 비움 자동 잠금**:
  - 5분 타이머 반복 인증 대신 메뉴바 팝오버에서 Touch ID 1회로 승인 토글을 `ON`으로 켜고, 마우스 클릭 `[승인]` 시에만 개별·일괄 서명합니다.
  - 화면 잠금, 화면 보호기 시작, 디스플레이 절전, 시스템 잠자기, 빠른 사용자 전환 5종 이벤트 시 토글을 자동 `OFF` 하며, Touch ID 시트 직후 팝오버를 자동 복구합니다.
- **키 역할별 3종 승인 정책 분리 (`toggle-click` / `auto-sign` / `biometry-timed`)**:
  - `keygen --policy` 옵션을 추가해 사람 인증·서명 키와 인공지능 에이전트 자동 서명 키(`AUTO_APPROVED` 감사 기록) 및 하드웨어 5분 강제 키를 하나의 에이전트 안에서 정책별로 분리 관리합니다.
  - `README.md`에 역할별 키 분리 설계 및 보안 경계 안내를 공개했습니다.
- **요청 메타데이터 가시화 (`PeerProcessInspector`)**:
  - 커널 프로세스 검사(`KERN_PROCARGS2`, `PROC_PIDVNODEPATHINFO`, `PROC_PIDTBSDINFO`)와 시간 제한 `iTerm2` 창·탭 제목 조회(서킷 브레이커 포함)를 결합해 아웃박스 카드에 요청 개요·세션 식별자·터미널 창 이름을 표시합니다.

### 동시성 · 안정성 · 보안 강화
- **이벤트 기반 소켓 서버 (`self-pipe` + `poll`)**: 50ms 폴링 루프를 제거해 대기 중 중앙 처리 장치 점유율 `0%`와 즉시 깨움(`0ms`), 연결 상한(64), 단일 취소 경로, 동기식 공개키 목록 응답(`DispatchSemaphore` 제거)을 구현했습니다.
- **전용 직렬 하드웨어 서명 큐 및 액터 재진입 방어**: `Secure Enclave` 서명을 액터 외부 전용 직렬 큐로 분리하고, `UnlockSessionManager`에 단조 증가 `generation` 세대 번호 검사를 추가했습니다.
- **강화 런타임 서명**: macOS `.app` 번들 빌드(`Makefile`)에 `codesign --force --options runtime --sign -` 및 `NSAppleEventsUsageDescription`을 적용했습니다.

### 검증
- 단위 테스트 + `SQLite3` 아웃박스 상태 전이 + 실제 `/usr/bin/ssh-add -L` · `/usr/bin/ssh-keygen -Y sign/verify` · 4바이트 분할 읽기 종단간 테스트 **12/12 통과**.

---

## v0.1.0 (2026-12-14)

- Apple Secure Enclave NIST P-256 SSH 에이전트 초판 구현.
- 1회 Touch ID 시간 제한 해제(최대 300초) + 메뉴바 클릭 승인 대기열, `.app` 번들 자동 기동 및 `LaunchAgent` `autostart` 명령 추가.
