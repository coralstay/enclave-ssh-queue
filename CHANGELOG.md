---
title: CHANGELOG
description: enclave-ssh-queue 버전별 변경 이력
authors: [coralstay]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-17'
updated_date: '2026-12-17'
---
<!--
[왜] enclave-ssh-queue 주요 릴리스별 기능 추가·동시성 수정·보안 경계 변경 이력을 일관된 단일 문서로 기록한다.
[동작] 시맨틱 버저닝 태그(v0.2.0, v0.1.0)별 핵심 변경 사항을 요약한다.
[확인] git log 및 make test 검증 결과와 대조해 기록한다.
[한계] 세부 커밋 해시와 전체 패치 내용은 git 이력을 참고한다.
-->

# Changelog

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
