---
title: enclave-ssh-queue 기술 스택 — 02. 영속 아웃박스 · OpenSSH 프로토콜 · 에이전트 변경 지점 검토 엔진
description: 'SQLite3 WAL 아웃박스, OpenSSH PROTOCOL.agent·sshsig·ssh-gate, RFC 4251/5656 ECDSA 와이어 포맷, 불변 Git 스냅샷·3계층 호출 그래프 영향 범위·3~5파일 슬라이스 검토 엔진, XCTest/Swift Testing 및 호스트 스모크 계층'
authors: [coralstay, ai-antigravity]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-19'
updated_date: '2026-12-23'
---
<!--
[왜] 02. 영속 아웃박스 · OpenSSH 프로토콜 · 에이전트 변경 지점 검토 엔진 영역의 기술 채택 근거, 실제 사용 코드 경로, 공식 문서 세부 절 및 표준·오픈소스 참조를 고정한다.
[동작] docs/tech-stack/catalog.json에서 영역별 기술 카드를 결정론적으로 렌더링한다.
[확인] python3 scripts/generate_tech_stack_docs.py --check로 카탈로그와 마크다운 1:1 일치를 검증한다.
[한계] 외부 문서 URL 도달 가능성은 오프라인 --check 범위 밖이다.
-->

# 02. 영속 아웃박스 · OpenSSH 프로토콜 · 에이전트 변경 지점 검토 엔진

> 상위 허브: [enclave-ssh-queue 기술 스택 추적 허브](README.md) · 단일 정본: [`catalog.json`](catalog.json)

SQLite3 WAL 아웃박스, OpenSSH PROTOCOL.agent·sshsig·ssh-gate, RFC 4251/5656 ECDSA 와이어 포맷, 불변 Git 스냅샷·3계층 호출 그래프 영향 범위·3~5파일 슬라이스 검토 엔진, XCTest/Swift Testing 및 호스트 스모크 계층

---

## SQLite3 (WAL · BEGIN IMMEDIATE · FULLMUTEX) (`macOS 시스템 libsqlite3`)

- **분류**: 영속 트랜잭션 아웃박스
- **역할**: 승인 대기열과 감사 원장(outbox.db, 권한 0600)을 WAL 모드와 BEGIN IMMEDIATE 원자 단일 점유로 영속화
- **공식 문서 루트**: [https://www.sqlite.org/wal.html](https://www.sqlite.org/wal.html)
- **오픈소스 · 표준 저장소**: [https://github.com/sqlite/sqlite](https://github.com/sqlite/sqlite) (`version-3.46.1`)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`Sources/EnclaveSSHQueueCore/OutboxStore.swift`](../../Sources/EnclaveSSHQueueCore/OutboxStore.swift) | SQLITE_OPEN_FULLMUTEX, PRAGMA journal_mode=WAL, BEGIN IMMEDIATE ENQUEUED→SIGNING 원자 전이 |
| [`Tests/EnclaveSSHQueueCoreTests/QueuePolicyBlastAndStressTests.swift`](../../Tests/EnclaveSSHQueueCoreTests/QueuePolicyBlastAndStressTests.swift) | 10중 동시 요청 중복 서명 0건 검증 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| Write-Ahead Logging (WAL) | [링크](https://www.sqlite.org/wal.html) | 읽기(메뉴바 팝오버·outbox 조회)와 쓰기(요청 적재·승인 전이)의 비차단 동시성 보장 |
| BEGIN IMMEDIATE 트랜잭션 잠금 | [링크](https://www.sqlite.org/lang_transaction.html) | 쓰기 잠금을 즉시 획득해 동일 요청 ID의 이중 서명 경쟁 조건 원천 차단 |

### 3. 표준 · 오픈소스 고정 참조

| 항목 | 고정 참조 | 근거 |
| :--- | :--- | :--- |
| sqlite/sqlite version-3.46.1 태그 | [참조](https://github.com/sqlite/sqlite/releases/tag/version-3.46.1) | WAL 및 BEGIN IMMEDIATE 잠금 상태 머신 참조 |

---

## OpenSSH Agent Protocol · sshsig · ssh-gate (`OpenSSH PROTOCOL.agent / sshsig`)

- **분류**: SSH 에이전트 프로토콜
- **역할**: 4바이트 프레이밍, 분할 읽기 완전 조립, REQUEST_IDENTITIES/SIGN_REQUEST 처리 및 core.sshCommand 연결 전 게이트 연동
- **공식 문서 루트**: [https://www.openssh.com/specs.html](https://www.openssh.com/specs.html)
- **오픈소스 · 표준 저장소**: [https://github.com/openssh/openssh-portable](https://github.com/openssh/openssh-portable) (`V_9_9_P1`)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`Sources/EnclaveSSHQueueCore/SSHAgentFraming.swift`](../../Sources/EnclaveSSHQueueCore/SSHAgentFraming.swift) | 4바이트 big-endian 길이 접두사 프레이밍 및 short-read 완전 조립 |
| [`Sources/EnclaveSSHQueueCore/SSHAgentProtocol.swift`](../../Sources/EnclaveSSHQueueCore/SSHAgentProtocol.swift) | SSH_AGENTC_REQUEST_IDENTITIES(11) 및 SSH_AGENTC_SIGN_REQUEST(13) 프로토콜 핸들러 |
| [`Sources/EnclaveSSHQueueCLI/main.swift`](../../Sources/EnclaveSSHQueueCLI/main.swift) | gate install/ssh-gate(core.sshCommand) 및 execv("/usr/bin/ssh") 연결 |
| [`Tests/EnclaveSSHQueueCoreTests/EndToEndOpenSSHAgentTests.swift`](../../Tests/EnclaveSSHQueueCoreTests/EndToEndOpenSSHAgentTests.swift) | 실제 OpenSSH ssh-add/ssh-keygen 바이너리 종단간 검증 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| OpenSSH PROTOCOL.agent & PROTOCOL.sshsig | [링크](https://www.openssh.com/specs.html) | Git SSH 커밋 서명(gpg.format=ssh)과 원격 인증을 단일 표준 에이전트 소켓으로 통합 |

### 3. 표준 · 오픈소스 고정 참조

| 항목 | 고정 참조 | 근거 |
| :--- | :--- | :--- |
| openssh-portable V_9_9_P1 PROTOCOL.agent | [참조](https://github.com/openssh/openssh-portable/blob/V_9_9_P1/PROTOCOL.agent) | 에이전트 메시지 타입 번호 및 서명 응답 와이어 규격 |

---

## SSH Wire Format & ECDSA NIST P-256 (RFC 4251 · RFC 5656) (`IETF RFC 4251 / RFC 5656`)

- **분류**: 암호화 와이어 규격
- **역할**: Secure Enclave DER(X9.62) 서명을 OpenSSH mpint 쌍(r, s)과 ecdsa-sha2-nistp256 공개키 블롭으로 결정론적 변환
- **공식 문서 루트**: [https://datatracker.ietf.org/doc/html/rfc5656](https://datatracker.ietf.org/doc/html/rfc5656)
- **소스 공개 경계**: `standard_spec` (비공개 운영체제 시스템 프레임워크 — 공식 문서 및 규격 참조)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`Sources/EnclaveSSHQueueCore/SSHWireFormat.swift`](../../Sources/EnclaveSSHQueueCore/SSHWireFormat.swift) | uint32/string/mpint 인코더, nistp256 공개키 블롭 및 X9.62→SSH 서명 변환 |
| [`Tests/EnclaveSSHQueueCoreTests/SSHWireAndFramingTests.swift`](../../Tests/EnclaveSSHQueueCoreTests/SSHWireAndFramingTests.swift) | 경계값·음수 부호 비트 패딩·분할 읽기 회귀 테스트 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| RFC 4251 Section 5 (mpint 데이터 타입) | [링크](https://datatracker.ietf.org/doc/html/rfc4251#section-5) | 최상위 비트 1인 양수에 선행 0x00 패딩을 보장해 서명 검증 실패 방지 |
| RFC 5656 Section 3.1.2 (ECDSA 서명 인코딩) | [링크](https://datatracker.ietf.org/doc/html/rfc5656#section-3.1.2) | ecdsa-sha2-nistp256 공개키와 (r, s) mpint 서명 블롭 레이아웃 정의 |

---

## Git 불변 스냅샷 · 3계층 하이브리드 호출 그래프 · 3~5파일 슬라이스 검토 엔진 (`Git 2.47+ · libIndexStore · javap · Python ast · TypeScript Compiler API`)

- **분류**: 에이전트 변경 지점 검토
- **역할**: 불변 ls-tree/cat-file 스냅샷, 3계층 호출 그래프(Tier 2 SEMANTIC 컴파일러 인덱스/바이트코드 · Tier 1 AST · Tier 3 LEXICAL), 1~2 depth 역추적, 3~5파일 슬라이스 정책, TOCTOU 차단 P4Merge Diff 뷰어로 에이전트 변경 지점을 검증
- **공식 문서 루트**: [https://git-scm.com/docs](https://git-scm.com/docs)
- **오픈소스 · 표준 저장소**: [https://github.com/git/git](https://github.com/git/git) (`v2.47.0`)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`Sources/EnclaveSSHQueueCore/BlastRadiusAnalyzer.swift`](../../Sources/EnclaveSSHQueueCore/BlastRadiusAnalyzer.swift) | 수정/삭제/이름변경 함수·심볼 추출 및 불변 블롭 기반 1~2 depth 영향 범위 분석 파사드 |
| [`Sources/EnclaveSSHQueueCore/CallGraphEngine.swift`](../../Sources/EnclaveSSHQueueCore/CallGraphEngine.swift) | Tier 2(Swift libIndexStore · Java javap) → Tier 1(Python ast · TypeScript Compiler API · 중괄호 AST) → Tier 3(LEXICAL) 오케스트레이터 |
| [`Sources/EnclaveSSHQueueCore/HardenedProcessRunner.swift`](../../Sources/EnclaveSSHQueueCore/HardenedProcessRunner.swift) | 단일 정본 하드닝 서브프로세스·Git 실행기(위험 환경 제거·제한 파이프 드레인·타임아웃 가드) |
| [`Sources/EnclaveSSHQueueCore/ApprovalSlicePolicy.swift`](../../Sources/EnclaveSSHQueueCore/ApprovalSlicePolicy.swift) | 3~5파일 폭발 반경 압축 정책, [업무이름] (k/N) 태그 파싱 및 균등 분할 계획 |
| [`Sources/EnclaveSSHQueueCore/DiffViewerLauncher.swift`](../../Sources/EnclaveSSHQueueCore/DiffViewerLauncher.swift) | mkdtemp 0700→0500/0400 불변 스냅샷 추출, 옵션 주입 차단 및 P4Merge 외부 Diff 실행 |
| [`Sources/EnclaveSSHQueueCore/QueueActionPolicy.swift`](../../Sources/EnclaveSSHQueueCore/QueueActionPolicy.swift) | 토글 상태·슬라이스·개별/일괄 승인 정책 판정 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| git-diff / git-ls-tree / git-cat-file | [링크](https://git-scm.com/docs/git-cat-file) | 작업 트리 대신 불변 Git 객체 해시에서 직접 읽어 검토-승인 간 TOCTOU 변조 차단 |
| Git SSH 서명 및 allowed_signers | [링크](https://git-scm.com/docs/git-config#Documentation/git-config.txt-gpgsshallowedSignersFile) | 사람 주체(human)와 AI 에이전트 주체(ai-*)의 커밋 서명 신뢰 경계 분리 |

### 3. 표준 · 오픈소스 고정 참조

| 항목 | 고정 참조 | 근거 |
| :--- | :--- | :--- |
| git/git v2.47.0 릴리스 태그 | [참조](https://github.com/git/git/releases/tag/v2.47.0) | core.quotePath=false · --no-ext-diff · sshsig 검증 기준 |

---

## XCTest & Swift Testing (8대 테스트 스위트) (`Swift 6.0 Toolchain`)

- **분류**: 자동 검증 · 회귀 테스트
- **역할**: 순수 프로토콜·정책·3계층 호출 그래프·TOCTOU 보안·10중 동시성·실제 OpenSSH/ssh-gate 바이너리 종단간 8개 스위트 자동 검증
- **공식 문서 루트**: [https://developer.apple.com/documentation/testing](https://developer.apple.com/documentation/testing)
- **오픈소스 · 표준 저장소**: [https://github.com/swiftlang/swift-testing](https://github.com/swiftlang/swift-testing) (`swift-6.0-RELEASE`)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`Tests/EnclaveSSHQueueCoreTests/CallGraphHybridEngineTests.swift`](../../Tests/EnclaveSSHQueueCoreTests/CallGraphHybridEngineTests.swift) | Python AST · TypeScript Compiler API · 중괄호 AST · Swift libIndexStore · Java javap · TOCTOU 가드 · 1~2 depth 테스트 |
| [`Tests/EnclaveSSHQueueCoreTests/ApprovalSliceAndViewerTests.swift`](../../Tests/EnclaveSSHQueueCoreTests/ApprovalSliceAndViewerTests.swift) | TOCTOU·심볼릭 링크·옵션 주입·슬라이스 우회 차단 테스트 |
| [`Tests/EnclaveSSHQueueCoreTests/CLIBinaryAndGateE2ETests.swift`](../../Tests/EnclaveSSHQueueCoreTests/CLIBinaryAndGateE2ETests.swift) | 컴파일된 바이너리 CLI 계약 및 ssh-gate execv 종단간 테스트 |
| [`Tests/EnclaveSSHQueueCoreTests/IdentityAndReasonContextTests.swift`](../../Tests/EnclaveSSHQueueCoreTests/IdentityAndReasonContextTests.swift) | 사람/AI 키 분리 및 요청 사유 컨텍스트 테스트 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| Swift Testing & XCTest 공식 문서 | [링크](https://developer.apple.com/documentation/testing) | 하드웨어 비의존 1~3계층을 macOS CI 러너에서 100% 결정론적으로 실행 |

### 3. 표준 · 오픈소스 고정 참조

| 항목 | 고정 참조 | 근거 |
| :--- | :--- | :--- |
| swiftlang/swift-testing swift-6.0-RELEASE 태그 | [참조](https://github.com/swiftlang/swift-testing/releases/tag/swift-6.0-RELEASE) | Swift 6 테스트 매크로 및 러너 기준 |

---

## Python 3 표준 라이브러리 호스트 스모크 · 문서 검증기 (`Python 3.9+ (외부 패키지 0개)`)

- **분류**: 호스트 검증 · 정적 검사
- **역할**: 4계층 호스트 실소켓·신원·코드 서명 스모크(smoke_host.py) 및 기술 스택 정합성 생성·검증기 구현
- **공식 문서 루트**: [https://docs.python.org/3/library/index.html](https://docs.python.org/3/library/index.html)
- **오픈소스 · 표준 저장소**: [https://github.com/python/cpython](https://github.com/python/cpython) (`v3.12.7`)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`scripts/smoke_host.py`](../../scripts/smoke_host.py) | 실제 agent.sock/gate.sock·신원 불변식·Hardened Runtime 서명·린트 4계층 스모크 |
| [`scripts/generate_tech_stack_docs.py`](../../scripts/generate_tech_stack_docs.py) | catalog.json 기반 기술 스택 문서 생성 및 --check 검증 |
| [`scripts/test_tech_stack_docs.py`](../../scripts/test_tech_stack_docs.py) | 기술 스택 검증기 단위 테스트 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| Python 3 표준 라이브러리 (unittest · pathlib · subprocess) | [링크](https://docs.python.org/3/library/index.html) | 외부 가상 환경 없이 시스템 python3만으로 결정론적 검증 도구 실행 |

### 3. 표준 · 오픈소스 고정 참조

| 항목 | 고정 참조 | 근거 |
| :--- | :--- | :--- |
| python/cpython v3.12.7 태그 | [참조](https://github.com/python/cpython/releases/tag/v3.12.7) | 표준 라이브러리 실행 기준 |
