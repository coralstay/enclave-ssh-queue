---
title: CONTRIBUTING
description: enclave-ssh-queue 개발 환경 구축·테스트·코드 규칙 및 기여 절차 안내
authors: [coralstay]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-17'
updated_date: '2026-12-17'
---
<!--
[왜] 외부 기여자와 유지보수자가 동일한 빌드·테스트·Swift 6 동시성·헤더 주석 기준선으로 안전하게 변경을 제출할 수 있게 안내한다.
[동작] 요구 환경, 코어/CLI/테스트 레이어 구조, 로컬 검증 명령, source-header 규칙, 하드웨어 의존 테스트 경계를 정리한다.
[확인] make test, make release, make lint 및 GitHub Actions ci.yml 실행 절차와 일치하는지 확인한다.
[한계] macOS 14 이상 Apple Silicon(또는 T2) 및 Xcode Command Line Tools가 필요하다.
-->

# Contributing to enclave-ssh-queue

## 1. 개발 요구 환경

- **운영체제**: macOS 14 (Sonoma) 이상 (실제 `Secure Enclave` 키 생성·서명 테스트는 Apple Silicon 또는 T2 칩 필요)
- **도구 체인**: Xcode Command Line Tools (Swift 6.0 이상), OpenSSH(`/usr/bin/ssh-add`, `/usr/bin/ssh-keygen`)
- **외부 의존성**: 없음 (`Package.swift` 제3자 패키지 0개, macOS 기본 프레임워크 및 `SQLite3`만 사용)

---

## 2. 로컬 빌드 및 검증 명령

```bash
# 단위 테스트 + SQLite3 아웃박스 + 실제 ssh-add / ssh-keygen -Y sign/verify 종단간 테스트
make test

# 릴리스 바이너리 및 강화 런타임 서명 .app 번들 빌드
make app

# 소스·문서 머리말 4절 주석 정적 검사 (source-header 설치 환경)
make lint

# GitHub Actions 워크플로 정적 검사 (actionlint 설치 환경)
actionlint .github/workflows/ci.yml .github/workflows/release.yml
```

---

## 3. 아키텍처 및 코딩 원칙

1. **순수 코어와 macOS UI/하드웨어 분리**:
   - 프로토콜 파싱, 트랜잭션 아웃박스, 대기열 상태 머신, 피어 프로세스 파서는 `Sources/EnclaveSSHQueueCore/`에 두고 프로토콜 추상화(`SigningKeyStore`, `BiometricUnlocker`)를 통해 가상 macOS 러너에서도 결정론적으로 테스트할 수 있어야 합니다.
   - `AppKit` / `SwiftUI` 메뉴바 코드와 명령줄 진입점은 `Sources/EnclaveSSHQueueCLI/`에만 둡니다.
2. **Swift 6 엄격 동시성 (`swift-tools-version: 6.0`)**:
   - 블로킹 작업(`Secure Enclave` 하드웨어 호출, `osascript` 호출, 소켓 `poll`)은 `actor` 내부에서 직접 실행하지 않고 전용 큐 또는 격리 작업으로 분리합니다.
   - 모든 `public` 상태 모델과 오류 타입은 `Sendable`을 준수합니다.
3. **실패 시 기본 차단 (`Fail-Closed`)**:
   - 알 수 없는 공개키, 대기열 상한 초과, 잠긴 세션, 잘못된 프레임 크기, 타 사용자 소켓 피어는 예외 없이 거부합니다.
4. **파일 머리말 주석 규약 (`source-header`)**:
   - 모든 소스·테스트·문서·워크플로 파일 상단에 YAML 머리말과 `[왜] [동작] [확인] [한계]` 4절을 유지합니다.
5. **개인 정보·키 자료 비노출**:
   - 커밋과 문서에는 실제 개인키·공개키 원문, `SHA-256` 지문, 로컬 사용자 경로(`/Users/<이름>`), 내부 사설 아이피 주소를 포함하지 않습니다.

---

## 4. 풀 리퀘스트 전 확인 목록

- [ ] `make test` 전 항목 통과 (신규 동작 또는 버그 수정에 대응하는 회귀 테스트 추가)
- [ ] `make app` 빌드 및 `codesign --verify --deep --strict dist/EnclaveSSHQueue.app` 통과
- [ ] `make lint` (`source-header lint --strict .`) 오류 0건
- [ ] 동작·명령·보안 경계 변경 시 [`README.md`](./README.md) 및 [`docs/`](./docs/README.md) 동기화
