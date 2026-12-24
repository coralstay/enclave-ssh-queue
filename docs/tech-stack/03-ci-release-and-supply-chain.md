---
title: enclave-ssh-queue 기술 스택 — 03. 지속적 통합(CI) · 릴리스 · 공급망 증명 · 문서 일관성
description: 'GitHub Actions macos-15 워크플로, Apple codesign Hardened Runtime, SLSA v1.0 출처 증명, SPDX 2.3 SBOM, Homebrew Cask Tap, docsync v2.1, source-header·actionlint·Gitleaks 정적 게이트'
authors: [coralstay, ai-antigravity]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-19'
updated_date: '2026-12-23'
---
<!--
[왜] 03. 지속적 통합(CI) · 릴리스 · 공급망 증명 · 문서 일관성 영역의 기술 채택 근거, 실제 사용 코드 경로, 공식 문서 세부 절 및 표준·오픈소스 참조를 고정한다.
[동작] docs/tech-stack/catalog.json에서 영역별 기술 카드를 결정론적으로 렌더링한다.
[확인] python3 scripts/generate_tech_stack_docs.py --check로 카탈로그와 마크다운 1:1 일치를 검증한다.
[한계] 외부 문서 URL 도달 가능성은 오프라인 --check 범위 밖이다.
-->

# 03. 지속적 통합(CI) · 릴리스 · 공급망 증명 · 문서 일관성

> 상위 허브: [enclave-ssh-queue 기술 스택 추적 허브](README.md) · 단일 정본: [`catalog.json`](catalog.json)

GitHub Actions macos-15 워크플로, Apple codesign Hardened Runtime, SLSA v1.0 출처 증명, SPDX 2.3 SBOM, Homebrew Cask Tap, docsync v2.1, source-header·actionlint·Gitleaks 정적 게이트

---

## GitHub Actions (macos-15 CI · 태그 기반 무인 릴리스) (`macos-15 · SHA 고정 액션`)

- **분류**: 지속적 통합 · 배포 자동화
- **역할**: 매 푸시/PR마다 macos-15-intel(timeout-minutes: 30) Swift 빌드·테스트·기술 스택·docsync 검증을 실행하고 v* 태그로 macos-15 ARM64 무인 릴리스 수행
- **공식 문서 루트**: [https://docs.github.com/en/actions](https://docs.github.com/en/actions)
- **오픈소스 · 표준 저장소**: [https://github.com/actions/checkout](https://github.com/actions/checkout) (`3d3c42e5aac5ba805825da76410c181273ba90b1`)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) | macos-15-intel(timeout-minutes: 30) Swift 빌드·테스트·릴리스 바이너리 CLI 계약·기술 스택·docsync 검사 |
| [`.github/workflows/release.yml`](../../.github/workflows/release.yml) | v* 태그 검증·.app 빌드·SPDX SBOM·SLSA 증명·GitHub Release·Homebrew Tap 갱신 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| GitHub Actions 보안 강화 (40자 커밋 SHA 고정) | [링크](https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions) | 움직이는 태그 대신 불변 40자 커밋 해시로 공급망 변조 차단 |

### 3. 표준 · 오픈소스 고정 참조

| 항목 | 고정 참조 | 근거 |
| :--- | :--- | :--- |
| actions/checkout 고정 커밋 | [참조](https://github.com/actions/checkout/tree/3d3c42e5aac5ba805825da76410c181273ba90b1) | ci.yml · release.yml 체크아웃 고정 SHA |
| actions/create-github-app-token 고정 커밋 | [참조](https://github.com/actions/create-github-app-token/tree/f418cff399f7aef4c2f0ad47e25ca7a6abbdd6fc) | release.yml homebrew-tap 단일 저장소 1시간 설치 토큰 발급 고정 SHA (v3.4.0) |

---

## Apple codesign (Hardened Runtime · .app 번들) (`macOS Command Line Tools`)

- **분류**: 바이너리 서명 · 실행 보호
- **역할**: EnclaveSSHQueue.app 번들을 Hardened Runtime(--options runtime)으로 서명하고 deep/strict 무결성 검증
- **공식 문서 루트**: [https://developer.apple.com/documentation/security/hardened_runtime](https://developer.apple.com/documentation/security/hardened_runtime)
- **소스 공개 경계**: `apple_system_framework` (비공개 운영체제 시스템 프레임워크 — 공식 문서 및 규격 참조)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`Makefile`](../../Makefile) | LSUIElement Info.plist 생성 및 codesign --force --options runtime --sign - |
| [`.github/workflows/release.yml`](../../.github/workflows/release.yml) | codesign --verify --deep --strict --verbose=2 게이트 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| Hardened Runtime | [링크](https://developer.apple.com/documentation/security/hardened_runtime) | 런타임 코드 주입·DYLD 환경 변수 하이재킹·비인가 디버깅 부착 차단 |

---

## SLSA v1.0 Build Provenance (actions/attest-build-provenance) (`SLSA v1.0 · actions/attest-build-provenance`)

- **분류**: 공급망 출처 증명
- **역할**: 배포용 macOS arm64 아카이브에 GitHub Actions OIDC 서명 기반 SLSA 빌드 출처 증명서 부착
- **공식 문서 루트**: [https://slsa.dev/spec/v1.0/](https://slsa.dev/spec/v1.0/)
- **오픈소스 · 표준 저장소**: [https://github.com/actions/attest-build-provenance](https://github.com/actions/attest-build-provenance) (`4d101475d8b20a2381f78447822ac1eab6504dd8`)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`.github/workflows/release.yml`](../../.github/workflows/release.yml) | dist/EnclaveSSHQueue-*-macos-arm64.zip 대상 빌드 출처 증명서 생성 |
| [`docs/operations/RELEASE_AND_HOMEBREW_GUIDE.md`](../../docs/operations/RELEASE_AND_HOMEBREW_GUIDE.md) | gh attestation verify 사용자 검증 절차 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| SLSA v1.0 Provenance 규격 | [링크](https://slsa.dev/spec/v1.0/provenance) | 배포 바이너리가 특정 커밋과 공식 워크플로에서 변조 없이 빌드되었음을 암호학적으로 검증 |

### 3. 표준 · 오픈소스 고정 참조

| 항목 | 고정 참조 | 근거 |
| :--- | :--- | :--- |
| actions/attest-build-provenance 고정 커밋 | [참조](https://github.com/actions/attest-build-provenance/tree/4d101475d8b20a2381f78447822ac1eab6504dd8) | release.yml SLSA 출처 증명 생성 액션 (v4) |

---

## SPDX 2.3 SBOM (Software Bill of Materials) (`SPDX-2.3`)

- **분류**: 소프트웨어 자재 명세서
- **역할**: 릴리스 아카이브의 SHA-256·라이선스(AGPL-3.0-only)·purl·외부 Swift 패키지 0개 사실을 기계 가독 JSON으로 봉인
- **공식 문서 루트**: [https://spdx.github.io/spdx-spec/v2.3/](https://spdx.github.io/spdx-spec/v2.3/)
- **오픈소스 · 표준 저장소**: [https://github.com/spdx/spdx-spec](https://github.com/spdx/spdx-spec) (`v2.3`)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`.github/workflows/release.yml`](../../.github/workflows/release.yml) | enclave-ssh-queue-<version>.spdx.json 및 SHA256SUMS.txt 자동 생성 |
| [`references/README.md`](../../references/README.md) | SPDX 2.3 적용 표준 명세 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| SPDX 2.3 JSON 문서 규격 | [링크](https://spdx.github.io/spdx-spec/v2.3/) | 릴리스 산출물 구성 요소·체크섬·라이선스를 표준 형식으로 공개 |

### 3. 표준 · 오픈소스 고정 참조

| 항목 | 고정 참조 | 근거 |
| :--- | :--- | :--- |
| spdx/spdx-spec v2.3 태그 | [참조](https://github.com/spdx/spdx-spec/releases/tag/v2.3) | SPDX 2.3 스키마 정본 |

---

## Homebrew Cask & Tap (coralstay/homebrew-tap) (`Homebrew 4.x`)

- **분류**: macOS 패키지 배포
- **역할**: GitHub Release 아카이브와 SHA-256을 coralstay/homebrew-tap Cask에 동기화해 1회 설치·업그레이드 제공
- **공식 문서 루트**: [https://docs.brew.sh/Cask-Cookbook](https://docs.brew.sh/Cask-Cookbook)
- **오픈소스 · 표준 저장소**: [https://github.com/Homebrew/brew](https://github.com/Homebrew/brew) (`4.4.0`)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`.github/workflows/release.yml`](../../.github/workflows/release.yml) | PR_APP_CLIENT_ID·PR_APP_PRIVATE_KEY 설정 시 GitHub App 단기 토큰으로 서명 커밋 풀 리퀘스트 생성 및 자동 병합 |
| [`scripts/sync_homebrew_tap_cask.py`](../../scripts/sync_homebrew_tap_cask.py) | GraphQL createCommitOnBranch 기반 Verified 커밋 브랜치 생성 및 스테이징 정리 |
| [`docs/operations/RELEASE_AND_HOMEBREW_GUIDE.md`](../../docs/operations/RELEASE_AND_HOMEBREW_GUIDE.md) | brew tap / brew trust / brew install --cask 설치 가이드 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| Homebrew Cask Cookbook | [링크](https://docs.brew.sh/Cask-Cookbook) | SHA-256 검증 기반의 재현 가능한 macOS .app 배포 |

### 3. 표준 · 오픈소스 고정 참조

| 항목 | 고정 참조 | 근거 |
| :--- | :--- | :--- |
| Homebrew/brew 4.4.0 릴리스 태그 | [참조](https://github.com/Homebrew/brew/releases/tag/4.4.0) | Homebrew Cask 배포 기준 |

---

## docsync (오프라인 문서 일관성 · 가독성 검증 엔진) (`v2.1.0 (pinned SHA 72af3e402252)`)

- **분류**: 문서 품질 게이트
- **역할**: 프로젝트 유형(system_tool)별 필수 문서 매트릭스, 5단 요약·5절 README 포맷, 상대 링크·표 구문 및 사실 원장을 검증
- **공식 문서 루트**: [https://github.com/coralstay/docsync](https://github.com/coralstay/docsync)
- **오픈소스 · 표준 저장소**: [https://github.com/coralstay/docsync](https://github.com/coralstay/docsync) (`72af3e40225236dafcda09ea668db8650ca8585f`)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`.docsync.json`](../../.docsync.json) | system_tool 유형 필수 문서·기술 스택·운영 리포트 매핑 및 README 포맷 규격 선언 |
| [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) | coralstay/docsync/actions/check@72af3e40225236dafcda09ea668db8650ca8585f 오프라인 게이트 |
| [`docs/docsync/VERIFICATION.md`](../../docs/docsync/VERIFICATION.md) | 자동 생성 검증 요약 리포트 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| docsync v2.1 문서 포맷 규격 | [링크](https://github.com/coralstay/docsync/blob/72af3e40225236dafcda09ea668db8650ca8585f/docs/DOCUMENT_FORMAT_SPEC.md) | 5단 요약 카드·5개 표준 절·220줄 상한·필수 문서 누락/스텁 결정론적 차단 |

### 3. 표준 · 오픈소스 고정 참조

| 항목 | 고정 참조 | 근거 |
| :--- | :--- | :--- |
| coralstay/docsync v2.1.0 고정 커밋 | [참조](https://github.com/coralstay/docsync/tree/72af3e40225236dafcda09ea668db8650ca8585f) | CI 및 로컬 검증에 고정된 docsync v2.1.0 커밋 |

---

## source-header · actionlint · Gitleaks (`source-header e3b8c121 · actionlint 1.7.12 · Gitleaks 8.x`)

- **분류**: 정적 · 비밀 스캔 게이트
- **역할**: 소스·문서 YAML 머리말 및 4절 주석([왜][동작][확인][한계]), GitHub Actions 문법, 비밀 키 유출을 차단
- **공식 문서 루트**: [https://github.com/coralstay/source-header](https://github.com/coralstay/source-header)
- **오픈소스 · 표준 저장소**: [https://github.com/coralstay/source-header](https://github.com/coralstay/source-header) (`e3b8c121f6a47f93b2f4fe8f9902bd37998b4c17`)

### 1. 우리 코드 적용 지점

| 경로 | 적용 내용 |
| :--- | :--- |
| [`.source-header.json`](../../.source-header.json) | Sources·Tests·Makefile·README 헤더 검사 범위 정의 |
| [`Makefile`](../../Makefile) | make lint(source-header lint --strict .) 진입점 |
| [`scripts/smoke_host.py`](../../scripts/smoke_host.py) | 호스트 4계층 스모크 내 린트·CLI 감사 연동 |

### 2. 공식 문서 세부 절 · 동작 원리

| 주제 | 공식 문서 | 동작 원리 |
| :--- | :--- | :--- |
| source-header 4절 주석 규격 | [링크](https://github.com/coralstay/source-header/blob/e3b8c121f6a47f93b2f4fe8f9902bd37998b4c17/README.md) | 모든 소스·테스트 파일의 의도·동작·확인·한계 근거를 기계 검사로 유지 |

### 3. 표준 · 오픈소스 고정 참조

| 항목 | 고정 참조 | 근거 |
| :--- | :--- | :--- |
| coralstay/source-header 고정 커밋 | [참조](https://github.com/coralstay/source-header/tree/e3b8c121f6a47f93b2f4fe8f9902bd37998b4c17) | 워크스페이스 공통 헤더 린터 기준 커밋 |
