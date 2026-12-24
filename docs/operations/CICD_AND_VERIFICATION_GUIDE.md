---
title: enclave-ssh-queue CI/CD 및 4계층 검증 가이드
description: 'enclave-ssh-queue의 1~4계층 로컬·호스트 검증 체계, GitHub Actions macos-15 지속적 통합, 태그 기반 무인 릴리스·공급망 증명 파이프라인 운영 가이드'
authors: [coralstay, ai-antigravity]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-19'
updated_date: '2026-12-24'
---
<!--
[왜] 로컬 Mac 전용 하드웨어 보안 도구에서도 가상 러너 CI와 물리 호스트 스모크, 무인 릴리스·공급망 검증 경계를 명확히 분리해 회귀를 막아야 한다.
[동작] 4계층 테스트·스모크 구조, .github/workflows/ci.yml 및 release.yml의 각 게이트, 로컬 실행 명령과 한계를 정리한다.
[확인] make test, make smoke-host, make tech-stack-check, make docsync-check, actionlint로 검증한다.
[한계] GitHub 호스팅 macos-15 가상 러너에는 물리 Apple Secure Enclave 칩이 없으므로 하드웨어 키 생성·Touch ID 경로는 4계층 호스트 스모크에서 별도 확인한다.
-->

# enclave-ssh-queue CI/CD 및 4계층 검증 가이드

이 문서는 `enclave-ssh-queue`의 로컬 4계층 검증 절차와 원격 GitHub Actions 지속적 통합(`ci.yml`) · 릴리스(`release.yml`) 파이프라인 구성을 정의합니다.

## 1. 4계층 검증 체계

| 계층 | 검증 범위 | 실행 명령 | 실행 환경 |
| :---: | :--- | :--- | :--- |
| **1계층** | 순수 프로토콜 프레이밍(`SSHWireFormat`, `SSHAgentFraming`), 승인 정책(`QueueActionPolicy`), 3~5파일 슬라이스 정책(`ApprovalSlicePolicy`) | `make test` | 로컬 Mac · GitHub `macos-15` |
| **2계층** | 불변 Git 스냅샷 1-depth 폭발 반경(`BlastRadiusAnalyzer`), TOCTOU·심볼릭 링크·옵션 주입 차단(`DiffViewerLauncher`), 사람/AI 키 분리(`IdentityManager`) | `make test` | 로컬 Mac · GitHub `macos-15` |
| **3계층** | 10중 동시 요청 `SQLite3 WAL` 경쟁 조건 검증, 컴파일된 바이너리 `ssh-gate` `execv` 및 실제 OpenSSH(`ssh-add`/`ssh-keygen`) 종단간 테스트 | `make test` | 로컬 Mac · GitHub `macos-15` |
| **4계층** | 실제 물리 `agent.sock`/`gate.sock` 응답, 신원 불변식(`identity verify`), Hardened Runtime 서명, `source-header`, 기술 스택·문서 정합성 | `make smoke-host` · `make lint` · `make tech-stack-check` · `make docsync-check` | 물리 Apple Silicon Mac |

## 2. 원격 지속적 통합 (`.github/workflows/ci.yml`)

- **실행 조건**: `main` 푸시, 모든 `pull_request`
- **러너**: `macos-15-intel` (`timeout-minutes: 30`, 최소 권한 `contents: read`, 액션 40자 커밋 SHA 고정; 배포용 `release.yml`은 `macos-15` ARM64 유지)
- **단계**:
  1. `swift build` 및 `swift test` (8개 테스트 스위트 전수 실행)
  2. `swift build -c release` 및 릴리스 바이너리 `--version`/`--help` 계약 검증
  3. `python3 scripts/generate_tech_stack_docs.py --check` 및 `python3 -m unittest scripts/test_tech_stack_docs.py -v`
  4. `coralstay/docsync/actions/check@72af3e40225236dafcda09ea668db8650ca8585f` 오프라인 문서·가독성 검증

## 3. 무인 릴리스 및 공급망 증명 (`.github/workflows/release.yml`)

- **실행 조건**: `v*` 태그 푸시 또는 수동 `workflow_dispatch` (`tag`)
- **검증·패키징 흐름**:
  1. 시맨틱 버전 태그 형식 검증 → `swift test` → `make app` (`Hardened Runtime`) → `codesign --verify --deep --strict` 및 바이너리 버전 1:1 대조
  2. `ditto` arm64 아카이브 생성 → `SPDX-2.3` SBOM 생성 → `SHA256SUMS.txt` 기록
  3. `actions/attest-build-provenance` (`SLSA v1.0`) 출처 증명서 부착
  4. GitHub Release 업로드 및 `PR_APP_CLIENT_ID`·`PR_APP_PRIVATE_KEY` 설정 시 `coralstay/homebrew-tap` Cask 서명(`Verified`) 풀 리퀘스트 생성 및 `audit-casks` 통과 후 자동 스쿼시 병합

## 4. 로컬 사전 점검 명령

```bash
make test              # 1~3계층 Swift 6 빌드 + 7개 테스트 스위트
make lint              # source-header lint --strict .
make tech-stack-check  # docs/tech-stack/catalog.json 정합성 + 단위 테스트
make docsync-check     # docsync check . --strict
make smoke-host        # 4계층 물리 Mac 호스트 스모크
~/githubs/bin/actionlint .github/workflows/*.yml
```
