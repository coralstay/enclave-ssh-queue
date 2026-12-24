---
title: RELEASE_AND_HOMEBREW_GUIDE
description: enclave-ssh-queue 2단계 무인 릴리스(SLSA 출처 증명·SPDX SBOM) 및 coralstay/homebrew-tap 배포·검증 운영 가이드
authors: [coralstay, ai-antigravity]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-17'
updated_date: '2026-12-24'
---
<!--
[왜] 로컬 macOS 네이티브 앱의 빌드·테스트·강화 런타임 서명·출처 증명·Homebrew Tap 배포를 재현 가능한 자동화 파이프라인으로 고정한다.
[동작] ci.yml(지속적 통합), release.yml(2단계 태그 릴리스), coralstay/homebrew-tap Cask 동기화, 사용자 무결성 검증 절차 및 3단계 공증 확장 경로를 안내한다.
[확인] 실제 v0.2.0 워크플로 실행(50036049378), gh attestation verify, brew style/audit/fetch 통과 결과와 대조한다.
[한계] Apple Developer ID 공증(notarytool)과 Sparkle 자동 업데이트는 유료 개발자 인증서 연동 시 3단계 확장 대상이다.
-->

# 릴리스 및 Homebrew Tap 운영 가이드 (`RELEASE_AND_HOMEBREW_GUIDE`)

## 1. 지속적 통합 · 릴리스 파이프라인 구조

| 단계 | 워크플로 | 트리거 | 자동 실행 항목 |
| :--- | :--- | :--- | :--- |
| **1단계 · 지속적 통합** | [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) | `main` 푸시 · 풀 리퀘스트 | `macos-15` 러너에서 `swift test`(12종 단위·실제 OpenSSH 종단간), `swift build -c release`, `--version`/`--help` 계약 검증 |
| **2단계 · 무인 릴리스** | [`.github/workflows/release.yml`](../../.github/workflows/release.yml) | `v*` 태그 푸시 · `workflow_dispatch` | ① 태그와 바이너리 버전 일치 검증(Fail-Closed) ② `swift test` ③ `make app`(강화 런타임 `codesign --options runtime`) ④ `ditto` `.zip` 패키징 ⑤ `SPDX 2.3` 자재 명세서 ⑥ `SHA256SUMS.txt` ⑦ `actions/attest-build-provenance@v4`(`SLSA v1` 출처 증명) ⑧ GitHub Release 발행 ⑨ `PR_APP_CLIENT_ID`·`PR_APP_PRIVATE_KEY` 설정 시 `coralstay/homebrew-tap` 서명(`Verified`) 풀 리퀘스트 생성 및 `audit-casks` 통과 후 자동 스쿼시 병합 |
| **탭 품질 감사** | [`coralstay/homebrew-tap/.github/workflows/ci.yml`](https://github.com/coralstay/homebrew-tap/blob/main/.github/workflows/ci.yml) | 탭 저장소 푸시 · 풀 리퀘스트 | `ubuntu-latest` 러너에서 `ruby -c`, `brew style coralstay/tap`, `brew audit --cask --os=sonoma --arch=arm coralstay/tap/enclave-ssh-queue` 실행 (`coralstay-main-standard` 규칙셋 필수 게이트) |

---

## 2. 새 버전 출시 절차 (유지보수자용)

1. 버전 문자열 동기화:
   - `Sources/EnclaveSSHQueueCLI/main.swift` (`appVersion`)
   - `Makefile` (`CFBundleVersion`, `CFBundleShortVersionString`)
   - `CHANGELOG.md` 변경 이력 추가
2. 로컬 검증:
   ```bash
   make test
   make app
   make lint
   actionlint .github/workflows/ci.yml .github/workflows/release.yml
   ```
3. 서명 커밋 및 서명 태그 푸시:
   ```bash
   git tag -s vX.Y.Z -m "enclave-ssh-queue vX.Y.Z"
   git push origin main vX.Y.Z
   ```
4. `release.yml` 실행 완료 후 GitHub Release 자산(`EnclaveSSHQueue-X.Y.Z-macos-arm64.zip`, `enclave-ssh-queue-X.Y.Z.spdx.json`, `SHA256SUMS.txt`)과 빌드 출처 증명을 확인합니다.
5. `PR_APP_CLIENT_ID` 변수와 `PR_APP_PRIVATE_KEY` 비밀이 설정되어 있고 GitHub App(`coralstay-weekly-pr-bot`)에 `coralstay/homebrew-tap` 권한(`Contents: Read & write`, `Pull requests: Read & write`)이 부여되어 있으면, `scripts/sync_homebrew_tap_cask.py`가 GraphQL `createCommitOnBranch`로 서명(`Verified`) 커밋 풀 리퀘스트를 열고 `audit-casks` 통과 즉시 자동 스쿼시 병합합니다. 미설정 상태라면 출력된 `SHA-256`으로 수동 풀 리퀘스트를 열어 갱신합니다.

---

## 3. 사용자 설치 및 무결성 · 출처 증명 검증

### Homebrew Tap 설치
```bash
brew tap coralstay/tap
brew trust --cask coralstay/tap/enclave-ssh-queue
brew install --cask coralstay/tap/enclave-ssh-queue
xattr -dr com.apple.quarantine /Applications/EnclaveSSHQueue.app
/Applications/EnclaveSSHQueue.app/Contents/MacOS/enclave-ssh-queue autostart install
```

### 암호학적 빌드 출처 증명 검증 (`SLSA v1`)
```bash
gh release download v0.2.0 --repo coralstay/enclave-ssh-queue -p 'EnclaveSSHQueue-0.2.0-macos-arm64.zip' -p 'SHA256SUMS.txt'
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
gh attestation verify EnclaveSSHQueue-0.2.0-macos-arm64.zip --repo coralstay/enclave-ssh-queue
```

---

## 4. 3단계 확장 로드맵 (유료 Apple Developer 계정 연동 시)

1. **Developer ID Application 서명**: `APPLE_DEVELOPER_CERT_P12` 비밀 변수로 임시 키체인 생성 후 `codesign --force --options runtime --timestamp --sign "Developer ID Application: ..."` 적용.
2. **애플 공증 및 스테이플링**: `xcrun notarytool submit --wait` → `xcrun stapler staple dist/EnclaveSSHQueue.app`으로 `xattr` 격리 해제 절차 제거.
3. **앱 내 자동 업데이트**: `Sparkle` `appcast.xml`(EdDSA 서명) 자동 갱신 단계를 `release.yml` 끝에 추가.
