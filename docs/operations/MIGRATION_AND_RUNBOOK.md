---
title: MIGRATION_AND_RUNBOOK
description: 4종 역할별 키 이전 절차(GitHub·Git·SSH·에이전트) 및 운영 장애 대응 런북
authors: [coralstay]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-17'
updated_date: '2026-12-23'
---
<!--
[왜] 기존 SSH 에이전트에서 enclave-ssh-queue로 무중단·무잠금(Zero-Lockout) 이전하는 안전한 순서와 실운영 장애 대응 절차를 문서화한다.
[동작] 4종 키 생성·공개키 내보내기·GitHub 등록·allowed_signers/설정 파일 전환·실하드웨어 검증 절차와 5종 장애 증상별 진단·복구 명령을 제공한다.
[확인] 실제 macOS Apple Silicon 환경의 4종 키 이전 및 ssh-keygen -Y sign/verify·outbox 실측 절차와 일치시킨다.
[한계] 실제 개인 키 지문·로컬 사용자 절대 경로는 예시 플레이스홀더(<HOME> 등)로 치환해 공개한다.
-->

# 4종 키 이전 가이드 및 장애 대응 런북 (`MIGRATION_AND_RUNBOOK`)

## 1. 무잠금(Zero-Lockout) 이전 원칙

기존 SSH 에이전트를 지우기 전에 반드시 **새 키 생성 → GitHub 등록 → `allowed_signers` 추가(기존 키 유지) → 설정 전환 → 실하드웨어 서명·접속 검증** 순서로 진행합니다. 과거 커밋의 `Verified` 서명 검증이 깨지지 않도록 기존 공개키는 GitHub과 `~/.ssh/allowed_signers`에서 삭제하지 않고 보존합니다.

---

## 2. 4종 키 역할별 생성 및 설정

### 가장 빠른 방법: `enclave-ssh-queue identity` 선언적 모듈 (v0.3.0+)
```bash
# 1) 프로파일 생성 (~/.config/enclave-ssh-queue/identities.json)
enclave-ssh-queue identity init --agents ai-sign-antigravity,ai-sign-claude-code

# 2) 미리보기 후 적용 (키 생성 · .pub 내보내기 · allowed_signers/ssh_config 비파괴 갱신 · GitHub 등록)
enclave-ssh-queue identity apply --dry-run
enclave-ssh-queue identity apply --register-github

# 3) 데몬 재로드 및 분리 불변식 검증
/Applications/EnclaveSSHQueue.app/Contents/MacOS/enclave-ssh-queue autostart install
enclave-ssh-queue identity verify
```

### 수동 단계별 절차 (세부 제어 시)
### ① 4종 `Secure Enclave` 키 생성 및 공개키 내보내기
```bash
# 사람 키 2종 (Touch ID 1회 토글 ON + 마우스 클릭 승인; 고위험 서명 키는 biometry-timed 선택 가능)
enclave-ssh-queue keygen --name human-auth-github --policy toggle-click
enclave-ssh-queue keygen --name human-sign-git --policy toggle-click

# 인공지능 에이전트 키 2종 (비추출 하드웨어 자동 서명 + 아웃박스 AUTO_APPROVED 감사 기록)
enclave-ssh-queue keygen --name ai-sign-antigravity --policy auto-sign
enclave-ssh-queue keygen --name ai-sign-claude-code --policy auto-sign

# 공개키 내보내기 (기존 설정 호환을 위해 .pub 파일명 유지)
enclave-ssh-queue export-pub human-auth-github > ~/.ssh/enclave_ssh_queue_github_auth.pub
enclave-ssh-queue export-pub human-sign-git > ~/.ssh/enclave_ssh_queue_git_signing.pub
enclave-ssh-queue export-pub ai-sign-antigravity > ~/.ssh/enclave_ssh_queue_ai_antigravity.pub
enclave-ssh-queue export-pub ai-sign-claude-code > ~/.ssh/enclave_ssh_queue_ai_claude_code.pub
chmod 0644 ~/.ssh/enclave_ssh_queue_*.pub

# 기존 구 명칭 키를 재생성·GitHub 재등록 없이 제자리 이름 변경할 때
# enclave-ssh-queue rename-key --from <기존이름> --to <새이름>

# 실행 중인 메뉴바 데몬이 새 키 4종을 즉시 노출하도록 재로드
/Applications/EnclaveSSHQueue.app/Contents/MacOS/enclave-ssh-queue autostart install
enclave-ssh-queue status
```

### ② GitHub 공개키 등록
```bash
gh ssh-key add ~/.ssh/enclave_ssh_queue_github_auth.pub --type authentication --title "human auth (enclave-ssh-queue)"
gh ssh-key add ~/.ssh/enclave_ssh_queue_git_signing.pub --type signing --title "human signing (enclave-ssh-queue)"
gh ssh-key add ~/.ssh/enclave_ssh_queue_ai_antigravity.pub --type signing --title "ai-antigravity signing (enclave-ssh-queue)"
gh ssh-key add ~/.ssh/enclave_ssh_queue_ai_claude_code.pub --type signing --title "ai-claude-code signing (enclave-ssh-queue)"
```

### ③ `~/.ssh/config` · `~/.gitconfig` · `~/.zshrc` 전환
- `~/.ssh/config`:
  ```sshconfig
  Host github.com
    HostName github.com
    User git
    IdentityAgent "~/Library/Application Support/enclave-ssh-queue/agent.sock"
    IdentityFile ~/.ssh/enclave_ssh_queue_github_auth.pub
    IdentitiesOnly yes
  ```
- `~/.gitconfig`:
  ```ini
  [user]
      signingkey = ~/.ssh/enclave_ssh_queue_git_signing.pub
  [gpg]
      format = ssh
  [gpg "ssh"]
      allowedSignersFile = ~/.ssh/allowed_signers
  [commit]
      gpgsign = true
  ```
- `~/.zshrc`:
  ```zsh
  export SSH_AUTH_SOCK="$HOME/Library/Application Support/enclave-ssh-queue/agent.sock"
  ```
- `~/.ssh/allowed_signers`에 `human`, `ai-antigravity`, `ai-claude-code` 주체 3행 추가(기존 행 유지), 사람 승인 게이트(`human-signers`)를 쓰는 경우 오직 사람 서명 키(`human-sign-git`) 지문만 추가.

### ④ 실하드웨어 검증
```bash
# 1) 소켓 노출 키 4종 확인
SSH_AUTH_SOCK="$HOME/Library/Application Support/enclave-ssh-queue/agent.sock" ssh-add -l

# 2) AI 자동 서명 및 allowed_signers 검증
printf 'verify\n' > /tmp/eq-test.txt
SSH_AUTH_SOCK="$HOME/Library/Application Support/enclave-ssh-queue/agent.sock" \
  ssh-keygen -Y sign -f ~/.ssh/enclave_ssh_queue_ai_antigravity.pub -n git /tmp/eq-test.txt
ssh-keygen -Y verify -f ~/.ssh/allowed_signers -I ai-antigravity -n git -s /tmp/eq-test.txt.sig < /tmp/eq-test.txt
rm -f /tmp/eq-test.txt /tmp/eq-test.txt.sig

# 3) 사람 키 GitHub 인증 테스트 (메뉴바에서 Touch ID 토글 ON → 마우스 [승인])
ssh -T git@github.com

# 4) 아웃박스 감사 원장 확인
enclave-ssh-queue outbox --limit 10
```

---

## 3. 운영 장애 대응 런북

| 증상 | 점검 명령 | 원인 및 복구 절차 |
| :--- | :--- | :--- |
| **`enclave-ssh-queue status`가 `중지됨` 출력** | `tail -n 30 ~/Library/Logs/enclave-ssh-queue.log` · `enclave-ssh-queue autostart status` | 데몬 미기동 또는 이전 소켓 잔류. `/Applications/EnclaveSSHQueue.app/Contents/MacOS/enclave-ssh-queue autostart install`로 재기동. |
| **macOS Gatekeeper가 앱 실행 차단** | `xattr -l /Applications/EnclaveSSHQueue.app` | 미공증 Ad-hoc 서명 격리 속성(`com.apple.quarantine`). `gh attestation verify` 검증 후 `xattr -dr com.apple.quarantine /Applications/EnclaveSSHQueue.app` 실행. |
| **기존에 열려 있던 터미널/세션이 구 소켓을 찾음** | `echo "$SSH_AUTH_SOCK"` | 전환 전에 열린 셸·에이전트 프로세스는 옛 환경 변수를 유지함. 해당 터미널에서 `source ~/.zshrc` 실행 또는 에이전트 세션 재시작. |
| **아웃박스 카드에 `iTerm2` 창 제목이 좌표(`w0t0p0`)로만 보임** | 시스템 설정 → 개인정보 보호 및 보안 → 자동화 | `EnclaveSSHQueue` → `iTerm2` 자동화 권한이 거부되었거나 서킷 브레이커가 일시 열린 상태. 자동화 권한 허용 시 실제 창·탭 제목이 보강됨(거부되어도 커널 좌표·`tty`로 정상 동작). |
| **`outbox`에 `ABORTED_ON_RESTART` 행이 보임** | `enclave-ssh-queue outbox --limit 20` | 대기(`ENQUEUED`)·서명 중(`SIGNING`) 상태에서 데몬이 재시작되어 고아 요청이 자동 정리된 정상 복구 기록. 필요한 `git`/`ssh` 명령만 다시 실행. |
