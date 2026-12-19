#!/usr/bin/env python3
# ---
# title: smoke_host
# description: 4계층 호스트 macOS 물리 하드웨어·소켓·게이트·신원·서명·CLI 감사 일괄 스모크 검증기
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-17'
# updated_date: '2026-12-18'
# ---
# [왜] GitHub Actions 가상 macOS 러너에는 Apple Secure Enclave 칩과 LaunchAgent 로그인 세션이 없어
#   1~3계층 자동 테스트만으로는 호스트 실운영 상태(실키·실소켓·gate.sock·core.sshCommand·서명)를 확인할 수 없다.
# [동작] 로컬 호스트에서 agent.sock·gate.sock·identity verify·codesign·blast·source-header·cli-audit을
#   순차 실행하고 항목별 PASS/FAIL 요약과 종료 코드(0 또는 1)를 출력한다.
# [확인] make smoke-host 실행으로 호스트 macOS 배포 직후 전 항목 통과를 확인한다.
# [한계] 호스트 macOS에 EnclaveSSHQueue.app과 enclave-ssh-queue 실행 데몬이 설치된 환경 전용이다.

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path


def run(cmd: list[str], cwd: Path | None = None) -> tuple[int, str, str]:
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def find_binary(repo_root: Path) -> Path:
    candidates = [
        Path("/Applications/EnclaveSSHQueue.app/Contents/MacOS/enclave-ssh-queue"),
        repo_root / "dist/EnclaveSSHQueue.app/Contents/MacOS/enclave-ssh-queue",
        repo_root / ".build/release/enclave-ssh-queue",
    ]
    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    found = shutil.which("enclave-ssh-queue")
    if found:
        return Path(found)
    raise SystemExit("오류: 실행 가능한 enclave-ssh-queue 바이너리를 찾을 수 없습니다.")


def find_tool(name: str) -> str | None:
    githubs_bin = Path.home() / "githubs/bin" / name
    if githubs_bin.is_file() and os.access(githubs_bin, os.X_OK):
        return str(githubs_bin)
    return shutil.which(name)


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    binary = find_binary(repo_root)
    app_bundle = Path("/Applications/EnclaveSSHQueue.app")
    if not app_bundle.exists():
        app_bundle = repo_root / "dist/EnclaveSSHQueue.app"

    checks: list[tuple[str, bool, str]] = []

    def record(name: str, ok: bool, detail: str) -> None:
        checks.append((name, ok, detail))
        tag = "PASS" if ok else "FAIL"
        print(f"[{tag}] {name}: {detail}")

    # 1. --version
    rc, out, err = run([str(binary), "--version"])
    record("binary-version", rc == 0 and out.startswith("enclave-ssh-queue "), out or err)

    # 2. status --json (agent.sock + gate.sock + identities)
    rc, out, err = run([str(binary), "status", "--json"])
    if rc == 0:
        try:
            st = json.loads(out)
            ok = bool(st.get("running")) and bool(st.get("gate_running")) and int(st.get("identity_count", 0)) >= 1
            detail = (
                f"agent={st.get('running')} gate={st.get('gate_running')} "
                f"identities={st.get('identity_count')}"
            )
            record("daemon-sockets", ok, detail)
        except json.JSONDecodeError as exc:
            record("daemon-sockets", False, f"JSON 파싱 실패: {exc}")
    else:
        record("daemon-sockets", False, err or out or f"exit={rc}")

    # 3. gate status --json
    rc, out, err = run([str(binary), "gate", "status", "--json"])
    try:
        gs = json.loads(out) if out else {}
        ok = rc == 0 and bool(gs.get("gate_listening")) and bool(gs.get("git_gate_installed"))
        record(
            "pre-connect-gate",
            ok,
            f"listening={gs.get('gate_listening')} installed={gs.get('git_gate_installed')} cmd={gs.get('git_core_ssh_command', '')}",
        )
    except json.JSONDecodeError as exc:
        record("pre-connect-gate", False, f"JSON 파싱 실패: {exc}")

    # 4. identity verify --json
    rc, out, err = run([str(binary), "identity", "verify", "--json"])
    if out:
        try:
            iv = json.loads(out)
            passed_all = bool(iv.get("ok"))
            items = iv.get("checks", [])
            failed = [c.get("check", "?") for c in items if not c.get("passed")]
            record(
                "identity-verify",
                rc == 0 and passed_all,
                f"{len(items)}건 점검 (실패: {', '.join(failed) if failed else '0건'})",
            )
        except json.JSONDecodeError as exc:
            record("identity-verify", False, f"JSON 파싱 실패: {exc}")
    else:
        record("identity-verify", False, err or f"exit={rc}")

    # 5. blast --head --work smoke-audit --plan-split --json
    rc, out, err = run([str(binary), "blast", "--repo", str(repo_root), "--head", "--work", "smoke-audit", "--plan-split", "--json"])
    try:
        bl = json.loads(out) if out else {}
        mod_files = bl.get("modified_files")
        splits = bl.get("suggested_splits") or []
        split_flat = [f for b in splits for f in (b.get("files") or [])]
        ok = (
            rc == 0
            and isinstance(mod_files, list)
            and bl.get("work_tag") == "[smoke-audit]"
            and isinstance(bl.get("base_ref"), str)
            and isinstance(bl.get("head_ref"), str)
            and isinstance(bl.get("human_modified_files"), list)
            and isinstance(bl.get("generated_modified_files"), list)
            and isinstance(bl.get("commits"), list)
            and set(split_flat) == set(mod_files)
            and len(split_flat) == len(mod_files)
        )
        record("blast-cli", ok, bl.get("summary") or err or f"exit={rc}")
    except json.JSONDecodeError as exc:
        record("blast-cli", False, f"JSON 파싱 실패: {exc}")

    # 5b. diff CLI builtin + security guard checks
    sample_file = (bl.get("modified_files") or ["Package.swift"])[0] if isinstance(bl, dict) else "Package.swift"
    rc_d, out_d, err_d = run([str(binary), "diff", sample_file, "--repo", str(repo_root), "--head", "--viewer", "builtin"])
    record("diff-cli-builtin", rc_d == 0 and len(out_d) > 0, f"{sample_file} ({len(out_d)}B)" if rc_d == 0 else (err_d or f"exit={rc_d}"))

    rc_trav, _, _ = run([str(binary), "diff", "../etc/passwd", "--repo", str(repo_root)])
    rc_badv, _, _ = run([str(binary), "diff", "Package.swift", "--repo", str(repo_root), "--viewer", "invalid"])
    rc_help, out_help, _ = run([str(binary), "--help"])
    record(
        "diff-security-and-help",
        rc_trav == 1 and rc_badv == 2 and rc_help == 0 and "--plan-split" in out_help and "diff " in out_help,
        f"traversal_rc={rc_trav} bad_viewer_rc={rc_badv} help_has_diff_and_split={'--plan-split' in out_help}",
    )

    # 6. codesign --verify --deep --strict
    if app_bundle.exists():
        rc, out, err = run(["codesign", "--verify", "--deep", "--strict", str(app_bundle)])
        record("codesign-strict", rc == 0, str(app_bundle) if rc == 0 else (err or out))
    else:
        record("codesign-strict", False, f"앱 번들 없음: {app_bundle}")

    # 7. source-header lint --strict (if available)
    sh_bin = find_tool("source-header")
    if sh_bin:
        rc, out, err = run([sh_bin, "lint", "--strict", "."], cwd=repo_root)
        record("source-header-strict", rc == 0, "0건 위반" if rc == 0 else (err or out))

    # 8. cli-audit (if available)
    ca_bin = find_tool("cli-audit")
    if ca_bin:
        rc, out, err = run([ca_bin, str(binary)])
        summary = [ln for ln in out.splitlines() if ln.startswith("Summary:")]
        record("cli-audit", rc == 0, summary[-1] if summary else (err or f"exit={rc}"))

    passed = sum(1 for _, ok, _ in checks if ok)
    total = len(checks)
    print(f"\n호스트 스모크 결과: {passed}/{total} PASS")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
