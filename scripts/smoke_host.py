#!/usr/bin/env python3
# ---
# title: smoke_host
# description: 4계층 호스트 macOS 물리 하드웨어·소켓·게이트·신원·서명·CLI 감사 일괄 스모크 검증기
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-17'
# updated_date: '2026-12-23'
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

CheckOutcome = tuple[str, bool, str]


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
    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    found = shutil.which("enclave-ssh-queue")
    if found:
        return Path(found)
    raise SystemExit("오류: 실행 가능한 enclave-ssh-queue 바이너리를 찾을 수 없습니다.")


def find_tool(name: str) -> str | None:
    githubs_bin = Path.home() / "githubs/bin" / name
    if githubs_bin.is_file() and os.access(githubs_bin, os.X_OK):
        return str(githubs_bin)
    return shutil.which(name)


def _check_binary_version(binary: Path) -> CheckOutcome:
    return_code, stdout, stderr = run([str(binary), "--version"])
    return ("binary-version", return_code == 0 and stdout.startswith("enclave-ssh-queue "), stdout or stderr)


def _check_daemon_sockets(binary: Path) -> CheckOutcome:
    return_code, stdout, stderr = run([str(binary), "status", "--json"])
    if return_code != 0:
        return ("daemon-sockets", False, stderr or stdout or f"exit={return_code}")
    try:
        status = json.loads(stdout)
    except json.JSONDecodeError as exc:
        return ("daemon-sockets", False, f"JSON 파싱 실패: {exc}")
    is_ok = (
        bool(status.get("running"))
        and bool(status.get("gate_running"))
        and int(status.get("identity_count", 0)) >= 1
    )
    detail = (
        f"agent={status.get('running')} gate={status.get('gate_running')} "
        f"identities={status.get('identity_count')}"
    )
    return ("daemon-sockets", is_ok, detail)


def _check_gate_status(binary: Path) -> CheckOutcome:
    return_code, stdout, _ = run([str(binary), "gate", "status", "--json"])
    try:
        gate_status = json.loads(stdout) if stdout else {}
    except json.JSONDecodeError as exc:
        return ("pre-connect-gate", False, f"JSON 파싱 실패: {exc}")
    is_ok = (
        return_code == 0
        and bool(gate_status.get("gate_listening"))
        and bool(gate_status.get("git_gate_installed"))
    )
    detail = (
        f"listening={gate_status.get('gate_listening')} "
        f"installed={gate_status.get('git_gate_installed')} "
        f"cmd={gate_status.get('git_core_ssh_command', '')}"
    )
    return ("pre-connect-gate", is_ok, detail)


def _check_identity_verify(binary: Path) -> CheckOutcome:
    return_code, stdout, stderr = run([str(binary), "identity", "verify", "--json"])
    if not stdout:
        return ("identity-verify", False, stderr or f"exit={return_code}")
    try:
        report = json.loads(stdout)
    except json.JSONDecodeError as exc:
        return ("identity-verify", False, f"JSON 파싱 실패: {exc}")
    items = report.get("checks", [])
    failed = [item.get("check", "?") for item in items if not item.get("passed")]
    detail = f"{len(items)}건 점검 (실패: {', '.join(failed) if failed else '0건'})"
    return ("identity-verify", return_code == 0 and bool(report.get("ok")), detail)


def _check_blast_cli(binary: Path, repo_root: Path) -> tuple[CheckOutcome, str]:
    cmd = [
        str(binary),
        "blast",
        "--repo",
        str(repo_root),
        "--head",
        "--work",
        "smoke-audit",
        "--plan-split",
        "--json",
    ]
    return_code, stdout, stderr = run(cmd)
    try:
        payload = json.loads(stdout) if stdout else {}
    except json.JSONDecodeError as exc:
        return ("blast-cli", False, f"JSON 파싱 실패: {exc}"), "Package.swift"

    modified_files = payload.get("modified_files")
    splits = payload.get("suggested_splits") or []
    split_flat = [path for bucket in splits for path in (bucket.get("files") or [])]
    is_ok = (
        return_code == 0
        and isinstance(modified_files, list)
        and payload.get("work_tag") == "[smoke-audit]"
        and isinstance(payload.get("base_ref"), str)
        and isinstance(payload.get("head_ref"), str)
        and isinstance(payload.get("human_modified_files"), list)
        and isinstance(payload.get("generated_modified_files"), list)
        and isinstance(payload.get("commits"), list)
        and set(split_flat) == set(modified_files)
        and len(split_flat) == len(modified_files)
    )
    sample_file = (modified_files or ["Package.swift"])[0] if isinstance(modified_files, list) else "Package.swift"
    return ("blast-cli", is_ok, payload.get("summary") or stderr or f"exit={return_code}"), sample_file


def _check_diff_and_help(binary: Path, repo_root: Path, sample_file: str) -> list[CheckOutcome]:
    rc_diff, out_diff, err_diff = run([str(binary), "diff", sample_file, "--repo", str(repo_root), "--head", "--stdout"])
    diff_detail = f"{sample_file} ({len(out_diff)}B)" if rc_diff == 0 else (err_diff or f"exit={rc_diff}")

    rc_traversal, _, _ = run([str(binary), "diff", "../etc/passwd", "--repo", str(repo_root), "--stdout"])
    rc_bad_viewer, _, _ = run([str(binary), "diff", "Package.swift", "--repo", str(repo_root), "--viewer", "invalid"])
    rc_help, out_help, _ = run([str(binary), "--help"])
    help_ok = "--plan-split" in out_help and "diff " in out_help
    security_detail = (
        f"traversal_rc={rc_traversal} bad_viewer_rc={rc_bad_viewer} help_has_diff_and_split={help_ok}"
    )
    return [
        ("diff-cli-stdout", rc_diff == 0 and len(out_diff) > 0, diff_detail),
        ("diff-security-and-help", rc_traversal == 1 and rc_bad_viewer == 2 and rc_help == 0 and help_ok, security_detail),
    ]


def _check_codesign_and_tools(binary: Path, repo_root: Path, app_bundle: Path) -> list[CheckOutcome]:
    outcomes: list[CheckOutcome] = []
    if app_bundle.exists():
        rc_sign, out_sign, err_sign = run(["codesign", "--verify", "--deep", "--strict", str(app_bundle)])
        outcomes.append(("codesign-strict", rc_sign == 0, str(app_bundle) if rc_sign == 0 else (err_sign or out_sign)))
    else:
        outcomes.append(("codesign-strict", False, f"앱 번들 없음: {app_bundle}"))

    source_header_bin = find_tool("source-header")
    if source_header_bin:
        rc_lint, out_lint, err_lint = run([source_header_bin, "lint", "--strict", "."], cwd=repo_root)
        outcomes.append(("source-header-strict", rc_lint == 0, "0건 위반" if rc_lint == 0 else (err_lint or out_lint)))

    cli_audit_bin = find_tool("cli-audit")
    if cli_audit_bin:
        rc_audit, out_audit, err_audit = run([cli_audit_bin, str(binary)])
        summary_lines = [line for line in out_audit.splitlines() if line.startswith("Summary:")]
        outcomes.append(("cli-audit", rc_audit == 0, summary_lines[-1] if summary_lines else (err_audit or f"exit={rc_audit}")))
    return outcomes


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    binary = find_binary(repo_root)
    app_bundle = Path("/Applications/EnclaveSSHQueue.app")
    if not app_bundle.exists():
        app_bundle = repo_root / "dist/EnclaveSSHQueue.app"

    blast_outcome, sample_file = _check_blast_cli(binary, repo_root)
    outcomes: list[CheckOutcome] = [
        _check_binary_version(binary),
        _check_daemon_sockets(binary),
        _check_gate_status(binary),
        _check_identity_verify(binary),
        blast_outcome,
        *_check_diff_and_help(binary, repo_root, sample_file),
        *_check_codesign_and_tools(binary, repo_root, app_bundle),
    ]

    for check_name, is_ok, detail in outcomes:
        tag = "PASS" if is_ok else "FAIL"
        print(f"[{tag}] {check_name}: {detail}")

    passed_count = sum(1 for _, is_ok, _ in outcomes if is_ok)
    print(f"\n호스트 스모크 결과: {passed_count}/{len(outcomes)} PASS")
    return 0 if passed_count == len(outcomes) else 1


if __name__ == "__main__":
    sys.exit(main())
