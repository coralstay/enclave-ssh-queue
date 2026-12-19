#!/usr/bin/env python3
# ---
# title: scripts/generate_tech_stack_docs
# description: 'enclave-ssh-queue 기술 스택·공식 문서 세부 절·표준 및 오픈소스 참조 단일 정본(docs/tech-stack/catalog.json)에서 마크다운 허브를 결정론적으로 생성하고 정합성·경로·워크플로 커버리지를 검증하는 CLI'
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] Swift 6 코어, macOS 시스템 프레임워크(CryptoKit·Security·LocalAuthentication·SwiftUI·AppKit·Darwin), SQLite3, OpenSSH, 릴리스·공급망 기술 스택 문서를 수기로 관리하면 소스 파일 경로나 워크플로 액션과 드리프트가 발생한다.
# [동작] docs/tech-stack/catalog.json을 단일 정본으로 읽어 스키마·로컬 코드 경로 실존·움직이는 브랜치 참조 차단·GitHub Actions 워크플로 역방향 커버리지를 검증하고 README.md 및 영역별 마크다운 문서를 결정론적으로 생성·대조한다(--check).
# [확인] python3 scripts/generate_tech_stack_docs.py --check, python3 -m unittest scripts/test_tech_stack_docs.py -v 및 source-header lint --strict .로 검증한다.
# [한계] Apple 비공개 시스템 프레임워크(SwiftUI·AppKit·LocalAuthentication)는 공개 소스 저장소가 없으므로 closed_source 표시와 공식 Apple Developer Documentation 세부 절만 추적한다.
"""enclave-ssh-queue 기술 스택 추적 허브 생성기 및 오프라인 정합성 검증기."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_TECH_DIR = REPO_ROOT / "docs" / "tech-stack"
DEFAULT_CATALOG = DEFAULT_TECH_DIR / "catalog.json"

FORBIDDEN_MOVING_REFS: frozenset[str] = frozenset(
    {
        "main",
        "master",
        "head",
        "develop",
        "development",
        "trunk",
        "latest",
        "canary",
        "next",
        "stable",
        "beta",
        "alpha",
    }
)
GITHUB_BLOB_RE = re.compile(
    r"^https://github\.com/(?P<owner>[^/]+)/(?P<repo>[^/]+)/(?:blob|tree)/(?P<ref>[^/]+)/(?P<path>[^#]+)"
)
ACTION_USE_RE = re.compile(r"^\s*-?\s*uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([^\s#]+)")
REQUIRED_TECH_KEYS = (
    "id",
    "domain",
    "name",
    "version",
    "category",
    "role",
    "official_doc_root",
    "source_kind",
    "used_in",
    "official_doc_topics",
)


def _anchor_slug(text: str) -> str:
    lowered = text.strip().lower()
    cleaned = re.sub(r"[^\w\s-]", "", lowered, flags=re.UNICODE)
    return cleaned.replace(" ", "-")


def _escape_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").strip()


def _tech_heading(tech: dict[str, Any]) -> str:
    return f"{tech['name']} (`{tech['version']}`)"


def _collect_workflow_actions(repo_root: Path) -> set[str]:
    wf_dir = repo_root / ".github" / "workflows"
    found: set[str] = set()
    if not wf_dir.is_dir():
        return found
    for wf in sorted(wf_dir.glob("*.yml")):
        for line in wf.read_text(encoding="utf-8").splitlines():
            match = ACTION_USE_RE.match(line)
            if match:
                found.add(match.group(1))
    return found


def validate_catalog(catalog: dict[str, Any], repo_root: Path) -> list[str]:
    """카탈로그 스키마, 로컬 경로 실존, 움직이는 참조 금지, 워크플로 액션 커버리지를 검증한다."""
    errors: list[str] = []
    for key in ("schema_version", "repo", "license", "created_date", "updated_date", "domains", "technologies"):
        if key not in catalog:
            errors.append(f"최상위 필수 키 누락: {key}")
    if errors:
        return errors

    domains = {d["id"]: d for d in catalog["domains"]}
    seen_ids: set[str] = set()
    covered_actions: set[str] = set()

    for tech in catalog["technologies"]:
        tid = tech.get("id", "<missing-id>")
        for key in REQUIRED_TECH_KEYS:
            if key not in tech:
                errors.append(f"[{tid}] 필수 키 누락: {key}")
        if tid in seen_ids:
            errors.append(f"[{tid}] 중복 기술 ID")
        seen_ids.add(tid)

        if tech.get("domain") not in domains:
            errors.append(f"[{tid}] 알 수 없는 domain: {tech.get('domain')}")

        if not tech.get("used_in"):
            errors.append(f"[{tid}] used_in 최소 1건 필요")
        for ref in tech.get("used_in", []):
            rel = ref.get("path", "")
            candidate = (repo_root / rel).resolve()
            if not str(candidate).startswith(str(repo_root.resolve()) + "/"):
                errors.append(f"[{tid}] 경로 탈출 차단: {rel}")
            elif not candidate.exists():
                errors.append(f"[{tid}] 존재하지 않는 코드 경로: {rel}")

        if not tech.get("official_doc_topics"):
            errors.append(f"[{tid}] official_doc_topics 최소 1건 필요")

        oss_ref = str(tech.get("oss_ref", "")).strip()
        if oss_ref.lower() in FORBIDDEN_MOVING_REFS:
            errors.append(f"[{tid}] 움직이는 브랜치 참조 금지: oss_ref={oss_ref}")

        for trace in tech.get("oss_traces", []):
            url = str(trace.get("url", ""))
            blob = GITHUB_BLOB_RE.match(url)
            if blob and blob.group("ref").lower() in FORBIDDEN_MOVING_REFS:
                errors.append(f"[{tid}] 움직이는 GitHub 퍼머링크 금지: {url}")

        for action in tech.get("workflow_actions", []):
            covered_actions.add(str(action))

    actual_actions = _collect_workflow_actions(repo_root)
    missing_actions = sorted(actual_actions - covered_actions)
    for act in missing_actions:
        errors.append(f"워크플로 액션 미추적: {act}")
    return errors


def _render_overview(catalog: dict[str, Any]) -> str:
    domains = catalog["domains"]
    techs = catalog["technologies"]
    by_domain: dict[str, list[dict[str, Any]]] = {d["id"]: [] for d in domains}
    for t in techs:
        by_domain[t["domain"]].append(t)

    topic_count = sum(len(t["official_doc_topics"]) for t in techs)
    trace_count = sum(len(t.get("oss_traces", [])) for t in techs)

    lines = [
        "---",
        f"title: {catalog['overview_title']}",
        f"description: '{catalog['overview_description']}'",
        "authors: [coralstay, ai-antigravity]",
        f"license: {catalog['license']}",
        "status: draft",
        f"created_date: '{catalog['created_date']}'",
        f"updated_date: '{catalog['updated_date']}'",
        "---",
        "<!--",
        "[왜] enclave-ssh-queue에 적용된 언어·시스템 프레임워크·저장소·프로토콜·CI/CD·공급망 전 기술을 코드·공식 문서·표준/오픈소스 참조로 1:1 추적한다.",
        "[동작] docs/tech-stack/catalog.json 단일 정본에서 영역별 문서와 전체 기술 표를 결정론적으로 렌더링한다.",
        "[확인] python3 scripts/generate_tech_stack_docs.py --check 및 scripts/test_tech_stack_docs.py로 검증한다.",
        "[한계] Apple 비공개 macOS 프레임워크는 공식 Apple Developer Documentation 세부 절만 참조한다.",
        "-->",
        "",
        f"# {catalog['overview_title']}",
        "",
        "이 디렉터리는 `enclave-ssh-queue` 저장소에 적용된 전체 기술 스택을 **우리 코드 → 공식 문서 루트 → 공식 문서 세부 절 → 표준·오픈소스 고정 참조** 4단계로 추적하는 단일 정본 허브입니다.",
        "",
        f"- **단일 정본 데이터**: [`catalog.json`](catalog.json) (총 **{len(techs)}종 기술** · 공식 문서 세부 절 **{topic_count}건** · 표준/오픈소스 고정 참조 **{trace_count}건**)",
        "- **자동 무결성 검증**: `python3 scripts/generate_tech_stack_docs.py --check` (로컬 코드 경로 실존 · 움직이는 브랜치 금지 · 워크플로 액션 커버리지 · 마크다운 1:1 일치)",
    ]
    for rel in catalog.get("related_docs", []):
        lines.append(f"- **연계 문서**: [{rel['label']}]({rel['path']})")

    lines.extend(
        [
            "",
            "---",
            "",
            "## 1. 영역별 상세 추적 문서",
            "",
            "| 영역 문서 | 포함 기술 수 | 다루는 범위 |",
            "| :--- | ---: | :--- |",
        ]
    )
    for d in domains:
        lines.append(
            f"| [{d['title']}]({d['filename']}) | {len(by_domain[d['id']])} | {_escape_cell(d['summary'])} |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## 2. 전체 기술 스택 한눈에 보기",
            "",
            "| 영역 | 기술 | 버전 / 고정 기준 | 역할 요약 | 공식 문서 | 상세 추적 카드 |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    domain_map = {d["id"]: d for d in domains}
    for t in techs:
        d = domain_map[t["domain"]]
        slug = _anchor_slug(_tech_heading(t))
        lines.append(
            f"| {_escape_cell(d['title'])} | **{_escape_cell(t['name'])}** | `{_escape_cell(t['version'])}` | "
            f"{_escape_cell(t['role'])} | [공식 문서]({t['official_doc_root']}) | "
            f"[상세 추적]({d['filename']}#{slug}) |"
        )
    lines.append("")
    return "\n".join(lines)


def _render_domain(catalog: dict[str, Any], domain: dict[str, Any], techs: list[dict[str, Any]]) -> str:
    lines = [
        "---",
        f"title: enclave-ssh-queue 기술 스택 — {domain['title']}",
        f"description: '{domain['summary']}'",
        "authors: [coralstay, ai-antigravity]",
        f"license: {catalog['license']}",
        "status: draft",
        f"created_date: '{catalog['created_date']}'",
        f"updated_date: '{catalog['updated_date']}'",
        "---",
        "<!--",
        f"[왜] {domain['title']} 영역의 기술 채택 근거, 실제 사용 코드 경로, 공식 문서 세부 절 및 표준·오픈소스 참조를 고정한다.",
        "[동작] docs/tech-stack/catalog.json에서 영역별 기술 카드를 결정론적으로 렌더링한다.",
        "[확인] python3 scripts/generate_tech_stack_docs.py --check로 카탈로그와 마크다운 1:1 일치를 검증한다.",
        "[한계] 외부 문서 URL 도달 가능성은 오프라인 --check 범위 밖이다.",
        "-->",
        "",
        f"# {domain['title']}",
        "",
        f"> 상위 허브: [enclave-ssh-queue 기술 스택 추적 허브](README.md) · 단일 정본: [`catalog.json`](catalog.json)",
        "",
        f"{domain['summary']}",
        "",
    ]

    for t in techs:
        lines.extend(
            [
                "---",
                "",
                f"## {_tech_heading(t)}",
                "",
                f"- **분류**: {t['category']}",
                f"- **역할**: {t['role']}",
                f"- **공식 문서 루트**: [{t['official_doc_root']}]({t['official_doc_root']})",
            ]
        )
        if t.get("oss_repo"):
            ref_label = f" (`{t['oss_ref']}`)" if t.get("oss_ref") else ""
            lines.append(f"- **오픈소스 · 표준 저장소**: [{t['oss_repo']}]({t['oss_repo']}){ref_label}")
        else:
            lines.append(f"- **소스 공개 경계**: `{t['source_kind']}` (비공개 운영체제 시스템 프레임워크 — 공식 문서 및 규격 참조)")

        lines.extend(["", "### 1. 우리 코드 적용 지점", "", "| 경로 | 적용 내용 |", "| :--- | :--- |"])
        for u in t["used_in"]:
            lines.append(f"| [`{u['path']}`](../../{u['path']}) | {_escape_cell(u['note'])} |")

        lines.extend(["", "### 2. 공식 문서 세부 절 · 동작 원리", "", "| 주제 | 공식 문서 | 동작 원리 |", "| :--- | :--- | :--- |"])
        for topic in t["official_doc_topics"]:
            lines.append(
                f"| {_escape_cell(topic['topic'])} | [링크]({topic['url']}) | {_escape_cell(topic['principle'])} |"
            )

        traces = t.get("oss_traces", [])
        if traces:
            lines.extend(["", "### 3. 표준 · 오픈소스 고정 참조", "", "| 항목 | 고정 참조 | 근거 |", "| :--- | :--- | :--- |"])
            for tr in traces:
                lines.append(
                    f"| {_escape_cell(tr['label'])} | [참조]({tr['url']}) | {_escape_cell(tr['note'])} |"
                )
        lines.append("")

    return "\n".join(lines)


def build_outputs(catalog: dict[str, Any]) -> dict[str, str]:
    outputs: dict[str, str] = {"README.md": _render_overview(catalog)}
    by_domain: dict[str, list[dict[str, Any]]] = {d["id"]: [] for d in catalog["domains"]}
    for t in catalog["technologies"]:
        by_domain[t["domain"]].append(t)
    for d in catalog["domains"]:
        outputs[d["filename"]] = _render_domain(catalog, d, by_domain[d["id"]])
    return outputs


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="enclave-ssh-queue 기술 스택 추적 문서 생성 및 검증기")
    parser.add_argument("--catalog", type=Path, default=DEFAULT_CATALOG)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_TECH_DIR)
    parser.add_argument("--check", action="store_true", help="파일을 쓰지 않고 정합성과 1:1 일치만 검증")
    args = parser.parse_args(argv)

    catalog = json.loads(args.catalog.read_text(encoding="utf-8"))
    errors = validate_catalog(catalog, REPO_ROOT)
    if errors:
        for err in errors:
            sys.stderr.write(f"[tech-stack ERROR] {err}\n")
        return 1

    outputs = build_outputs(catalog)
    if args.check:
        mismatches: list[str] = []
        for filename, expected in outputs.items():
            path = args.out_dir / filename
            if not path.is_file() or path.read_text(encoding="utf-8") != expected:
                mismatches.append(str(path.relative_to(REPO_ROOT)))
        if mismatches:
            for m in mismatches:
                sys.stderr.write(f"[tech-stack DRIFT] {m}\n")
            return 1
        print(
            f"[tech-stack PASS] technologies={len(catalog['technologies'])} "
            f"files={len(outputs)} drift=0"
        )
        return 0

    args.out_dir.mkdir(parents=True, exist_ok=True)
    for filename, content in outputs.items():
        (args.out_dir / filename).write_text(content, encoding="utf-8")
    print(
        f"[tech-stack GENERATED] technologies={len(catalog['technologies'])} "
        f"files={len(outputs)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
