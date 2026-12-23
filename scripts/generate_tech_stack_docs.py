#!/usr/bin/env python3
# ---
# title: scripts/generate_tech_stack_docs
# description: 'enclave-ssh-queue 기술 스택·공식 문서 세부 절·표준 및 오픈소스 참조 단일 정본(docs/tech-stack/catalog.json)에서 마크다운 허브를 결정론적으로 생성하고 정합성·경로·워크플로 커버리지를 검증하는 CLI'
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-23'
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
REQUIRED_CATALOG_KEYS = (
    "schema_version",
    "repo",
    "license",
    "created_date",
    "updated_date",
    "domains",
    "technologies",
)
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


def _tech_heading(technology: dict[str, Any]) -> str:
    return f"{technology['name']} (`{technology['version']}`)"


def _collect_workflow_actions(repo_root: Path) -> set[str]:
    workflows_dir = repo_root / ".github" / "workflows"
    found_actions: set[str] = set()
    if not workflows_dir.is_dir():
        return found_actions
    for workflow_file in sorted(workflows_dir.glob("*.yml")):
        for line in workflow_file.read_text(encoding="utf-8").splitlines():
            match = ACTION_USE_RE.match(line)
            if match:
                found_actions.add(match.group(1))
    return found_actions


def _validate_used_in_paths(tech_id: str, used_in: list[dict[str, Any]], repo_root: Path) -> list[str]:
    if not used_in:
        return [f"[{tech_id}] used_in 최소 1건 필요"]
    errors: list[str] = []
    resolved_root_prefix = str(repo_root.resolve()) + "/"
    for reference in used_in:
        relative_path = reference.get("path", "")
        candidate = (repo_root / relative_path).resolve()
        if not str(candidate).startswith(resolved_root_prefix):
            errors.append(f"[{tech_id}] 경로 탈출 차단: {relative_path}")
        elif not candidate.exists():
            errors.append(f"[{tech_id}] 존재하지 않는 코드 경로: {relative_path}")
    return errors


def _validate_oss_references(tech_id: str, technology: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    oss_ref = str(technology.get("oss_ref", "")).strip()
    if oss_ref.lower() in FORBIDDEN_MOVING_REFS:
        errors.append(f"[{tech_id}] 움직이는 브랜치 참조 금지: oss_ref={oss_ref}")
    for trace in technology.get("oss_traces", []):
        trace_url = str(trace.get("url", ""))
        blob_match = GITHUB_BLOB_RE.match(trace_url)
        if blob_match and blob_match.group("ref").lower() in FORBIDDEN_MOVING_REFS:
            errors.append(f"[{tech_id}] 움직이는 GitHub 퍼머링크 금지: {trace_url}")
    return errors


def _validate_technology_entry(
    technology: dict[str, Any],
    domains: dict[str, dict[str, Any]],
    seen_ids: set[str],
    repo_root: Path,
) -> tuple[list[str], set[str]]:
    tech_id = technology.get("id", "<missing-id>")
    errors = [f"[{tech_id}] 필수 키 누락: {key}" for key in REQUIRED_TECH_KEYS if key not in technology]
    if tech_id in seen_ids:
        errors.append(f"[{tech_id}] 중복 기술 ID")
    seen_ids.add(tech_id)
    if technology.get("domain") not in domains:
        errors.append(f"[{tech_id}] 알 수 없는 domain: {technology.get('domain')}")
    errors.extend(_validate_used_in_paths(tech_id, technology.get("used_in", []), repo_root))
    if not technology.get("official_doc_topics"):
        errors.append(f"[{tech_id}] official_doc_topics 최소 1건 필요")
    errors.extend(_validate_oss_references(tech_id, technology))
    covered_actions = {str(action) for action in technology.get("workflow_actions", [])}
    return errors, covered_actions


def validate_catalog(catalog: dict[str, Any], repo_root: Path) -> list[str]:
    """카탈로그 스키마, 로컬 경로 실존, 움직이는 참조 금지, 워크플로 액션 커버리지를 검증한다."""
    top_errors = [f"최상위 필수 키 누락: {key}" for key in REQUIRED_CATALOG_KEYS if key not in catalog]
    if top_errors:
        return top_errors

    domains = {domain["id"]: domain for domain in catalog["domains"]}
    seen_ids: set[str] = set()
    covered_actions: set[str] = set()
    errors: list[str] = []

    for technology in catalog["technologies"]:
        entry_errors, entry_actions = _validate_technology_entry(technology, domains, seen_ids, repo_root)
        errors.extend(entry_errors)
        covered_actions.update(entry_actions)

    missing_actions = sorted(_collect_workflow_actions(repo_root) - covered_actions)
    errors.extend(f"워크플로 액션 미추적: {action}" for action in missing_actions)
    return errors


def _overview_header_lines(
    catalog: dict[str, Any],
    tech_count: int,
    topic_count: int,
    trace_count: int,
) -> list[str]:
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
        f"- **단일 정본 데이터**: [`catalog.json`](catalog.json) (총 **{tech_count}종 기술** · 공식 문서 세부 절 **{topic_count}건** · 표준/오픈소스 고정 참조 **{trace_count}건**)",
        "- **자동 무결성 검증**: `python3 scripts/generate_tech_stack_docs.py --check` (로컬 코드 경로 실존 · 움직이는 브랜치 금지 · 워크플로 액션 커버리지 · 마크다운 1:1 일치)",
    ]
    for related in catalog.get("related_docs", []):
        lines.append(f"- **연계 문서**: [{related['label']}]({related['path']})")
    return lines


def _overview_tables_lines(
    domains: list[dict[str, Any]],
    technologies: list[dict[str, Any]],
    by_domain: dict[str, list[dict[str, Any]]],
) -> list[str]:
    lines = [
        "",
        "---",
        "",
        "## 1. 영역별 상세 추적 문서",
        "",
        "| 영역 문서 | 포함 기술 수 | 다루는 범위 |",
        "| :--- | ---: | :--- |",
    ]
    for domain in domains:
        lines.append(
            f"| [{domain['title']}]({domain['filename']}) | {len(by_domain[domain['id']])} | {_escape_cell(domain['summary'])} |"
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
    domain_map = {domain["id"]: domain for domain in domains}
    for technology in technologies:
        domain = domain_map[technology["domain"]]
        slug = _anchor_slug(_tech_heading(technology))
        lines.append(
            f"| {_escape_cell(domain['title'])} | **{_escape_cell(technology['name'])}** | `{_escape_cell(technology['version'])}` | "
            f"{_escape_cell(technology['role'])} | [공식 문서]({technology['official_doc_root']}) | "
            f"[상세 추적]({domain['filename']}#{slug}) |"
        )
    lines.append("")
    return lines


def _render_overview(catalog: dict[str, Any]) -> str:
    domains = catalog["domains"]
    technologies = catalog["technologies"]
    by_domain: dict[str, list[dict[str, Any]]] = {domain["id"]: [] for domain in domains}
    for technology in technologies:
        by_domain[technology["domain"]].append(technology)

    topic_count = sum(len(technology["official_doc_topics"]) for technology in technologies)
    trace_count = sum(len(technology.get("oss_traces", [])) for technology in technologies)

    lines = _overview_header_lines(catalog, len(technologies), topic_count, trace_count)
    lines.extend(_overview_tables_lines(domains, technologies, by_domain))
    return "\n".join(lines)


def _domain_header_lines(catalog: dict[str, Any], domain: dict[str, Any]) -> list[str]:
    return [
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


def _render_technology_card_lines(technology: dict[str, Any]) -> list[str]:
    lines = [
        "---",
        "",
        f"## {_tech_heading(technology)}",
        "",
        f"- **분류**: {technology['category']}",
        f"- **역할**: {technology['role']}",
        f"- **공식 문서 루트**: [{technology['official_doc_root']}]({technology['official_doc_root']})",
    ]
    if technology.get("oss_repo"):
        ref_label = f" (`{technology['oss_ref']}`)" if technology.get("oss_ref") else ""
        lines.append(f"- **오픈소스 · 표준 저장소**: [{technology['oss_repo']}]({technology['oss_repo']}){ref_label}")
    else:
        lines.append(
            f"- **소스 공개 경계**: `{technology['source_kind']}` (비공개 운영체제 시스템 프레임워크 — 공식 문서 및 규격 참조)"
        )

    lines.extend(["", "### 1. 우리 코드 적용 지점", "", "| 경로 | 적용 내용 |", "| :--- | :--- |"])
    for usage in technology["used_in"]:
        lines.append(f"| [`{usage['path']}`](../../{usage['path']}) | {_escape_cell(usage['note'])} |")

    lines.extend(["", "### 2. 공식 문서 세부 절 · 동작 원리", "", "| 주제 | 공식 문서 | 동작 원리 |", "| :--- | :--- | :--- |"])
    for topic in technology["official_doc_topics"]:
        lines.append(f"| {_escape_cell(topic['topic'])} | [링크]({topic['url']}) | {_escape_cell(topic['principle'])} |")

    traces = technology.get("oss_traces", [])
    if traces:
        lines.extend(["", "### 3. 표준 · 오픈소스 고정 참조", "", "| 항목 | 고정 참조 | 근거 |", "| :--- | :--- | :--- |"])
        for trace in traces:
            lines.append(f"| {_escape_cell(trace['label'])} | [참조]({trace['url']}) | {_escape_cell(trace['note'])} |")
    lines.append("")
    return lines


def _render_domain(catalog: dict[str, Any], domain: dict[str, Any], technologies: list[dict[str, Any]]) -> str:
    lines = _domain_header_lines(catalog, domain)
    for technology in technologies:
        lines.extend(_render_technology_card_lines(technology))
    return "\n".join(lines)


def build_outputs(catalog: dict[str, Any]) -> dict[str, str]:
    outputs: dict[str, str] = {"README.md": _render_overview(catalog)}
    by_domain: dict[str, list[dict[str, Any]]] = {domain["id"]: [] for domain in catalog["domains"]}
    for technology in catalog["technologies"]:
        by_domain[technology["domain"]].append(technology)
    for domain in catalog["domains"]:
        outputs[domain["filename"]] = _render_domain(catalog, domain, by_domain[domain["id"]])
    return outputs


def _check_outputs(out_dir: Path, outputs: dict[str, str], tech_count: int) -> int:
    mismatches = [
        str((out_dir / filename).relative_to(REPO_ROOT))
        for filename, expected in outputs.items()
        if not (out_dir / filename).is_file() or (out_dir / filename).read_text(encoding="utf-8") != expected
    ]
    if mismatches:
        for mismatch in mismatches:
            sys.stderr.write(f"[tech-stack DRIFT] {mismatch}\n")
        return 1
    print(f"[tech-stack PASS] technologies={tech_count} files={len(outputs)} drift=0")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="enclave-ssh-queue 기술 스택 추적 문서 생성 및 검증기")
    parser.add_argument("--catalog", type=Path, default=DEFAULT_CATALOG)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_TECH_DIR)
    parser.add_argument("--check", action="store_true", help="파일을 쓰지 않고 정합성과 1:1 일치만 검증")
    args = parser.parse_args(argv)

    catalog = json.loads(args.catalog.read_text(encoding="utf-8"))
    errors = validate_catalog(catalog, REPO_ROOT)
    if errors:
        for error in errors:
            sys.stderr.write(f"[tech-stack ERROR] {error}\n")
        return 1

    outputs = build_outputs(catalog)
    if args.check:
        return _check_outputs(args.out_dir, outputs, len(catalog["technologies"]))

    args.out_dir.mkdir(parents=True, exist_ok=True)
    for filename, content in outputs.items():
        (args.out_dir / filename).write_text(content, encoding="utf-8")
    print(f"[tech-stack GENERATED] technologies={len(catalog['technologies'])} files={len(outputs)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
