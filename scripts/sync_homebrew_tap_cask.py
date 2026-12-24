#!/usr/bin/env python3
# ---
# title: scripts/sync_homebrew_tap_cask
# description: GitHub App 설치 토큰과 GraphQL createCommitOnBranch로 coralstay/homebrew-tap Cask 서명 검증(Verified) 브랜치 커밋을 원자적으로 생성하는 도구
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-24'
# updated_date: '2026-12-24'
# ---
# [왜] coralstay/homebrew-tap 기본 브랜치(main)에 coralstay-main-standard 규칙셋(pull_request, required_signatures, audit-casks, 우회 0명)이 적용되어 직접 푸시와 미서명 커밋이 차단된다.
#   GitHub App 설치 토큰으로 GraphQL createCommitOnBranch를 호출하면 GitHub 서버 서명(Verified) 커밋을 생성해 규칙셋 우회 없이 자동 풀 리퀘스트와 자동 병합을 연결할 수 있다.
# [동작] 대상 저장소 기본 브랜치의 Cask 파일을 조회해 version·sha256을 갱신한 뒤, 임시 스테이징 브랜치 생성 -> createCommitOnBranch 서명 커밋 생성 -> 대상 브랜치 원자적 생성/갱신 -> 임시 스테이징 브랜치 삭제 순으로 수행한다.
# [확인] python3 -m unittest scripts/test_sync_homebrew_tap_cask.py -v 단위·모의 HTTP/GraphQL 서버 테스트와 source-header lint로 검증한다.
# [한계] Casks/enclave-ssh-queue.rb의 단일 텍스트 파일 갱신에 특화되어 있으며, 실제 GitHub App 설치 토큰 권한은 릴리스 워크플로 실행 환경에서 검증된다.
"""coralstay/homebrew-tap Cask 서명 검증(Verified) 브랜치 커밋 생성기."""

from __future__ import annotations

import argparse
import base64
import dataclasses
import json
import os
import re
import secrets
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

REPOSITORY_NAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
BRANCH_NAME_PATTERN = re.compile(r"^[A-Za-z0-9._/-]+$")
SEMANTIC_VERSION_PATTERN = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$")
SHA256_HEX_PATTERN = re.compile(r"^[0-9a-f]{64}$")
SHA40_HEX_PATTERN = re.compile(r"^[0-9a-f]{40}$")
CASK_VERSION_PATTERN = re.compile(r'^(\s*version\s+)"[^"]+"', flags=re.MULTILINE)
CASK_SHA256_PATTERN = re.compile(r'^(\s*sha256\s+)"[^"]+"', flags=re.MULTILINE)

DEFAULT_GITHUB_API_URL = "https://api.github.com"
DEFAULT_GITHUB_GRAPHQL_URL = "https://api.github.com/graphql"
DEFAULT_TAP_REPOSITORY = "coralstay/homebrew-tap"
DEFAULT_BASE_BRANCH = "main"
DEFAULT_CASK_PATH = "Casks/enclave-ssh-queue.rb"
HTTP_TIMEOUT_SECONDS = 30

CREATE_COMMIT_ON_BRANCH_MUTATION = """
mutation CreateVerifiedHomebrewCaskCommit($input: CreateCommitOnBranchInput!) {
  createCommitOnBranch(input: $input) {
    commit {
      oid
      url
      signature {
        isValid
      }
    }
  }
}
"""


@dataclasses.dataclass(frozen=True)
class HomebrewTapSyncRequest:
    """검증을 통과한 Homebrew Tap Cask 동기화 요청 값."""

    repository_name: str
    base_branch: str
    target_branch: str
    cask_path: str
    version: str
    sha256_hex: str
    commit_headline: str
    staging_suffix: str


@dataclasses.dataclass(frozen=True)
class SyncCommitResult:
    """동기화 실행 및 서명 커밋 생성 결과."""

    has_changed: bool
    commit_created: bool
    commit_sha: str
    is_verified: bool
    base_commit_sha: str
    target_branch: str


def validate_endpoint_url(endpoint_url: str, *, allow_localhost_http: bool = False) -> str:
    """GitHub API URL이 HTTPS(테스트 시 localhost HTTP 한정)인지 검증한다."""
    parsed_url = urllib.parse.urlparse(endpoint_url)
    if parsed_url.scheme == "https" and parsed_url.netloc:
        return endpoint_url.rstrip("/")
    if (
        allow_localhost_http
        and parsed_url.scheme == "http"
        and parsed_url.hostname in {"127.0.0.1", "localhost"}
    ):
        return endpoint_url.rstrip("/")
    error_message = f"허용되지 않는 GitHub API URL입니다: {endpoint_url}"
    raise ValueError(error_message)


def validate_relative_file_path(relative_path: str) -> str:
    """저장소 내부 상대 경로 외 경로 순회나 절대 경로를 차단한다."""
    normalized_path = relative_path.strip().replace("\\", "/")
    path_segments = normalized_path.split("/")
    if (
        not normalized_path
        or normalized_path.startswith("/")
        or any(segment in {"", ".", ".."} for segment in path_segments)
    ):
        error_message = f"안전하지 않은 Cask 경로입니다: {relative_path!r}"
        raise ValueError(error_message)
    return normalized_path


def validate_branch_name(branch_name: str, field_label: str) -> str:
    """브랜치 이름 형식과 금지 패턴을 검증한다."""
    cleaned_branch = branch_name.strip()
    if (
        not BRANCH_NAME_PATTERN.match(cleaned_branch)
        or cleaned_branch.startswith("/")
        or cleaned_branch.endswith("/")
        or ".." in cleaned_branch
        or "//" in cleaned_branch
    ):
        error_message = f"유효하지 않은 {field_label} 브랜치 이름입니다: {branch_name!r}"
        raise ValueError(error_message)
    return cleaned_branch


def validate_sync_request(
    *,
    repository_name: str,
    base_branch: str,
    target_branch: str,
    cask_path: str,
    version: str,
    sha256_hex: str,
    staging_suffix: str,
) -> HomebrewTapSyncRequest:
    """모든 CLI·워크플로 입력을 Fail-Closed로 검증해 불변 요청 객체로 반환한다."""
    cleaned_repository = repository_name.strip()
    if not REPOSITORY_NAME_PATTERN.match(cleaned_repository):
        error_message = f"유효하지 않은 저장소 형식입니다(owner/name 필요): {repository_name!r}"
        raise ValueError(error_message)

    cleaned_base_branch = validate_branch_name(base_branch, "기본")
    cleaned_version = version.strip()
    if not SEMANTIC_VERSION_PATTERN.match(cleaned_version):
        error_message = f"유효하지 않은 시맨틱 버전 형식입니다: {version!r}"
        raise ValueError(error_message)

    cleaned_sha256 = sha256_hex.strip().lower()
    if not SHA256_HEX_PATTERN.match(cleaned_sha256):
        error_message = f"유효하지 않은 SHA-256 64자리 16진수 문자열입니다: {sha256_hex!r}"
        raise ValueError(error_message)

    resolved_target_branch = target_branch.strip() or f"chore/bump-enclave-ssh-queue-{cleaned_version}"
    cleaned_target_branch = validate_branch_name(resolved_target_branch, "대상")
    if cleaned_target_branch == cleaned_base_branch:
        error_message = "대상 풀 리퀘스트 브랜치는 기본 브랜치와 같을 수 없습니다."
        raise ValueError(error_message)

    cleaned_cask_path = validate_relative_file_path(cask_path)
    commit_headline = f"chore(cask): bump enclave-ssh-queue to v{cleaned_version}"
    return HomebrewTapSyncRequest(
        repository_name=cleaned_repository,
        base_branch=cleaned_base_branch,
        target_branch=cleaned_target_branch,
        cask_path=cleaned_cask_path,
        version=cleaned_version,
        sha256_hex=cleaned_sha256,
        commit_headline=commit_headline,
        staging_suffix=staging_suffix.strip(),
    )


def render_updated_cask_content(
    original_content: str,
    *,
    version: str,
    sha256_hex: str,
) -> tuple[str, bool]:
    """Cask 정의의 version과 sha256 항목을 치환하고 변경 여부를 반환한다."""
    updated_after_version, version_count = CASK_VERSION_PATTERN.subn(
        rf'\1"{version}"',
        original_content,
        count=1,
    )
    if version_count != 1:
        raise ValueError("Cask 파일에서 version 선언을 찾지 못했습니다.")

    updated_content, sha256_count = CASK_SHA256_PATTERN.subn(
        rf'\1"{sha256_hex}"',
        updated_after_version,
        count=1,
    )
    if sha256_count != 1:
        raise ValueError("Cask 파일에서 sha256 선언을 찾지 못했습니다.")

    has_changed = updated_content != original_content
    return updated_content, has_changed


def build_staging_branch_name(target_branch: str, staging_suffix: str) -> str:
    """임시 스테이징 브랜치 이름을 충돌 없이 생성한다."""
    sanitized_branch = re.sub(r"[^A-Za-z0-9._-]+", "-", target_branch).strip("-")
    sanitized_suffix = re.sub(r"[^A-Za-z0-9_-]+", "", staging_suffix) or secrets.token_hex(4)
    return f"_staging/{sanitized_branch}-{sanitized_suffix}"


class GitHubApiClient:
    """표준 라이브러리 urllib 기반 최소 GitHub REST/GraphQL 클라이언트."""

    def __init__(
        self,
        *,
        access_token: str,
        api_url: str = DEFAULT_GITHUB_API_URL,
        graphql_url: str = DEFAULT_GITHUB_GRAPHQL_URL,
        allow_localhost_http: bool = False,
    ) -> None:
        if not access_token:
            raise ValueError("GitHub API 인증 토큰(GH_TOKEN 또는 GITHUB_TOKEN)이 비어 있습니다.")
        self._access_token = access_token
        self._api_url = validate_endpoint_url(api_url, allow_localhost_http=allow_localhost_http)
        self._graphql_url = validate_endpoint_url(
            graphql_url,
            allow_localhost_http=allow_localhost_http,
        )

    def _build_headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._access_token}",
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
            "User-Agent": "enclave-ssh-queue-homebrew-tap-sync/1.0",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    def request_rest(
        self,
        http_method: str,
        api_path: str,
        json_payload: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """GitHub REST API 요청을 수행하고 상태 코드와 JSON 본문을 반환한다."""
        request_url = f"{self._api_url}{api_path}"
        request_bytes = json.dumps(json_payload).encode("utf-8") if json_payload is not None else None
        http_request = urllib.request.Request(
            request_url,
            data=request_bytes,
            headers=self._build_headers(),
            method=http_method,
        )
        try:
            with urllib.request.urlopen(http_request, timeout=HTTP_TIMEOUT_SECONDS) as http_response:
                response_text = http_response.read().decode("utf-8")
                parsed_body = json.loads(response_text) if response_text.strip() else {}
                return int(http_response.status), parsed_body
        except urllib.error.HTTPError as http_error:
            error_body = http_error.read().decode("utf-8", errors="replace")
            if http_error.code == 404 and http_method in {"GET", "DELETE"}:
                return 404, {"message": error_body}
            error_message = (
                f"GitHub REST {http_method} {api_path} 실패 "
                f"(HTTP {http_error.code}): {error_body}"
            )
            raise RuntimeError(error_message) from http_error

    def request_graphql(
        self,
        query_text: str,
        variables_map: dict[str, Any],
    ) -> dict[str, Any]:
        """GitHub GraphQL 요청을 수행하고 data 필드를 반환한다."""
        request_bytes = json.dumps({"query": query_text, "variables": variables_map}).encode("utf-8")
        http_request = urllib.request.Request(
            self._graphql_url,
            data=request_bytes,
            headers=self._build_headers(),
            method="POST",
        )
        try:
            with urllib.request.urlopen(http_request, timeout=HTTP_TIMEOUT_SECONDS) as http_response:
                parsed_response = json.loads(http_response.read().decode("utf-8"))
        except urllib.error.HTTPError as http_error:
            error_body = http_error.read().decode("utf-8", errors="replace")
            error_message = f"GitHub GraphQL 요청 실패 (HTTP {http_error.code}): {error_body}"
            raise RuntimeError(error_message) from http_error

        if parsed_response.get("errors"):
            serialized_errors = json.dumps(parsed_response["errors"], ensure_ascii=False)
            error_message = f"GitHub GraphQL 오류: {serialized_errors}"
            raise RuntimeError(error_message)
        return dict(parsed_response.get("data") or {})


def _fetch_branch_head_sha(
    api_client: GitHubApiClient,
    repository_name: str,
    branch_name: str,
) -> str:
    encoded_branch = urllib.parse.quote(branch_name, safe="/")
    status_code, response_body = api_client.request_rest(
        "GET",
        f"/repos/{repository_name}/git/ref/heads/{encoded_branch}",
    )
    if status_code == 404:
        error_message = f"기본 브랜치를 찾을 수 없습니다: {repository_name}@{branch_name}"
        raise RuntimeError(error_message)
    commit_sha = str(((response_body.get("object") or {}).get("sha")) or "")
    if not SHA40_HEX_PATTERN.match(commit_sha):
        error_message = f"유효한 브랜치 HEAD SHA를 받지 못했습니다: {response_body!r}"
        raise RuntimeError(error_message)
    return commit_sha


def _fetch_file_content_at_ref(
    api_client: GitHubApiClient,
    repository_name: str,
    file_path: str,
    commit_sha: str,
) -> str:
    encoded_file_path = urllib.parse.quote(file_path, safe="/")
    status_code, response_body = api_client.request_rest(
        "GET",
        f"/repos/{repository_name}/contents/{encoded_file_path}?ref={commit_sha}",
    )
    if status_code == 404:
        error_message = f"Cask 파일을 찾을 수 없습니다: {repository_name}/{file_path}@{commit_sha}"
        raise RuntimeError(error_message)
    encoded_content = str(response_body.get("content") or "")
    if not encoded_content:
        error_message = f"Cask 파일 본문이 비어 있습니다: {repository_name}/{file_path}"
        raise RuntimeError(error_message)
    return base64.b64decode(encoded_content).decode("utf-8")


def _upsert_branch_ref(
    api_client: GitHubApiClient,
    repository_name: str,
    branch_name: str,
    commit_sha: str,
) -> None:
    encoded_branch = urllib.parse.quote(branch_name, safe="/")
    status_code, _ = api_client.request_rest(
        "GET",
        f"/repos/{repository_name}/git/ref/heads/{encoded_branch}",
    )
    if status_code == 404:
        api_client.request_rest(
            "POST",
            f"/repos/{repository_name}/git/refs",
            {"ref": f"refs/heads/{branch_name}", "sha": commit_sha},
        )
    else:
        api_client.request_rest(
            "PATCH",
            f"/repos/{repository_name}/git/refs/heads/{encoded_branch}",
            {"sha": commit_sha, "force": True},
        )


def sync_cask_with_verified_commit(
    *,
    api_client: GitHubApiClient,
    sync_request: HomebrewTapSyncRequest,
    require_verified_signature: bool = True,
    is_dry_run: bool = False,
) -> SyncCommitResult:
    """기본 브랜치 Cask를 조회해 서명 검증(Verified) 커밋을 대상 브랜치에 원자적으로 반영한다."""
    base_commit_sha = _fetch_branch_head_sha(
        api_client,
        sync_request.repository_name,
        sync_request.base_branch,
    )
    original_content = _fetch_file_content_at_ref(
        api_client,
        sync_request.repository_name,
        sync_request.cask_path,
        base_commit_sha,
    )
    updated_content, has_changed = render_updated_cask_content(
        original_content,
        version=sync_request.version,
        sha256_hex=sync_request.sha256_hex,
    )
    if not has_changed or is_dry_run:
        return SyncCommitResult(
            has_changed=has_changed,
            commit_created=False,
            commit_sha="",
            is_verified=False,
            base_commit_sha=base_commit_sha,
            target_branch=sync_request.target_branch,
        )

    staging_branch = build_staging_branch_name(
        sync_request.target_branch,
        sync_request.staging_suffix,
    )
    encoded_staging_branch = urllib.parse.quote(staging_branch, safe="/")
    encoded_cask_content = base64.b64encode(updated_content.encode("utf-8")).decode("ascii")

    api_client.request_rest(
        "POST",
        f"/repos/{sync_request.repository_name}/git/refs",
        {"ref": f"refs/heads/{staging_branch}", "sha": base_commit_sha},
    )
    try:
        graphql_data = api_client.request_graphql(
            CREATE_COMMIT_ON_BRANCH_MUTATION,
            {
                "input": {
                    "branch": {
                        "repositoryNameWithOwner": sync_request.repository_name,
                        "branchName": staging_branch,
                    },
                    "message": {"headline": sync_request.commit_headline},
                    "fileChanges": {
                        "additions": [
                            {
                                "path": sync_request.cask_path,
                                "contents": encoded_cask_content,
                            }
                        ]
                    },
                    "expectedHeadOid": base_commit_sha,
                }
            },
        )
        commit_info = (graphql_data.get("createCommitOnBranch") or {}).get("commit") or {}
        commit_sha = str(commit_info.get("oid") or "")
        if not SHA40_HEX_PATTERN.match(commit_sha):
            error_message = f"유효한 커밋 SHA를 받지 못했습니다: {commit_info!r}"
            raise RuntimeError(error_message)

        is_verified = bool((commit_info.get("signature") or {}).get("isValid"))
        if require_verified_signature and not is_verified:
            raise RuntimeError(
                "생성된 커밋이 GitHub 서버 서명(Verified) 상태가 아닙니다. "
                "GitHub App 설치 토큰으로 실행했는지 확인하십시오."
            )

        _upsert_branch_ref(
            api_client,
            sync_request.repository_name,
            sync_request.target_branch,
            commit_sha,
        )
        return SyncCommitResult(
            has_changed=True,
            commit_created=True,
            commit_sha=commit_sha,
            is_verified=is_verified,
            base_commit_sha=base_commit_sha,
            target_branch=sync_request.target_branch,
        )
    finally:
        api_client.request_rest(
            "DELETE",
            f"/repos/{sync_request.repository_name}/git/refs/heads/{encoded_staging_branch}",
        )


def write_github_step_outputs(output_path: Path | None, sync_result: SyncCommitResult) -> None:
    """GitHub Actions GITHUB_OUTPUT 파일에 실행 결과를 기록한다."""
    if output_path is None:
        return
    with output_path.open("a", encoding="utf-8") as output_handle:
        output_handle.write(f"changed={'true' if sync_result.has_changed else 'false'}\n")
        output_handle.write(
            f"commit_created={'true' if sync_result.commit_created else 'false'}\n"
        )
        output_handle.write(f"commit_sha={sync_result.commit_sha}\n")
        output_handle.write(f"commit_verified={'true' if sync_result.is_verified else 'false'}\n")
        output_handle.write(f"target_branch={sync_result.target_branch}\n")


def parse_cli_arguments(argument_list: list[str] | None) -> argparse.Namespace:
    """명령줄 인자를 파싱한다."""
    argument_parser = argparse.ArgumentParser(
        description="coralstay/homebrew-tap Cask 서명 검증(Verified) 커밋 브랜치 생성기"
    )
    argument_parser.add_argument(
        "--repository",
        default=DEFAULT_TAP_REPOSITORY,
        help="대상 Homebrew Tap 저장소(owner/name)",
    )
    argument_parser.add_argument(
        "--base-branch",
        default=DEFAULT_BASE_BRANCH,
        help="대상 저장소 기본 브랜치 이름",
    )
    argument_parser.add_argument(
        "--target-branch",
        default="",
        help="풀 리퀘스트용 대상 브랜치 이름(비우면 버전 기반 자동 생성)",
    )
    argument_parser.add_argument(
        "--cask-path",
        default=DEFAULT_CASK_PATH,
        help="갱신할 Cask 파일의 저장소 내부 상대 경로",
    )
    argument_parser.add_argument("--version", required=True, help="반영할 시맨틱 버전(예: 0.6.0)")
    argument_parser.add_argument("--sha256", required=True, help="배포 아카이브의 64자리 SHA-256")
    argument_parser.add_argument(
        "--staging-suffix",
        default=os.environ.get("GITHUB_RUN_ID", ""),
        help="임시 스테이징 브랜치 접미사",
    )
    argument_parser.add_argument(
        "--github-output",
        default="",
        help="GitHub Actions GITHUB_OUTPUT 파일 경로",
    )
    argument_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="쓰기 API 호출 없이 변경 여부만 확인",
    )
    return argument_parser.parse_args(argument_list)


def main(argument_list: list[str] | None = None) -> int:
    """CLI 진입점."""
    parsed_arguments = parse_cli_arguments(argument_list)
    sync_request = validate_sync_request(
        repository_name=parsed_arguments.repository,
        base_branch=parsed_arguments.base_branch,
        target_branch=parsed_arguments.target_branch,
        cask_path=parsed_arguments.cask_path,
        version=parsed_arguments.version,
        sha256_hex=parsed_arguments.sha256,
        staging_suffix=parsed_arguments.staging_suffix,
    )
    access_token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    api_url = os.environ.get("GITHUB_API_URL", DEFAULT_GITHUB_API_URL)
    graphql_url = os.environ.get("GITHUB_GRAPHQL_URL", DEFAULT_GITHUB_GRAPHQL_URL)
    api_client = GitHubApiClient(
        access_token=access_token,
        api_url=api_url,
        graphql_url=graphql_url,
    )

    sync_result = sync_cask_with_verified_commit(
        api_client=api_client,
        sync_request=sync_request,
        require_verified_signature=True,
        is_dry_run=bool(parsed_arguments.dry_run),
    )
    output_path = Path(parsed_arguments.github_output) if parsed_arguments.github_output else None
    write_github_step_outputs(output_path, sync_result)

    if not sync_result.has_changed:
        print(
            f"[homebrew-tap-sync] 이미 최신 상태입니다: "
            f"{sync_request.repository_name}/{sync_request.cask_path} version={sync_request.version}"
        )
    elif parsed_arguments.dry_run:
        print(
            json.dumps(
                {
                    "repository": sync_request.repository_name,
                    "base_commit_sha": sync_result.base_commit_sha,
                    "target_branch": sync_result.target_branch,
                    "cask_path": sync_request.cask_path,
                    "version": sync_request.version,
                    "sha256": sync_request.sha256_hex,
                    "changed": True,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        print(
            f"[homebrew-tap-sync] 서명 커밋 반영 완료: "
            f"branch={sync_result.target_branch} sha={sync_result.commit_sha[:12]} "
            f"verified={sync_result.is_verified}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
