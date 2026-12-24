#!/usr/bin/env python3
# ---
# title: scripts/test_sync_homebrew_tap_cask
# description: scripts/sync_homebrew_tap_cask.py의 입력 검증·Cask 치환·GitHub REST/GraphQL 클라이언트·서명 커밋 생성 및 스테이징 정리 오프라인 단위 테스트
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-24'
# updated_date: '2026-12-24'
# ---
# [왜] 릴리스 워크플로의 Homebrew Tap 자동 동기화가 미서명 커밋·경로 주입·임시 스테이징 브랜치 누수 없이 규칙셋(required_signatures)을 만족하는지 오프라인으로 사전 검증한다.
# [동작] 순수 함수(입력 검증·Cask 텍스트 치환) 테스트, 인메모리 FakeGitHubApiClient 기반 서명 커밋·스테이징 정리 종단간 테스트, urlopen 모킹 기반 HTTP/GraphQL 클라이언트 계층 테스트를 실행한다.
# [확인] python3 -m unittest scripts/test_sync_homebrew_tap_cask.py -v 실행으로 검증한다.
# [한계] 실제 GitHub App 설치 토큰 발급과 원격 규칙셋 평가는 릴리스 워크플로 실행 환경에서 확인한다.
"""scripts/sync_homebrew_tap_cask.py 오프라인 단위 테스트."""

from __future__ import annotations

import base64
import io
import json
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from typing import Any
from unittest import mock

SCRIPTS_DIRECTORY = Path(__file__).resolve().parent
if str(SCRIPTS_DIRECTORY) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIRECTORY))

import sync_homebrew_tap_cask as sync_module  # noqa: E402

SAMPLE_BASE_COMMIT_SHA = "1" * 40
SAMPLE_VERIFIED_COMMIT_SHA = "2" * 40
SAMPLE_OLD_SHA256 = "a" * 64
SAMPLE_NEW_SHA256 = "b" * 64

SAMPLE_CASK_TEXT = f'''cask "enclave-ssh-queue" do
  version "0.6.0"
  sha256 "{SAMPLE_OLD_SHA256}"

  url "https://github.com/coralstay/enclave-ssh-queue/releases/download/v#{{version}}/EnclaveSSHQueue-#{{version}}-macos-arm64.zip"
  name "Enclave SSH Queue"
end
'''


class _FakeGitHubApiClient:
    """소켓 없이 GitHub REST/GraphQL 계약을 모사하는 테스트 대역 클라이언트."""

    def __init__(
        self,
        *,
        cask_content: str,
        target_branch_exists: bool = False,
        is_signature_valid: bool = True,
    ) -> None:
        self.cask_content = cask_content
        self.target_branch_exists = target_branch_exists
        self.is_signature_valid = is_signature_valid
        self.created_staging_refs: list[str] = []
        self.deleted_staging_refs: list[str] = []
        self.upserted_target_refs: list[tuple[str, str, str]] = []
        self.graphql_file_additions: list[dict[str, str]] = []

    def request_rest(
        self,
        http_method: str,
        api_path: str,
        json_payload: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        if http_method == "GET" and api_path == "/repos/coralstay/homebrew-tap/git/ref/heads/main":
            return 200, {"object": {"sha": SAMPLE_BASE_COMMIT_SHA}}
        if http_method == "GET" and api_path.startswith(
            "/repos/coralstay/homebrew-tap/contents/Casks/enclave-ssh-queue.rb"
        ):
            encoded_cask = base64.b64encode(self.cask_content.encode("utf-8")).decode("ascii")
            return 200, {"content": encoded_cask, "encoding": "base64"}
        if http_method == "GET" and api_path.startswith(
            "/repos/coralstay/homebrew-tap/git/ref/heads/chore/bump-"
        ):
            if self.target_branch_exists:
                return 200, {"object": {"sha": SAMPLE_BASE_COMMIT_SHA}}
            return 404, {"message": "Not Found"}
        if http_method == "POST" and api_path == "/repos/coralstay/homebrew-tap/git/refs" and json_payload:
            ref_name = str(json_payload.get("ref") or "")
            commit_sha = str(json_payload.get("sha") or "")
            if ref_name.startswith("refs/heads/_staging/"):
                self.created_staging_refs.append(ref_name)
            else:
                self.upserted_target_refs.append(("POST", ref_name, commit_sha))
            return 201, {"ref": ref_name, "object": {"sha": commit_sha}}
        if http_method == "PATCH" and api_path.startswith(
            "/repos/coralstay/homebrew-tap/git/refs/heads/"
        ) and json_payload:
            commit_sha = str(json_payload.get("sha") or "")
            self.upserted_target_refs.append(("PATCH", api_path, commit_sha))
            return 200, {"object": {"sha": commit_sha}}
        if http_method == "DELETE" and api_path.startswith(
            "/repos/coralstay/homebrew-tap/git/refs/heads/_staging/"
        ):
            self.deleted_staging_refs.append(api_path)
            return 204, {}
        raise AssertionError(f"예상하지 못한 REST 요청: {http_method} {api_path}")

    def request_graphql(
        self,
        query_text: str,
        variables_map: dict[str, Any],
    ) -> dict[str, Any]:
        del query_text
        mutation_input = variables_map.get("input") or {}
        additions = (mutation_input.get("fileChanges") or {}).get("additions") or []
        self.graphql_file_additions.extend(additions)
        return {
            "createCommitOnBranch": {
                "commit": {
                    "oid": SAMPLE_VERIFIED_COMMIT_SHA,
                    "url": "https://github.com/coralstay/homebrew-tap/commit/mock",
                    "signature": {"isValid": self.is_signature_valid},
                }
            }
        }


class _MockHttpResponse:
    def __init__(self, status_code: int, payload: dict[str, Any]) -> None:
        self.status = status_code
        self._raw_bytes = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._raw_bytes

    def __enter__(self) -> _MockHttpResponse:
        return self

    def __exit__(self, exc_type: Any, exc_value: Any, traceback_obj: Any) -> None:
        del exc_type, exc_value, traceback_obj


class SyncHomebrewTapCaskTest(unittest.TestCase):
    def test_render_updated_cask_content_replaces_version_and_sha256(self) -> None:
        updated_text, has_changed = sync_module.render_updated_cask_content(
            SAMPLE_CASK_TEXT,
            version="0.7.0",
            sha256_hex=SAMPLE_NEW_SHA256,
        )
        self.assertTrue(has_changed)
        self.assertIn('  version "0.7.0"', updated_text)
        self.assertIn(f'  sha256 "{SAMPLE_NEW_SHA256}"', updated_text)
        self.assertIn('name "Enclave SSH Queue"', updated_text)

    def test_render_updated_cask_content_detects_unchanged_cask(self) -> None:
        updated_text, has_changed = sync_module.render_updated_cask_content(
            SAMPLE_CASK_TEXT,
            version="0.6.0",
            sha256_hex=SAMPLE_OLD_SHA256,
        )
        self.assertFalse(has_changed)
        self.assertEqual(updated_text, SAMPLE_CASK_TEXT)

    def test_render_updated_cask_content_fails_when_stanza_missing(self) -> None:
        with self.assertRaises(ValueError):
            sync_module.render_updated_cask_content(
                'cask "enclave-ssh-queue" do\nend\n',
                version="0.7.0",
                sha256_hex=SAMPLE_NEW_SHA256,
            )

    def test_validate_sync_request_rejects_unsafe_inputs(self) -> None:
        with self.assertRaises(ValueError):
            sync_module.validate_sync_request(
                repository_name="coralstay/homebrew-tap",
                base_branch="main",
                target_branch="main",
                cask_path="Casks/enclave-ssh-queue.rb",
                version="0.7.0",
                sha256_hex=SAMPLE_NEW_SHA256,
                staging_suffix="123",
            )
        with self.assertRaises(ValueError):
            sync_module.validate_sync_request(
                repository_name="coralstay/homebrew-tap",
                base_branch="main",
                target_branch="chore/bump-enclave-ssh-queue-0.7.0",
                cask_path="../secrets.txt",
                version="0.7.0",
                sha256_hex=SAMPLE_NEW_SHA256,
                staging_suffix="123",
            )
        with self.assertRaises(ValueError):
            sync_module.validate_sync_request(
                repository_name="coralstay/homebrew-tap",
                base_branch="main",
                target_branch="",
                cask_path="Casks/enclave-ssh-queue.rb",
                version="0.7.0",
                sha256_hex="not-a-sha256",
                staging_suffix="123",
            )

    def test_github_api_client_enforces_https_and_handles_rest_and_graphql_errors(self) -> None:
        with self.assertRaises(ValueError):
            sync_module.GitHubApiClient(
                access_token="token",
                api_url="http://api.github.com",
            )

        api_client = sync_module.GitHubApiClient(access_token="mock-token")
        with mock.patch("urllib.request.urlopen") as mocked_urlopen:
            mocked_urlopen.side_effect = urllib.error.HTTPError(
                url="https://api.github.com/repos/coralstay/homebrew-tap/git/ref/heads/missing",
                code=404,
                msg="Not Found",
                hdrs=None,
                fp=io.BytesIO(b'{"message":"Not Found"}'),
            )
            status_code, response_body = api_client.request_rest(
                "GET",
                "/repos/coralstay/homebrew-tap/git/ref/heads/missing",
            )
            self.assertEqual(status_code, 404)
            self.assertIn("Not Found", response_body["message"])

        with mock.patch("urllib.request.urlopen") as mocked_urlopen:
            mocked_urlopen.return_value = _MockHttpResponse(
                200,
                {"errors": [{"message": "branch protected"}]},
            )
            with self.assertRaises(RuntimeError):
                api_client.request_graphql("mutation {}", {})

    def test_sync_creates_verified_commit_and_cleans_staging_branch(self) -> None:
        fake_client = _FakeGitHubApiClient(
            cask_content=SAMPLE_CASK_TEXT,
            target_branch_exists=False,
            is_signature_valid=True,
        )
        sync_request = sync_module.validate_sync_request(
            repository_name="coralstay/homebrew-tap",
            base_branch="main",
            target_branch="",
            cask_path="Casks/enclave-ssh-queue.rb",
            version="0.7.0",
            sha256_hex=SAMPLE_NEW_SHA256,
            staging_suffix="run42",
        )
        sync_result = sync_module.sync_cask_with_verified_commit(
            api_client=fake_client,  # type: ignore[arg-type]
            sync_request=sync_request,
        )
        self.assertTrue(sync_result.has_changed)
        self.assertTrue(sync_result.commit_created)
        self.assertTrue(sync_result.is_verified)
        self.assertEqual(sync_result.commit_sha, SAMPLE_VERIFIED_COMMIT_SHA)
        self.assertEqual(sync_result.target_branch, "chore/bump-enclave-ssh-queue-0.7.0")
        self.assertEqual(len(fake_client.created_staging_refs), 1)
        self.assertEqual(len(fake_client.deleted_staging_refs), 1)
        self.assertEqual(
            fake_client.upserted_target_refs,
            [
                (
                    "POST",
                    "refs/heads/chore/bump-enclave-ssh-queue-0.7.0",
                    SAMPLE_VERIFIED_COMMIT_SHA,
                )
            ],
        )
        decoded_addition = base64.b64decode(
            fake_client.graphql_file_additions[0]["contents"]
        ).decode("utf-8")
        self.assertIn('version "0.7.0"', decoded_addition)
        self.assertIn(f'sha256 "{SAMPLE_NEW_SHA256}"', decoded_addition)

        with tempfile.TemporaryDirectory() as temporary_directory:
            output_file = Path(temporary_directory) / "github_output.txt"
            sync_module.write_github_step_outputs(output_file, sync_result)
            written_lines = output_file.read_text(encoding="utf-8").splitlines()
            self.assertIn("changed=true", written_lines)
            self.assertIn("commit_created=true", written_lines)
            self.assertIn(f"commit_sha={SAMPLE_VERIFIED_COMMIT_SHA}", written_lines)
            self.assertIn("commit_verified=true", written_lines)
            self.assertIn("target_branch=chore/bump-enclave-ssh-queue-0.7.0", written_lines)

    def test_sync_patches_existing_target_branch_in_place(self) -> None:
        fake_client = _FakeGitHubApiClient(
            cask_content=SAMPLE_CASK_TEXT,
            target_branch_exists=True,
            is_signature_valid=True,
        )
        sync_request = sync_module.validate_sync_request(
            repository_name="coralstay/homebrew-tap",
            base_branch="main",
            target_branch="",
            cask_path="Casks/enclave-ssh-queue.rb",
            version="0.7.0",
            sha256_hex=SAMPLE_NEW_SHA256,
            staging_suffix="run43",
        )
        sync_result = sync_module.sync_cask_with_verified_commit(
            api_client=fake_client,  # type: ignore[arg-type]
            sync_request=sync_request,
        )
        self.assertTrue(sync_result.commit_created)
        self.assertEqual(fake_client.upserted_target_refs[0][0], "PATCH")
        self.assertEqual(len(fake_client.deleted_staging_refs), 1)

    def test_sync_skips_write_requests_when_already_up_to_date(self) -> None:
        fake_client = _FakeGitHubApiClient(cask_content=SAMPLE_CASK_TEXT)
        sync_request = sync_module.validate_sync_request(
            repository_name="coralstay/homebrew-tap",
            base_branch="main",
            target_branch="",
            cask_path="Casks/enclave-ssh-queue.rb",
            version="0.6.0",
            sha256_hex=SAMPLE_OLD_SHA256,
            staging_suffix="run44",
        )
        sync_result = sync_module.sync_cask_with_verified_commit(
            api_client=fake_client,  # type: ignore[arg-type]
            sync_request=sync_request,
        )
        self.assertFalse(sync_result.has_changed)
        self.assertFalse(sync_result.commit_created)
        self.assertEqual(fake_client.created_staging_refs, [])
        self.assertEqual(fake_client.upserted_target_refs, [])

    def test_sync_rejects_unverified_commit_and_cleans_staging_branch(self) -> None:
        fake_client = _FakeGitHubApiClient(
            cask_content=SAMPLE_CASK_TEXT,
            target_branch_exists=False,
            is_signature_valid=False,
        )
        sync_request = sync_module.validate_sync_request(
            repository_name="coralstay/homebrew-tap",
            base_branch="main",
            target_branch="",
            cask_path="Casks/enclave-ssh-queue.rb",
            version="0.7.0",
            sha256_hex=SAMPLE_NEW_SHA256,
            staging_suffix="run45",
        )
        with self.assertRaises(RuntimeError):
            sync_module.sync_cask_with_verified_commit(
                api_client=fake_client,  # type: ignore[arg-type]
                sync_request=sync_request,
                require_verified_signature=True,
            )
        self.assertEqual(len(fake_client.created_staging_refs), 1)
        self.assertEqual(len(fake_client.deleted_staging_refs), 1)
        self.assertEqual(fake_client.upserted_target_refs, [])


if __name__ == "__main__":
    unittest.main()
