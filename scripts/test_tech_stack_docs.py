#!/usr/bin/env python3
# ---
# title: scripts/test_tech_stack_docs
# description: 'enclave-ssh-queue 기술 스택 추적 생성기·검증기(generate_tech_stack_docs.py)의 스키마·경로·움직이는 참조 차단·워크플로 커버리지 단위 테스트'
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-19'
# updated_date: '2026-12-19'
# ---
# [왜] docs/tech-stack/catalog.json과 자동 생성 문서가 소스 경로·워크플로 변경과 어긋나거나 움직이는 브랜치 링크가 유입되는 회귀를 차단한다.
# [동작] 커밋된 catalog.json 검증, 움직이는 참조 차단, 미존재 경로 차단, 미추적 워크플로 액션 감지, --check 1:1 일치 테스트를 수행한다.
# [확인] python3 -m unittest scripts/test_tech_stack_docs.py -v 실행으로 검증한다.
# [한계] 오프라인 정합성만 검증하며 외부 URL HTTP 상태 코드는 네트워크 환경에서 별도 점검한다.
"""enclave-ssh-queue 기술 스택 추적 문서 검증기 단위 테스트."""

from __future__ import annotations

import copy
import json
import sys
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import generate_tech_stack_docs as mod  # noqa: E402


class TechStackDocsTest(unittest.TestCase):
    def _load_catalog(self) -> dict:
        return json.loads(mod.DEFAULT_CATALOG.read_text(encoding="utf-8"))

    def test_committed_catalog_valid_and_synced(self) -> None:
        catalog = self._load_catalog()
        self.assertEqual(mod.validate_catalog(catalog, mod.REPO_ROOT), [])
        self.assertEqual(mod.main(["--check"]), 0)

    def test_rejects_moving_ref_and_missing_path(self) -> None:
        catalog = copy.deepcopy(self._load_catalog())
        catalog["technologies"][0]["oss_ref"] = "main"
        catalog["technologies"][0]["used_in"].append({"path": "Sources/DOES_NOT_EXIST.swift", "note": "bad"})
        errors = mod.validate_catalog(catalog, mod.REPO_ROOT)
        joined = "\n".join(errors)
        self.assertIn("움직이는 브랜치 참조 금지", joined)
        self.assertIn("존재하지 않는 코드 경로", joined)

    def test_rejects_untracked_workflow_action(self) -> None:
        catalog = copy.deepcopy(self._load_catalog())
        for tech in catalog["technologies"]:
            tech.pop("workflow_actions", None)
        errors = mod.validate_catalog(catalog, mod.REPO_ROOT)
        self.assertTrue(any("워크플로 액션 미추적" in e for e in errors))


if __name__ == "__main__":
    unittest.main()
