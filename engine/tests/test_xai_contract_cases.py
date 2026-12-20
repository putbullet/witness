"""Shared synthetic XAI wire cases, independent of a trained model or explainer."""

import copy
import json
from pathlib import Path
import unittest

from jsonschema import Draft7Validator, FormatChecker


ROOT = Path(__file__).resolve().parents[2] / "docs" / "api" / "xai" / "v1"


class XaiContractCasesTests(unittest.TestCase):
    def test_shared_cases_match_engine_schema(self):
        schema = json.loads((ROOT / "schemas.json").read_text(encoding="utf-8"))
        Draft7Validator.check_schema(schema)
        cases = json.loads((ROOT / "contract-test-cases.json").read_text(encoding="utf-8"))["cases"]
        self.assertGreaterEqual(len(cases), 20)

        for case in cases:
            with self.subTest(case=case["name"]):
                sample = copy.deepcopy(json.loads((ROOT / "fixtures" / case["fixture"]).read_text(encoding="utf-8")))
                if "path" in case:
                    parent = sample
                    for key in case["path"][:-1]:
                        parent = parent[key]
                    key = case["path"][-1]
                    if case.get("remove"):
                        del parent[key]
                    else:
                        parent[key] = case["value"]
                validator = Draft7Validator(
                    {**schema, "$ref": f"#/definitions/{case['schema']}"},
                    format_checker=FormatChecker(),
                )
                self.assertEqual(validator.is_valid(sample), case["valid"])


if __name__ == "__main__":
    unittest.main()
