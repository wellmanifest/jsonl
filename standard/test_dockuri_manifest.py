# SPDX-License-Identifier: Apache-2.0
"""Conformance and live read-only invocation tests for standard/dockuri.json."""

from __future__ import annotations

import importlib
import inspect
import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STD_DIR = ROOT / "standard"
MANIFEST_PATH = STD_DIR / "dockuri.json"
SECRET_PATTERN = re.compile(
    r"(?:"
    + "gh"
    + r"p_|"
    + "github_"
    + r"pat_|"
    + "sk"
    + r"-[A-Za-z0-9_-]{12,}|"
    + "AK"
    + r"IA[0-9A-Z]{16}|"
    + "PRIV"
    + r"ATE KEY|"
    + r"bearer\s+[A-Za-z0-9._-]{16,})",
    re.IGNORECASE,
)


def _load_strict(path: Path) -> dict:
    def unique_object(pairs: list[tuple[str, object]]) -> dict:
        result: dict = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)


class JsonlDockuriManifestTests(unittest.TestCase):
    def test_manifest_is_closed_read_only_and_secret_free(self) -> None:
        raw_text = MANIFEST_PATH.read_text(encoding="utf-8")
        self.assertIsNone(SECRET_PATTERN.search(raw_text))

        manifest = _load_strict(MANIFEST_PATH)
        self.assertEqual(manifest["schema"], "wellmanifest.dockuri/manifest/v1")
        self.assertEqual(manifest["app"], "wellmanifest-jsonl")
        self.assertEqual(manifest["repository"], "https://github.com/wellmanifest/jsonl")
        self.assertEqual(manifest["authority"], "catalog_only_no_execution_grant")
        self.assertIs(manifest["grants_execution_authority"], False)

        ops = manifest["operations"]
        self.assertEqual(len(ops), 4)
        self.assertEqual(len({op["id"] for op in ops}), 4)
        self.assertEqual(len({op["uri"] for op in ops}), 4)

        for op in ops:
            self.assertTrue(op["uri"].startswith("proc://wellmanifest-jsonl/"))
            self.assertTrue(op["uri"].endswith("/v1"))
            self.assertTrue(op["effects"])
            self.assertTrue(set(op["effects"]).issubset({"pure", "read"}))
            self.assertEqual(op["inputSchema"]["type"], "object")
            self.assertIs(op["inputSchema"]["additionalProperties"], False)

    def test_all_four_runtime_refs_resolve_match_signatures_and_invoke(self) -> None:
        if str(STD_DIR) not in sys.path:
            sys.path.insert(0, str(STD_DIR))
        manifest = _load_strict(MANIFEST_PATH)
        resolved: dict[str, object] = {}
        for op in manifest["operations"]:
            rel_path, symbol = op["runtimeRef"].split(":", 1)
            self.assertTrue(rel_path.startswith("standard/"), rel_path)
            mod_name = rel_path.removeprefix("standard/").removesuffix(".py")
            module = importlib.import_module(mod_name)
            target = getattr(module, symbol, None)
            self.assertTrue(callable(target), f"{op['runtimeRef']} is not callable")
            params = set(inspect.signature(target).parameters)
            self.assertTrue(set(op["inputSchema"]["required"]).issubset(params))
            self.assertTrue(set(op["inputSchema"]["properties"]).issubset(params))
            resolved[op["id"]] = target

        import jsonl_check

        self.assertIsNone(resolved["jsonl_self_test"]())
        candidate = {
            "schema": "wellmanifest.jsonl/candidate/v1",
            "recordType": "status.transition",
            "sequence": 1,
            "dsl": {
                "manifestId": "wellmanifest.status",
                "schemaRef": "schema://status",
                "grammarRef": "grammar://status",
            },
            "correlationId": "cycle:test-001",
            "payload": {"ok": True},
        }
        self.assertIsNone(resolved["jsonl_validate_candidate"](candidate, 1))
        sealed = resolved["jsonl_seal"]([candidate], "agent:validator", "2026-12-29T12:00:00Z")
        self.assertEqual(len(sealed), 1)
        self.assertIsNone(resolved["jsonl_validate_record"](sealed[0], 1, jsonl_check.ZERO_HASH))

    def test_jsonl_seal_output_schema_is_closed_and_matches_live_output(self) -> None:
        if str(STD_DIR) not in sys.path:
            sys.path.insert(0, str(STD_DIR))
        import jsonl_check

        manifest = _load_strict(MANIFEST_PATH)
        seal_op = next(op for op in manifest["operations"] if op["id"] == "jsonl_seal")
        schema = seal_op["outputSchema"]
        self.assertEqual(schema["type"], "array")

        item_schema = schema["items"]
        self.assertEqual(item_schema["type"], "object")
        self.assertIs(item_schema["additionalProperties"], False)
        self.assertEqual(set(item_schema["required"]), jsonl_check.RECORD_KEYS)
        self.assertEqual(set(item_schema["properties"]), jsonl_check.RECORD_KEYS)

        dsl_schema = item_schema["properties"]["dsl"]
        self.assertEqual(dsl_schema["type"], "object")
        self.assertIs(dsl_schema["additionalProperties"], False)
        self.assertEqual(set(dsl_schema["required"]), jsonl_check.DSL_KEYS)
        self.assertEqual(set(dsl_schema["properties"]), jsonl_check.DSL_KEYS)

        candidate = {
            "schema": "wellmanifest.jsonl/candidate/v1",
            "recordType": "status.transition",
            "sequence": 1,
            "dsl": {
                "manifestId": "wellmanifest.status",
                "schemaRef": "schema://status",
                "grammarRef": "grammar://status",
            },
            "correlationId": "cycle:test-002",
            "payload": {"ok": True},
        }
        sealed = jsonl_check.seal([candidate], "agent:validator", "2026-12-29T12:00:00Z")
        self.assertEqual(len(sealed), 1)
        rec = sealed[0]
        props = item_schema["properties"]

        self.assertEqual(set(rec.keys()), set(item_schema["required"]))
        self.assertEqual(set(rec["dsl"].keys()), set(dsl_schema["required"]))
        self.assertEqual(rec["schema"], props["schema"]["const"])
        self.assertIsNone(rec["receiptRef"])
        for field in ("recordId", "producer", "inputHash", "previousHash", "recordHash"):
            self.assertRegex(rec[field], props[field]["pattern"])

        tampered = dict(rec)
        tampered["unexpectedField"] = True
        self.assertNotEqual(set(tampered.keys()), set(item_schema["required"]))
        with self.assertRaises(jsonl_check.JsonlError) as ctx:
            jsonl_check.validate_record(tampered, 1, jsonl_check.ZERO_HASH)
        self.assertEqual(ctx.exception.code, "JSONL-RECORD-FIELDS")


if __name__ == "__main__":
    unittest.main()
