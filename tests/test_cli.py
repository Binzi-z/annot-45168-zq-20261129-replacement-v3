import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tests import scenarios
from scrubguard.cli import _render_text, _result_to_json
from scrubguard import check_scenario


ROOT = Path(__file__).resolve().parent.parent


class CliTests(unittest.TestCase):
    def test_pass_exit_code_zero(self):
        result = subprocess.run(
            [sys.executable, "-m", "scrubguard", "scenarios/clean_publish.json"],
            cwd=ROOT, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("PASS", result.stdout)

    def test_fail_exit_code_one(self):
        result = subprocess.run(
            [sys.executable, "-m", "scrubguard", "scenarios/partial_erase.json"],
            cwd=ROOT, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("FAIL", result.stdout)

    def test_malformed_exit_code_two(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False,
                                         encoding="utf-8") as handle:
            handle.write('{"capacity": 6, "buffers": ["frame"], '
                         '"aliases": {"bad": ["heap", 0]}, '
                         '"secrets": {"frame": [[1,2,3,4,5,6]]}, '
                         '"top": [{"pub": ["frame", 0, 6]}]}')
            path = handle.name
        try:
            result = subprocess.run(
                [sys.executable, "-m", "scrubguard", path],
                cwd=ROOT, capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("malformed", result.stderr)
        finally:
            Path(path).unlink()

    def test_json_report_is_valid(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "s.json"
            path.write_text(
                (ROOT / "scenarios" / "clean_publish.json").read_text(
                    encoding="utf-8"
                ),
                encoding="utf-8",
            )
            result = subprocess.run(
                [sys.executable, "-m", "scrubguard", str(path), "--json"],
                cwd=ROOT, capture_output=True, text=True,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertTrue(report["ok"])
        self.assertTrue(report["segment_digest"])

    def test_render_contains_required_sections(self):
        res = check_scenario(scenarios.two_callbacks())
        text = _render_text(res)
        self.assertIn("shortest backward source", text)
        self.assertIn("indistinguishable interpretations", text)

    def test_result_to_json_roundtrips(self):
        res = check_scenario(scenarios.partial_erase())
        payload = _result_to_json(res)
        self.assertFalse(payload["ok"])
        self.assertTrue(payload["public"][0]["uncovered"])
        json.dumps(payload)  # must be serialisable


if __name__ == "__main__":
    unittest.main()
