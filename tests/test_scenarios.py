import json
import unittest
from pathlib import Path

from scrubguard import Scenario, SchemaError, check_scenario


ROOT = Path(__file__).resolve().parent.parent
SCENARIOS = ROOT / "scenarios"

# Expected verdicts for the shipped programs.
EXPECTED = {
    "clean_publish.json": True,
    "guarded_erase.json": False,
    "infeasible_branch.json": True,
    "partial_erase.json": False,
    "partial_overwrite.json": False,
    "stale_by_partial_reclean.json": False,
}

# unknown_alias.json is expected to fail *validation*, not verification.


class ShippedScenarioTests(unittest.TestCase):
    def test_expected_verdicts(self):
        for name, want_ok in EXPECTED.items():
            with self.subTest(scenario=name):
                raw = json.loads((SCENARIOS / name).read_text(encoding="utf-8"))
                scenario = Scenario.from_json(raw)
                result = check_scenario(scenario)
                self.assertEqual(result.ok, want_ok, result.failure_summary())

    def test_unknown_alias_scenario_is_malformed(self):
        raw = json.loads(
            (SCENARIOS / "unknown_alias.json").read_text(encoding="utf-8")
        )
        with self.assertRaises(SchemaError):
            Scenario.from_json(raw)

    def test_stale_reclean_reports_stale_generation(self):
        raw = json.loads(
            (SCENARIOS / "stale_by_partial_reclean.json").read_text(encoding="utf-8")
        )
        result = check_scenario(Scenario.from_json(raw))
        self.assertFalse(result.ok)
        stale = result.public[0].stale
        self.assertTrue(stale)
        self.assertTrue(all(gen == 1 for _seg, gen in stale))

    def test_every_scenario_parses(self):
        for path in SCENARIOS.glob("*.json"):
            if path.name == "unknown_alias.json":
                continue
            with self.subTest(scenario=path.name):
                Scenario.from_json(json.loads(path.read_text(encoding="utf-8")))


if __name__ == "__main__":
    unittest.main()
