import unittest

from scrubguard import check_scenario
from tests import scenarios


class EvidenceTests(unittest.TestCase):
    def test_clean_evidence_ends_at_publish(self):
        res = check_scenario(scenarios.clean_sweep())
        self.assertEqual(res.evidence[-1].op, "pub")
        self.assertTrue(any(step.op == "erase" for step in res.evidence))

    def test_leak_evidence_points_at_reintroducing_write(self):
        res = check_scenario(scenarios.partial_overwrite())
        ops = [step.op for step in res.evidence]
        self.assertIn("erase", ops)
        self.assertIn("put", ops)
        self.assertEqual(ops[-1], "pub")
        # The put step must name the byte span it leaked.
        put_step = next(step for step in res.evidence if step.op == "put")
        self.assertIsNotNone(put_step.span)
        self.assertIn("deposits", put_step.note)

    def test_stale_read_leak_evidence(self):
        res = check_scenario(scenarios.stale_via_read())
        self.assertFalse(res.ok)
        # The reintroducing write is the put of the pre-scrub snapshot.
        ops = [step.op for step in res.evidence]
        self.assertIn("put", ops)

    def test_evidence_minimal_erases(self):
        # Two overlapping erases; only the later one can explain the final
        # cleanup, so evidence cites the later generation.
        sc = scenarios.stale_generation()
        res = check_scenario(sc)
        erase_steps = [s for s in res.evidence if s.op == "erase"]
        self.assertEqual(len(erase_steps), 1)
        self.assertEqual(erase_steps[0].detail[0], 2)


if __name__ == "__main__":
    unittest.main()
