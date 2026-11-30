import unittest

from scrubguard import Interval, check_scenario
from tests import scenarios


class VerifyPassTests(unittest.TestCase):
    def test_clean_sweep_passes(self):
        res = check_scenario(scenarios.clean_sweep())
        self.assertTrue(res.ok, res.failure_summary())
        self.assertTrue(res.public[0].clean)

    def test_duplicate_cleanup_passes_and_is_reported(self):
        res = check_scenario(scenarios.stale_generation())
        self.assertTrue(res.ok, res.failure_summary())
        self.assertTrue(res.duplicate_cleanups)
        dup = res.duplicate_cleanups[0]
        self.assertEqual(dup.later_generation, 2)
        self.assertEqual(dup.overlap, Interval(0, 6))

    def test_two_callback_orders_are_both_clean(self):
        res = check_scenario(scenarios.two_callbacks())
        self.assertTrue(res.ok, res.failure_summary())
        self.assertEqual(res.public[0].generations, (1,))

    def test_indistinguishable_pair_present(self):
        res = check_scenario(scenarios.two_callbacks())
        pair = res.indistinguishable
        self.assertIsNotNone(pair)
        self.assertNotEqual(pair.left, pair.right)
        self.assertEqual(pair.digest_left, pair.digest_right)

    def test_evidence_cites_erase_then_publish(self):
        res = check_scenario(scenarios.clean_sweep())
        ops = [step.op for step in res.evidence]
        self.assertEqual(ops[-1], "pub")
        self.assertIn("erase", ops)


class VerifyFailTests(unittest.TestCase):
    def test_partial_erase_fails(self):
        res = check_scenario(scenarios.partial_erase())
        self.assertFalse(res.ok)
        pub = res.public[0]
        self.assertIn(Interval(0, 2), pub.uncovered)
        self.assertIn(Interval(4, 6), pub.uncovered)
        self.assertTrue(pub.secret_leaks)

    def test_partial_overwrite_fails_with_exact_subinterval(self):
        res = check_scenario(scenarios.partial_overwrite())
        self.assertFalse(res.ok)
        self.assertTrue(res.partial_overwrites)
        part = res.partial_overwrites[0]
        self.assertEqual(part.coverage, Interval(2, 4))
        self.assertIn(Interval(2, 4), res.public[0].uncovered)

    def test_stale_via_read_fails(self):
        res = check_scenario(scenarios.stale_via_read())
        self.assertFalse(res.ok)
        self.assertTrue(res.public[0].secret_leaks)

    def test_guarded_erase_fails_some_interpretations(self):
        res = check_scenario(scenarios.guarded_erase())
        self.assertFalse(res.ok)
        # Generations differ across interpretations; not all publish clean.
        self.assertGreater(len(res.public[0].generations), 1)

    def test_infeasible_branch_is_reported(self):
        res = check_scenario(scenarios.infeasible_branch())
        self.assertTrue(res.infeasible_branches)
        self.assertIn("unsatisfiable", res.infeasible_branches[0])

    def test_infeasible_branch_scenario_still_cleans(self):
        # The erase is unconditional, so the publish is clean; the dead branch is
        # merely reported, not credited.
        res = check_scenario(scenarios.infeasible_branch())
        self.assertTrue(res.ok, res.failure_summary())


class SegmentDigestTests(unittest.TestCase):
    def test_segments_cover_buffer_without_gaps(self):
        res = check_scenario(scenarios.partial_erase())
        spans = sorted(seg for seg, _ in res.segment_digest)
        self.assertEqual(spans[0].lo, 0)
        self.assertEqual(spans[-1].hi, 6)
        for a, b in zip(spans, spans[1:]):
            self.assertEqual(a.hi, b.lo)

    def test_segment_digest_is_exact_per_subinterval(self):
        res = check_scenario(scenarios.partial_erase())
        # Three elementary segments -> three digests.
        self.assertEqual(len(res.segment_digest), 3)
        for (seg, digest) in res.segment_digest:
            self.assertEqual(len(digest), 64)  # sha256 hex


if __name__ == "__main__":
    unittest.main()
