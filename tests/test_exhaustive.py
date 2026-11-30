import itertools
import unittest

from scrubguard import Engine, Interval, check_scenario, execute
from scrubguard.digest import DigestIndex, DigestTracker, region_digest
from tests import scenarios


class ExhaustiveEnumerationTests(unittest.TestCase):
    def test_small_exhaustive_inputs_and_orders_are_all_interpreted(self):
        sc = scenarios.two_callbacks()
        engine = Engine(sc)
        combos = list(engine.interpretations())
        # 2 secret vectors x 2 input vectors x 2 callback orders.
        self.assertEqual(len(combos), 2 * 2 * 2)
        self.assertEqual(
            len(set(combos)), len(combos), "interpretations must be distinct"
        )
        runs = execute(sc)
        self.assertEqual(len(runs), len(combos))
        for run in runs:
            for snap in run.pubs:
                self.assertTrue(
                    all(tok == ("clean", snap.generation) for tok in snap.tokens),
                    "every order/input must publish the current generation",
                )

    def test_every_callback_order_yields_clean_publish(self):
        sc = scenarios.two_callbacks()
        res = check_scenario(sc)
        # Check every declared permutation individually.
        for order in sc.paths:
            engine = Engine(sc)
            for sc_idx in range(len(sc.secret_choices())):
                for in_idx in range(len(sc.input_choices())):
                    run = engine.run(sc.secret_choices()[sc_idx],
                                     sc.input_choices()[in_idx], order)
                    self.assertTrue(
                        all(tok[0] == "clean" for tok in run.pubs[0].tokens)
                    )
        self.assertTrue(res.ok, res.failure_summary())


class RepeatedCleanupTests(unittest.TestCase):
    def test_repeated_cleanup_over_same_region(self):
        sc = scenarios.stale_generation()
        res = check_scenario(sc)
        self.assertTrue(res.ok, res.failure_summary())
        self.assertEqual(len(res.duplicate_cleanups), 1)
        dup = res.duplicate_cleanups[0]
        self.assertEqual(dup.earlier_generation, 1)
        self.assertEqual(dup.later_generation, 2)
        self.assertEqual(dup.overlap, Interval(0, 6))

    def test_repeated_cleanup_partial_overlap_leaves_stale_bytes(self):
        # Cleaning [0,6) then only [2,4) leaves the ends on the older
        # generation; the publish is not fully current-generation clean.
        sc = scenarios.scenario(
            aliases={"full": ["frame", 0], "inner": ["frame", 2]},
            secrets={"frame": [[1, 2, 3, 4, 5, 6]]},
            top=[
                {"erase": ["full", 0, 6]},
                {"erase": ["inner", 0, 2]},
                {"pub": ["full", 0, 6]},
            ],
        )
        res = check_scenario(sc)
        # The duplicate cleanup is still reported on the exact overlap.
        self.assertEqual(len(res.duplicate_cleanups), 1)
        self.assertEqual(res.duplicate_cleanups[0].overlap, Interval(2, 4))
        # But the ends survive on generation 1, so the invariant fails.
        self.assertFalse(res.ok)
        stale_gens = {gen for _seg, gen in res.public[0].stale}
        self.assertEqual(stale_gens, {1})


class CrossBoundaryTests(unittest.TestCase):
    def test_straddling_put_is_cross_boundary_partial(self):
        # Read a 2-byte snapshot BEFORE the erase, then erase [2,6) and write the
        # stale snapshot over only [4,6): a partial overwrite of the cleanup.
        sc = scenarios.scenario(
            capacity=6,
            aliases={"full": ["frame", 0]},
            secrets={"frame": [[1, 2, 3, 4, 5, 6]]},
            top=[
                {"read": ["snap", "full", 0, 2]},
                {"erase": ["full", 2, 6]},
                {"put": ["full", "snap", 4]},
                {"pub": ["full", 0, 6]},
            ],
        )
        res = check_scenario(sc)
        self.assertFalse(res.ok)
        self.assertTrue(res.partial_overwrites)
        part = res.partial_overwrites[0]
        # The put [4,6) partially covers cleanup [2,6).
        self.assertEqual(part.cleaned_segment, Interval(2, 6))
        self.assertEqual(part.put_span, Interval(4, 6))
        self.assertEqual(part.coverage, Interval(4, 6))
        self.assertIn(Interval(4, 6), res.public[0].secret_leaks)

    def test_contained_put_reports_exact_subinterval(self):
        res = check_scenario(scenarios.partial_overwrite())
        part = res.partial_overwrites[0]
        self.assertEqual(part.coverage, Interval(2, 4))
        self.assertEqual(part.put_span, Interval(2, 4))


class InfeasibleBranchTests(unittest.TestCase):
    def test_contradictory_conjunction_is_never_satisfiable(self):
        res = check_scenario(scenarios.infeasible_branch())
        self.assertTrue(res.infeasible_branches)
        self.assertIn("flag[0]==0x01 AND flag[0]==0x00", res.infeasible_branches[0])

    def test_guard_made_of_contradiction_is_unsatisfiable(self):
        sc = scenarios.scenario(
            capacity=6,
            aliases={"full": ["frame", 0]},
            secrets={"frame": [[1, 2, 3, 4, 5, 6]]},
            inputs={"flag": [[1], [0]]},
            top=[
                {"erase": {"alias": "full", "start": 0, "stop": 6,
                           "guard": [["flag", 0, 1], ["flag", 0, 0]]}},
                {"pub": ["full", 0, 6]},
            ],
        )
        res = check_scenario(sc)
        self.assertTrue(res.unsatisfiable_guards)
        self.assertFalse(res.ok)  # erase never runs, so secrets leak


class IncrementalDigestTests(unittest.TestCase):
    def test_affected_segments_only(self):
        sc = scenarios.partial_erase()  # segments [0,2) [2,4) [4,6)
        index = DigestIndex.from_segments(sc.segments, sc.capacity)
        tracker = DigestTracker(capacity=sc.capacity, index=index)
        tracker.reset(lambda j: ("secret", "frame", j))
        affected = tracker.apply(
            Interval(2, 4), lambda j: ("clean", 1)
        )
        self.assertEqual(affected, (Interval(2, 4),))
        # Untouched segments keep the secret tokens.
        surviving = dict(tracker.digest(Interval(0, 6)))
        self.assertEqual(surviving[Interval(0, 2)],
                         (("secret", "frame", 0), ("secret", "frame", 1)))
        self.assertEqual(surviving[Interval(4, 6)],
                         (("secret", "frame", 4), ("secret", "frame", 5)))
        self.assertEqual(surviving[Interval(2, 4)], (("clean", 1), ("clean", 1)))

    def test_incremental_matches_full_region_digest(self):
        sc = scenarios.scenario(
            capacity=6,
            aliases={"full": ["frame", 0], "inner": ["frame", 2]},
            secrets={"frame": [[1, 2, 3, 4, 5, 6]]},
            top=[
                {"erase": ["full", 0, 6]},
                {"erase": ["inner", 0, 2]},
                {"pub": ["full", 0, 6]},
            ],
        )
        run = execute(sc)[0]
        index = DigestIndex.from_segments(sc.segments, sc.capacity)
        tracker = DigestTracker(capacity=sc.capacity, index=index)
        tracker.reset(lambda j: ("secret", "frame", j))
        for ev in run.events:
            if ev.op in ("erase", "put") and ev.span is not None:
                tracker.apply(ev.span, lambda j, f=run.final_buffers["frame"]: f[j])
        tracker.sync(lambda j: run.final_buffers["frame"][j])
        incremental = tuple(c for _seg, c in tracker.digest(Interval(0, 6)))
        full = region_digest(
            run.final_buffers, "frame", Interval(0, 6),
            DigestIndex.from_segments(sc.segments, sc.capacity),
        )
        self.assertEqual(incremental, tuple(c for _seg, c in full))

    def test_large_sample_only_touches_affected_alias(self):
        # A wide buffer with one small write: only the intersected segments move.
        capacity = 64
        sc = scenarios.scenario(
            capacity=capacity,
            aliases={"full": ["frame", 0], "window": ["frame", 30]},
            secrets={"frame": [list(range(capacity))]},
            top=[
                {"erase": ["window", 0, 4]},
                {"pub": ["full", 0, capacity]},
            ],
        )
        index = DigestIndex.from_segments(sc.segments, capacity)
        tracker = DigestTracker(capacity=capacity, index=index)
        tracker.reset(lambda j: ("secret", "frame", j))
        affected = tracker.apply(Interval(30, 34), lambda j: ("clean", 1))
        self.assertEqual(affected, (Interval(30, 34),))
        self.assertGreater(len(tracker.segments), 1)
        # Everything except [30,34) still holds secrets.
        surviving = dict(tracker.digest(Interval(0, capacity)))
        for seg, chunk in surviving.items():
            if seg == Interval(30, 34):
                self.assertEqual(chunk, (("clean", 1),) * 4)
            else:
                self.assertTrue(all(tok[0] == "secret" for tok in chunk))


if __name__ == "__main__":
    unittest.main()
