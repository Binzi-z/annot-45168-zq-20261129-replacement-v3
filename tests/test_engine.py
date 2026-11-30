import unittest

from scrubguard import Engine, execute, placeholder
from tests import scenarios


class EngineTests(unittest.TestCase):
    def test_interpretation_count_matches_runs(self):
        sc = scenarios.two_callbacks()
        engine = Engine(sc)
        combos = list(engine.interpretations())
        runs = execute(sc)
        self.assertEqual(len(combos), len(runs))
        self.assertEqual(len(runs), sc.interpretation_count)

    def test_single_erase_stamps_current_generation(self):
        sc = scenarios.clean_sweep()
        run = execute(sc)[0]
        gen = run.pubs[0].generation
        self.assertEqual(gen, 1)
        for tok in run.pubs[0].tokens:
            self.assertEqual(tok, ("clean", 1))

    def test_read_after_erase_snapshots_clean_tokens(self):
        sc = scenarios.clean_sweep()
        # Add a read after erase via a fresh scenario.
        sc2 = scenarios.scenario(
            aliases={"full": ["frame", 0], "inner": ["frame", 2]},
            secrets={"frame": [[1, 2, 3, 4, 5, 6]]},
            top=[
                {"erase": ["full", 0, 6]},
                {"read": ["snap", "inner", 0, 2]},
                {"put": ["full", "snap", 0]},
                {"pub": ["full", 0, 6]},
            ],
        )
        run = execute(sc2)[0]
        # The put writes the post-erase snapshot back; it is clean, so the
        # publish stays clean.
        for tok in run.pubs[0].tokens:
            self.assertEqual(tok[0], "clean")

    def test_read_before_erase_put_leaks_secret(self):
        sc = scenarios.stale_via_read()
        run = execute(sc)[0]
        kinds = {tok[0] for tok in run.pubs[0].tokens}
        self.assertIn("secret", kinds)

    def test_guard_can_skip_erase(self):
        sc = scenarios.guarded_erase()
        runs = execute(sc)
        generations = {run.pubs[0].generation for run in runs}
        # One input satisfies the guard, the other does not.
        self.assertEqual(generations, {0, 1})

    def test_callback_branches_on_input(self):
        sc = scenarios.partial_overwrite()
        runs = execute(sc)
        # Four interpretations: two secrets x two inputs.
        self.assertEqual(len(runs), 4)

    def test_clean_tokens_render_current_placeholder(self):
        sc = scenarios.clean_sweep()
        run = execute(sc)[0]
        gen = run.pubs[0].generation
        expected = placeholder(gen)
        self.assertTrue(all(tok == ("clean", gen) for tok in run.pubs[0].tokens))
        self.assertTrue(0 <= expected <= 255)


if __name__ == "__main__":
    unittest.main()
