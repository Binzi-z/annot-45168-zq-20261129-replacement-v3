import unittest

from scrubguard import Scenario, SchemaError
from scrubguard.model import Interval
from tests import scenarios


class SchemaTests(unittest.TestCase):
    def test_unknown_alias_buffer_rejected(self):
        with self.assertRaises(SchemaError):
            scenarios.scenario(
                aliases={"escape": ["heap", 0]},
                secrets={"frame": [[1, 2, 3, 4, 5, 6]]},
                top=[{"pub": ["frame", 0, 6]}],
            )

    def test_alias_shadowing_declared_buffer_rejected(self):
        with self.assertRaises(SchemaError):
            scenarios.scenario(
                aliases={"frame": ["frame", 0]},
                secrets={"frame": [[1, 2, 3, 4, 5, 6]]},
                top=[{"pub": ["frame", 0, 6]}],
            )

    def test_alias_shift_outside_buffer_rejected(self):
        with self.assertRaises(SchemaError):
            scenarios.scenario(
                aliases={"far": ["frame", 6]},
                secrets={"frame": [[1, 2, 3, 4, 5, 6]]},
                top=[{"pub": ["frame", 0, 6]}],
            )

    def test_secret_vector_width_enforced(self):
        with self.assertRaises(SchemaError):
            scenarios.scenario(
                secrets={"frame": [[1, 2, 3]]},
                top=[{"pub": ["frame", 0, 6]}],
            )

    def test_missing_secret_vectors_rejected(self):
        with self.assertRaises(SchemaError):
            scenarios.scenario(
                secrets={},
                top=[{"pub": ["frame", 0, 6]}],
            )

    def test_operation_outside_buffer_rejected(self):
        with self.assertRaises(SchemaError):
            scenarios.scenario(
                aliases={"full": ["frame", 0]},
                secrets={"frame": [[1, 2, 3, 4, 5, 6]]},
                top=[{"erase": ["full", 0, 7]}],
            )

    def test_put_width_inferred_from_callback(self):
        sc = scenarios.partial_overwrite()
        self.assertEqual(sc.data_widths["t"], 2)

    def test_erase_in_callback_rejected(self):
        with self.assertRaises(SchemaError):
            scenarios.scenario(
                aliases={"full": ["frame", 0]},
                secrets={"frame": [[1, 2, 3, 4, 5, 6]]},
                callbacks={
                    "bad": {
                        "width": 1,
                        "returns": "t",
                        "body": [{"erase": ["full", 0, 6]}],
                    }
                },
                top=[{"call": ["bad", "t"]}, {"pub": ["full", 0, 6]}],
            )

    def test_callback_branch_on_derived_variable_rejected(self):
        with self.assertRaises(SchemaError):
            scenarios.scenario(
                aliases={"full": ["frame", 0]},
                secrets={"frame": [[1, 2, 3, 4, 5, 6]]},
                inputs={"flag": [[1]]},
                callbacks={
                    "bad": {
                        "width": 1,
                        "returns": "t",
                        "body": [
                            {"asg": ["t", 0, {"ite": [["t", 0, 0]],
                                              "then": {"const": 1},
                                              "else": {"const": 2}}]}
                        ],
                    }
                },
                top=[{"call": ["bad", "t"]}, {"pub": ["full", 0, 6]}],
            )

    def test_call_multiset_must_match_declared_callbacks(self):
        # Two callbacks declared but only one invoked twice: rejected.
        with self.assertRaises(SchemaError):
            scenarios.scenario(
                aliases={"full": ["frame", 0]},
                secrets={"frame": [[1, 2, 3, 4, 5, 6]]},
                inputs={"flag": [[1]]},
                callbacks={
                    "a": {
                        "width": 1,
                        "returns": "ra",
                        "body": [{"asg": ["ra", 0, {"const": 1}]}],
                    },
                },
                top=[
                    {"call": ["a", "ra"]},
                    {"call": ["a", "rb"]},
                    {"pub": ["full", 0, 6]},
                ],
            )

    def test_call_order_must_be_permutation(self):
        with self.assertRaises(SchemaError):
            scenarios.scenario(
                aliases={"full": ["frame", 0]},
                secrets={"frame": [[1, 2, 3, 4, 5, 6]]},
                inputs={"flag": [[1]]},
                callbacks={
                    "a": {
                        "width": 1,
                        "returns": "ra",
                        "body": [{"asg": ["ra", 0, {"const": 1}]}],
                    },
                    "b": {
                        "width": 1,
                        "returns": "rb",
                        "body": [{"asg": ["rb", 0, {"const": 2}]}],
                    },
                },
                top=[
                    {"call": ["a", "ra"]},
                    {"call": ["b", "rb"]},
                    {"pub": ["full", 0, 6]},
                ],
                paths=[[0, 0]],
            )

    def test_segment_partition_splits_at_alias_windows(self):
        sc = scenarios.partial_erase()
        segs = [seg for seg in sc.segments]
        self.assertIn(Interval(0, 2), segs)
        self.assertIn(Interval(2, 4), segs)
        self.assertIn(Interval(4, 6), segs)

    def test_aliases_covering_reports_exact_subinterval(self):
        sc = scenarios.partial_erase()
        owners = sc.aliases_covering("frame", Interval(2, 4))
        self.assertIn("inner", owners)
        owners_outer = sc.aliases_covering("frame", Interval(0, 2))
        self.assertNotIn("inner", owners_outer)


if __name__ == "__main__":
    unittest.main()
