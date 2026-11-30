"""Shared scenario builders for tests.

Scenarios are constructed in Python (not read from disk) so each test states
exactly the synthetic program it proves something about.  All buffers are
fictional.
"""

from __future__ import annotations

from typing import Optional

from scrubguard import Scenario


def scenario(
    *,
    capacity=6,
    buffers=("frame",),
    aliases=None,
    secrets=None,
    inputs=None,
    callbacks=None,
    top=None,
    paths=None,
):
    raw = {"capacity": capacity, "buffers": list(buffers), "top": list(top or [])}
    if aliases is not None:
        raw["aliases"] = aliases
    if secrets is not None:
        raw["secrets"] = secrets
    if inputs is not None:
        raw["inputs"] = inputs
    if callbacks is not None:
        raw["callbacks"] = callbacks
    if paths is not None:
        raw["paths"] = paths
    return Scenario.from_json(raw)


def clean_sweep():
    """One full-buffer erase then publish: vacuously satisfying."""
    return scenario(
        aliases={"full": ["frame", 0]},
        secrets={"frame": [[1, 2, 3, 4, 5, 6]]},
        top=[
            {"erase": ["full", 0, 6]},
            {"pub": ["full", 0, 6]},
        ],
    )


def partial_erase():
    """Erase only [2,4); publish [0,6): the ends leak secrets."""
    return scenario(
        aliases={"full": ["frame", 0], "inner": ["frame", 2]},
        secrets={"frame": [[1, 2, 3, 4, 5, 6]]},
        top=[
            {"erase": ["inner", 0, 2]},
            {"pub": ["full", 0, 6]},
        ],
    )


def partial_overwrite(guard_var=True):
    """Erase everything, then a callback-driven put partially restores data."""
    top = [
        {"erase": ["full", 0, 6]},
        {"call": ["probe", "t"]},
        {"put": ["inner", "t", 0]},
        {"pub": ["full", 0, 6]},
    ]
    return scenario(
        aliases={"full": ["frame", 0], "inner": ["frame", 2]},
        secrets={"frame": [[1, 2, 3, 4, 5, 6], [6, 5, 4, 3, 2, 1]]},
        inputs={"flag": [[1], [0]]},
        callbacks={
            "probe": {
                "width": 2,
                "returns": "t",
                "body": [
                    {"asg": ["t", 0, {"ite": [["flag", 0, 1]],
                                      "then": {"var": "flag", "index": 0},
                                      "else": {"const": 0}}]},
                    {"asg": ["t", 1, {"const": 7}]},
                ],
            }
        },
        top=top,
    )


def stale_generation():
    """Erase twice; the earlier erase's generation is overwritten by the later.

    Publishing after the second erase keeps only generation 2, so this passes.
    """
    return scenario(
        aliases={"full": ["frame", 0]},
        secrets={"frame": [[1, 2, 3, 4, 5, 6]]},
        top=[
            {"erase": ["full", 0, 6]},
            {"erase": ["full", 0, 6]},
            {"pub": ["full", 0, 6]},
        ],
    )


def stale_via_read():
    """Snapshot before erase, then put the stale snapshot over the cleanup.

    The put writes secret tokens back over cleaned bytes, so the publish leaks a
    secret even though an erase node exists on the path.
    """
    return scenario(
        aliases={"full": ["frame", 0], "inner": ["frame", 2]},
        secrets={"frame": [[1, 2, 3, 4, 5, 6]]},
        top=[
            {"read": ["snap", "inner", 0, 2]},
            {"erase": ["full", 0, 6]},
            {"put": ["inner", "snap", 0]},
            {"pub": ["full", 0, 6]},
        ],
    )


def infeasible_branch():
    """A callback branch demands flag==1 and flag==0: unsatisfiable."""
    return scenario(
        aliases={"full": ["frame", 0]},
        secrets={"frame": [[1, 2, 3, 4, 5, 6]]},
        inputs={"flag": [[1], [0]]},
        callbacks={
            "probe": {
                "width": 1,
                "returns": "t",
                "body": [
                    {"asg": ["t", 0, {"ite": [["flag", 0, 1], ["flag", 0, 0]],
                                      "then": {"const": 3},
                                      "else": {"const": 4}}]}
                ],
            }
        },
        top=[
            {"erase": ["full", 0, 6]},
            {"call": ["probe", "t"]},
            {"pub": ["full", 0, 6]},
        ],
    )


def guarded_erase():
    """An erase guarded by a value only one input produces; not all runs clean."""
    return scenario(
        aliases={"full": ["frame", 0]},
        secrets={"frame": [[1, 2, 3, 4, 5, 6], [6, 5, 4, 3, 2, 1]]},
        inputs={"flag": [[1], [0]]},
        callbacks={
            "probe": {
                "width": 1,
                "returns": "t",
                "body": [{"asg": ["t", 0, {"var": "flag", "index": 0}]}],
            }
        },
        top=[
            {"call": ["probe", "t"]},
            {"erase": {"alias": "full", "start": 0, "stop": 6,
                       "guard": [["t", 0, 1]]}},
            {"pub": ["full", 0, 6]},
        ],
    )


def two_callbacks():
    """Two callbacks whose order is permuted; both orders keep the publish clean."""
    return scenario(
        aliases={"full": ["frame", 0], "inner": ["frame", 2]},
        secrets={"frame": [[1, 2, 3, 4, 5, 6], [6, 5, 4, 3, 2, 1]]},
        inputs={"flag": [[1], [0]]},
        callbacks={
            "first": {
                "width": 2,
                "returns": "a",
                "body": [{"asg": ["a", 0, {"var": "flag", "index": 0}]},
                         {"asg": ["a", 1, {"const": 9}]}],
            },
            "second": {
                "width": 2,
                "returns": "b",
                "body": [{"asg": ["b", 0, {"ite": [["flag", 0, 0]],
                                            "then": {"const": 1},
                                            "else": {"const": 2}}]},
                         {"asg": ["b", 1, {"var": "flag", "index": 0}]}],
            },
        },
        top=[
            {"call": ["first", "a"]},
            {"call": ["second", "b"]},
            {"erase": ["full", 0, 6]},
            {"pub": ["full", 0, 6]},
        ],
    )
