"""Command-line entry point for the offline publication-guard checker.

Usage::

    python -m scrubguard <scenario.json> [--json]

Exits ``0`` when every public operation, under every feasible interpretation,
publishes only current-generation clean bytes; ``1`` otherwise; ``2`` on a
malformed scenario.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .model import Scenario, SchemaError
from .verify import CheckResult, check_scenario


def _render_text(result: CheckResult) -> str:
    lines: list[str] = []
    status = "PASS" if result.ok else "FAIL"
    lines.append(
        f"[{status}] {result.runs} interpretation(s) of "
        f"{result.interpretations} feasible combination(s)"
    )
    for pub in result.public:
        gens = ",".join(map(str, pub.generations))
        verdict = "clean" if pub.clean else "LEAK"
        lines.append(
            f"  pub#{pub.position} {pub.buffer}[{pub.span.lo},{pub.span.hi}) "
            f"gen={{{gens}}} -> {verdict}"
        )
        for seg in pub.uncovered:
            lines.append(f"      uncovered [{seg.lo},{seg.hi})")
        for seg, gen in pub.stale:
            lines.append(f"      stale gen {gen} on [{seg.lo},{seg.hi})")
        for seg in pub.secret_leaks:
            lines.append(f"      secret on [{seg.lo},{seg.hi})")
        for seg in pub.data_leaks:
            lines.append(f"      foreign data on [{seg.lo},{seg.hi})")

    lines.append("  shortest backward source:")
    for step in result.evidence:
        span = (
            f"[{step.span.lo},{step.span.hi})" if step.span is not None else "-"
        )
        lines.append(
            f"    #{step.event_index} {step.op:<6} {span:<10} {step.note}"
        )

    pair = result.indistinguishable
    if pair is not None:
        lines.append("  indistinguishable interpretations:")
        lines.append(f"    at pub#{pair.at} generation {pair.generation}")
        lines.append(f"    A: {pair.left}")
        lines.append(f"    B: {pair.right}")
        lines.append(f"    published bytes: {pair.published_hex}")
        lines.append(f"    digest A: {pair.digest_left}")
        lines.append(f"    digest B: {pair.digest_right}")

    if result.duplicate_cleanups:
        lines.append("  duplicate cleanups:")
        for dup in result.duplicate_cleanups:
            lines.append(
                f"    overlap [{dup.overlap.lo},{dup.overlap.hi}) at generation "
                f"{dup.later_generation} (surviving); {dup.where}"
            )

    if result.partial_overwrites:
        lines.append("  cross-boundary partial overwrites:")
        for part in result.partial_overwrites:
            lines.append(f"    {part.where}")

    if result.infeasible_branches:
        lines.append("  infeasible branch conjunctions:")
        for finding in result.infeasible_branches:
            lines.append(f"    {finding}")

    if result.unsatisfiable_guards:
        lines.append("  unsatisfiable operation guards:")
        for guard in result.unsatisfiable_guards:
            cond = " AND ".join(
                f"{v}[{i}]==0x{val:02x}" for v, i, val in guard.conditions
            )
            lines.append(f"    {guard.where}: {cond}")

    if result.segment_digest:
        lines.append("  per-segment digest (incremental, affected aliases only):")
        for seg, digest in result.segment_digest:
            lines.append(f"    [{seg.lo},{seg.hi}) {digest[:16]}")

    for note in result.notes:
        lines.append(f"  note: {note}")

    if not result.ok:
        lines.append("")
        lines.append(result.failure_summary())
    return "\n".join(lines)


def _result_to_json(result: CheckResult) -> dict:
    def interval(iv):
        return None if iv is None else [iv.lo, iv.hi]

    return {
        "ok": result.ok,
        "runs": result.runs,
        "interpretations": result.interpretations,
        "public": [
            {
                "position": p.position,
                "buffer": p.buffer,
                "span": interval(p.span),
                "generations": list(p.generations),
                "clean": p.clean,
                "uncovered": [interval(s) for s in p.uncovered],
                "stale": [[interval(s), g] for s, g in p.stale],
                "secret_leaks": [interval(s) for s in p.secret_leaks],
                "data_leaks": [interval(s) for s in p.data_leaks],
            }
            for p in result.public
        ],
        "evidence": [
            {
                "event_index": e.event_index,
                "op": e.op,
                "span": interval(e.span),
                "detail": list(e.detail),
                "note": e.note,
            }
            for e in result.evidence
        ],
        "indistinguishable": (
            None
            if result.indistinguishable is None
            else {
                "at": result.indistinguishable.at,
                "generation": result.indistinguishable.generation,
                "left": result.indistinguishable.left,
                "right": result.indistinguishable.right,
                "digest_left": result.indistinguishable.digest_left,
                "digest_right": result.indistinguishable.digest_right,
                "published_hex": result.indistinguishable.published_hex,
            }
        ),
        "duplicate_cleanups": [
            {
                "overlap": interval(d.overlap),
                "later_generation": d.later_generation,
                "earlier_generation": d.earlier_generation,
                "where": d.where,
            }
            for d in result.duplicate_cleanups
        ],
        "partial_overwrites": [
            {
                "variable": d.variable,
                "cleaned_segment": interval(d.cleaned_segment),
                "put_span": interval(d.put_span),
                "coverage": interval(d.coverage),
                "where": d.where,
            }
            for d in result.partial_overwrites
        ],
        "infeasible_branches": list(result.infeasible_branches),
        "unsatisfiable_guards": [
            {"where": g.where, "conditions": [list(c) for c in g.conditions]}
            for g in result.unsatisfiable_guards
        ],
        "segment_digest": [
            {"span": interval(seg), "sha256": digest}
            for seg, digest in result.segment_digest
        ],
        "notes": list(result.notes),
        "failure_summary": None if result.ok else result.failure_summary(),
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="scrubguard",
        description="Offline checker for a synthetic publication guard.",
    )
    parser.add_argument("scenario", type=Path, help="path to a scenario JSON file")
    parser.add_argument(
        "--json", action="store_true", help="emit a machine-readable report"
    )
    args = parser.parse_args(argv)

    try:
        raw = json.loads(args.scenario.read_text(encoding="utf-8"))
    except OSError as exc:
        print(f"error: cannot read {args.scenario}: {exc}", file=sys.stderr)
        return 2
    except json.JSONDecodeError as exc:
        print(f"error: {args.scenario} is not valid JSON: {exc}", file=sys.stderr)
        return 2

    try:
        scenario = Scenario.from_json(raw)
    except SchemaError as exc:
        print(f"error: malformed scenario: {exc}", file=sys.stderr)
        return 2

    result = check_scenario(scenario)
    if args.json:
        print(json.dumps(_result_to_json(result), indent=2))
    else:
        print(_render_text(result))
    return 0 if result.ok else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
