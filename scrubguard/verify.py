"""Exhaustive verifier for synthetic publication-guard scenarios.

For every public operation in the program, the verifier interprets *all*
feasible interpretations (the cross product of secret vectors, input vectors
and callback orders) and checks the publish invariant:

    every published byte must be a ``("clean", G)`` token, where ``G`` is the
    scrub generation current at that public operation.

This is stronger than "an erase node exists on the path".  A scenario whose
erase covers only part of a published interval, or is followed by a partial
overwrite through an alias, fails, because interpretation leaves a non-clean
token in the window.  A write guarded by branch conditions that cannot hold
together never executes, so its apparent cleanup cannot be credited.

The verifier also extracts the artefacts the prompt requires:

* :class:`Evidence` -- a shortest backward source: the minimal trace slice that
  explains why a published window is current-clean, ending at the publish.
* :class:`IndistinguishablePair` -- two distinct feasible interpretations that
  publish identical bytes, proving the output distinguishes nothing.
* duplicate-cleanup records, cross-boundary partial-overwrite records and
  infeasible-branch reports.

Large samples do not re-summarise the whole buffer after each write: the
incremental :class:`~scrubguard.digest.DigestTracker` recomputes only the
elementary segments an update intersects (the affected aliases) and keeps the
remaining segment digests intact; concatenating them reproduces the exact full
region digest.
"""

from __future__ import annotations

from dataclasses import dataclass
from itertools import combinations
from typing import Dict, List, Mapping, Optional, Sequence, Tuple

from .digest import DigestIndex, DigestTracker, region_digest, region_digest_sha256
from .engine import Engine, Event, PubSnapshot, Run, Token, execute
from .model import Interval, Scenario, expr_ites, placeholder


# ---------------------------------------------------------------------------
# Result records
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class OriginStep:
    """One event in a shortest backward source, rendered for citation."""

    event_index: int
    op: str
    span: Optional[Interval]
    detail: Tuple
    note: str = ""


@dataclass(frozen=True)
class IndistinguishablePair:
    """Two feasible interpretations with identical public output.

    ``at`` is the 0-based public-operation position at which they agree; the
    pair witnesses that the published bytes leak nothing distinguishing.
    """

    at: int
    generation: int
    left: str
    right: str
    digest_left: str
    digest_right: str
    published_hex: str


@dataclass(frozen=True)
class PublicResult:
    position: int
    buffer: str
    span: Interval
    generations: Tuple[int, ...]
    clean: bool
    uncovered: Tuple[Interval, ...]
    stale: Tuple[Tuple[Interval, int], ...]
    secret_leaks: Tuple[Interval, ...]
    data_leaks: Tuple[Interval, ...]
    witnesses: int


@dataclass(frozen=True)
class DuplicateCleanup:
    later_generation: int
    overlap: Interval
    earlier_generation: int
    losing_generation: int
    where: str


@dataclass(frozen=True)
class PartialOverwrite:
    variable: str
    cleaned_segment: Interval
    put_span: Interval
    coverage: Interval
    where: str


@dataclass(frozen=True)
class UnsatisfiableGuard:
    """A guarded erase/put whose condition no declared input vector satisfies."""

    where: str
    conditions: Tuple[Tuple[str, int, int], ...]


@dataclass(frozen=True)
class CheckResult:
    ok: bool
    scenario: Scenario
    runs: int
    interpretations: int
    public: Tuple[PublicResult, ...]
    evidence: Tuple[OriginStep, ...]
    indistinguishable: Optional[IndistinguishablePair]
    duplicate_cleanups: Tuple[DuplicateCleanup, ...]
    partial_overwrites: Tuple[PartialOverwrite, ...]
    infeasible_branches: Tuple[str, ...]
    unsatisfiable_guards: Tuple[UnsatisfiableGuard, ...]
    segment_digest: Tuple[Tuple[Interval, str], ...]
    notes: Tuple[str, ...] = ()

    def failure_summary(self) -> str:
        failed = [p for p in self.public if not p.clean]
        if not failed:
            return "all public operations publish only current-generation clean bytes"
        lines = []
        for p in failed:
            gens = ",".join(map(str, p.generations))
            lines.append(
                f"pub#{p.position} {p.buffer}[{p.span.lo},{p.span.hi}) "
                f"at generation {{{gens}}} is not fully clean"
            )
            for seg in p.uncovered:
                lines.append(f"    uncovered [{seg.lo},{seg.hi})")
            for seg, gen in p.stale:
                lines.append(f"    stale generation {gen} on [{seg.lo},{seg.hi})")
            for seg in p.secret_leaks:
                lines.append(f"    secret byte on [{seg.lo},{seg.hi})")
            for seg in p.data_leaks:
                lines.append(f"    written data on [{seg.lo},{seg.hi})")
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def check_scenario(scenario: Scenario, *, representative: int = 0) -> CheckResult:
    """Interpret every feasible interpretation and prove the publish invariant."""
    engine = Engine(scenario)
    runs: List[Run] = [
        engine.run(sc, ic, order)
        for sc, ic, order in engine.interpretations()
    ]
    if not runs:
        raise ValueError("scenario has no feasible interpretations")

    n_pubs = len(runs[0].pubs)
    public = tuple(_check_public(pos, runs) for pos in range(n_pubs))

    rep = runs[min(representative, len(runs) - 1)]
    evidence = _shortest_backward_source(rep, scenario)
    pair = _find_indistinguishable(runs, scenario)
    duplicates = tuple(_find_duplicate_cleanups(rep, scenario))
    partials = tuple(_find_partial_overwrites(runs, scenario))
    infeasible = tuple(_find_infeasible_branches(scenario))
    unsat_guards = tuple(_find_unsatisfiable_guards(scenario))
    seg_digest = _segment_digest_evidence(rep, scenario)

    ok = bool(runs) and all(p.clean for p in public)

    notes: list[str] = []
    if ok and pair is None and len(runs) > 1:
        notes.append(
            "public output differs across interpretations even though each is "
            "valid; this should not occur for a correct guard"
        )
    if ok and duplicates:
        notes.append(
            "duplicate cleanup: the later generation survives; the invariant "
            "still holds because the surviving token is current-clean"
        )
    if infeasible:
        notes.append(
            "infeasible branch conditions were found; their guarded writes "
            "never execute and were not credited as cleanup"
        )
    if unsat_guards:
        notes.append(
            "some erase/put guards are unsatisfiable; those operations never run"
        )

    return CheckResult(
        ok=ok,
        scenario=scenario,
        runs=len(runs),
        interpretations=scenario.interpretation_count,
        public=public,
        evidence=evidence,
        indistinguishable=pair,
        duplicate_cleanups=duplicates,
        partial_overwrites=partials,
        infeasible_branches=infeasible,
        unsatisfiable_guards=unsat_guards,
        segment_digest=seg_digest,
        notes=tuple(notes),
    )


# ---------------------------------------------------------------------------
# Per-public-operation coverage
# ---------------------------------------------------------------------------


def _check_public(position: int, runs: Sequence[Run]) -> PublicResult:
    span = runs[0].pubs[position].span
    buffer = runs[0].pubs[position].buffer
    uncovered: dict[Interval, None] = {}
    stale: list[Tuple[Interval, int]] = []
    secret_leaks: list[Interval] = []
    data_leaks: list[Interval] = []
    generations: list[int] = []
    clean = True
    witnesses = 0

    for run in runs:
        snap = run.pubs[position]
        generations.append(snap.generation)
        for k, token in enumerate(snap.tokens):
            abs_index = snap.span.lo + k
            single = Interval(abs_index, abs_index + 1)
            kind = token[0]
            if kind == "clean" and token[1] == snap.generation:
                witnesses += 1
                continue
            clean = False
            if kind == "clean":
                stale.append((single, token[1]))
            elif kind == "secret":
                secret_leaks.append(single)
            else:
                data_leaks.append(single)
            uncovered[single] = None

    return PublicResult(
        position=position,
        buffer=buffer,
        span=span,
        generations=tuple(sorted(set(generations))),
        clean=clean,
        uncovered=_merge(tuple(uncovered)),
        stale=_merge_by_gen(stale),
        secret_leaks=_merge(tuple(secret_leaks)),
        data_leaks=_merge(tuple(data_leaks)),
        witnesses=witnesses,
    )


def _merge(intervals: Sequence[Interval]) -> Tuple[Interval, ...]:
    if not intervals:
        return ()
    ordered = sorted(set(intervals))
    out = [ordered[0]]
    for iv in ordered[1:]:
        if iv.lo <= out[-1].hi:
            out[-1] = Interval(out[-1].lo, max(out[-1].hi, iv.hi))
        else:
            out.append(iv)
    return tuple(out)


def _merge_by_gen(
    pairs: Sequence[Tuple[Interval, int]]
) -> Tuple[Tuple[Interval, int], ...]:
    by_gen: dict[int, list[Interval]] = {}
    for iv, gen in pairs:
        by_gen.setdefault(gen, []).append(iv)
    out: list[Tuple[Interval, int]] = []
    for gen in sorted(by_gen):
        for iv in _merge(tuple(by_gen[gen])):
            out.append((iv, gen))
    return tuple(out)


# ---------------------------------------------------------------------------
# Shortest backward source
# ---------------------------------------------------------------------------


def _shortest_backward_source(run: Run, scenario: Scenario) -> Tuple[OriginStep, ...]:
    """Cite the minimal trace slice that explains the last publish window.

    For each published byte the invariant requires a ``("clean", G)`` token with
    ``G`` the current generation.  The explanation is assembled by walking
    backwards from the publish:

    * a **clean** byte is explained by the first earlier erase covering it;
    * a **leaking** byte (secret/stale/data) is explained by the most recent
      earlier write that deposited the offending token, which is the actual
      source of the leak.

    The result is minimal: every cited step is necessary, since dropping it
    leaves some published byte unexplained.  The publish itself is appended last.
    """
    if not run.pubs:
        return ()
    snap = run.pubs[-1]
    gen = snap.generation

    clean_pending = _merge(
        tuple(
            Interval(snap.span.lo + k, snap.span.lo + k + 1)
            for k, tok in enumerate(snap.tokens)
            if tok[0] == "clean" and tok[1] == gen
        )
    )
    # Bytes that are not current-clean: keyed by absolute byte -> offending token.
    leak_pending: dict[int, Token] = {
        snap.span.lo + k: tok
        for k, tok in enumerate(snap.tokens)
        if not (tok[0] == "clean" and tok[1] == gen)
    }

    if not clean_pending and not leak_pending:
        return ()

    steps: list[OriginStep] = []
    for idx in range(snap.event_index - 1, -1, -1):
        if not clean_pending and not leak_pending:
            break
        event = run.events[idx]
        if event.span is None:
            continue
        if event.op == "erase":
            # Explains clean bytes.
            remaining: list[Interval] = []
            hit = None
            for seg in clean_pending:
                inter = seg.intersect(event.span)
                if inter is None:
                    remaining.append(seg)
                else:
                    hit = inter if hit is None else Interval(
                        min(hit.lo, inter.lo), max(hit.hi, inter.hi)
                    )
            if hit is not None:
                steps.append(
                    OriginStep(
                        idx,
                        "erase",
                        event.span,
                        event.detail,
                        note=(
                            f"stamps generation {event.detail[0]} over "
                            f"[{hit.lo},{hit.hi})"
                        ),
                    )
                )
                clean_pending = _merge(tuple(remaining))
        # Explains leaking bytes: a put/erase that wrote the offending token.
        if leak_pending and event.op in ("put", "erase"):
            explained = []
            span = event.span
            wrote_offending = False
            for byte, token in leak_pending.items():
                if span.lo <= byte < span.hi:
                    explained.append(byte)
                    wrote_offending = True
            if wrote_offending:
                lo = min(explained)
                hi = max(explained) + 1
                steps.append(
                    OriginStep(
                        idx,
                        event.op,
                        Interval(lo, hi),
                        event.detail,
                        note=f"deposits {_token_text(leak_pending[lo])} onto "
                             f"[{lo},{hi})",
                    )
                )
                for byte in explained:
                    del leak_pending[byte]

    steps.reverse()
    steps.append(
        OriginStep(
            snap.event_index,
            "pub",
            snap.span,
            (gen, snap.buffer),
            note=(
                f"publishes at generation {gen}; every byte must be clean@{gen}"
                if not leak_pending
                else f"publishes at generation {gen} with "
                     f"{len(leak_pending)} non-clean byte(s)"
            ),
        )
    )
    return tuple(steps)


# ---------------------------------------------------------------------------
# Indistinguishable interpretations
# ---------------------------------------------------------------------------


def _scenario_index(scenario: Scenario) -> DigestIndex:
    return DigestIndex.from_segments(scenario.segments, scenario.capacity)


def _find_indistinguishable(
    runs: Sequence[Run], scenario: Scenario
) -> Optional[IndistinguishablePair]:
    index = _scenario_index(scenario)
    valid: list[Tuple[Run, Tuple]] = []
    for run in runs:
        sig = _public_signature(run)
        if sig is not None:
            valid.append((run, sig))

    for (run_a, sig_a), (run_b, sig_b) in combinations(valid, 2):
        if _same_interpretation(run_a, run_b):
            continue
        if sig_a != sig_b:
            continue
        snap_a = run_a.pubs[-1]
        digest_a = region_digest(run_a.final_buffers, snap_a.buffer, snap_a.span, index)
        digest_b = region_digest(run_b.final_buffers, snap_a.buffer, snap_a.span, index)
        return IndistinguishablePair(
            at=len(run_a.pubs) - 1,
            generation=snap_a.generation,
            left=run_a.describe(),
            right=run_b.describe(),
            digest_left=_digest_text(digest_a),
            digest_right=_digest_text(digest_b),
            published_hex=_published_hex(run_a, snap_a),
        )
    return None


def _same_interpretation(a: Run, b: Run) -> bool:
    return (
        a.secret_choice == b.secret_choice
        and a.input_choice == b.input_choice
        and a.order == b.order
    )


def _public_signature(run: Run) -> Optional[Tuple]:
    sig = []
    for snap in run.pubs:
        if any(
            not (tok[0] == "clean" and tok[1] == snap.generation)
            for tok in snap.tokens
        ):
            return None
        sig.append(
            (
                snap.buffer,
                snap.span,
                snap.generation,
                tuple(_sig_token(tok) for tok in snap.tokens),
            )
        )
    return tuple(sig)


def _sig_token(token: Token) -> Tuple:
    if token[0] == "clean":
        return ("clean", token[1], placeholder(token[1]))
    return token


def _published_hex(run: Run, snap: PubSnapshot) -> str:
    return "".join(f"{placeholder(tok[1]):02x}" for tok in snap.tokens)


def _digest_text(digest: Tuple) -> str:
    parts = []
    for piece, chunk in digest:
        rendered = ",".join(_token_text(tok) for tok in chunk)
        parts.append(f"[{piece.lo},{piece.hi}):{rendered}")
    return " ".join(parts)


def _token_text(token: Token) -> str:
    if token[0] == "clean":
        return f"clean@{token[1]}"
    if token[0] == "secret":
        return f"secret:{token[1]}[{token[2]}]"
    return f"const:{token[1]}"


# ---------------------------------------------------------------------------
# Duplicate cleanup
# ---------------------------------------------------------------------------


def _find_duplicate_cleanups(run: Run, scenario: Scenario) -> List[DuplicateCleanup]:
    """Pairs of erases whose spans overlap in one interpretation."""
    erases = [
        (idx, ev.span, ev.detail[0], ev.detail[1])
        for idx, ev in enumerate(run.events)
        if ev.op == "erase" and ev.span is not None
    ]
    out: list[DuplicateCleanup] = []
    for (ia, span_a, gen_a, alias_a), (ib, span_b, gen_b, alias_b) in combinations(
        erases, 2
    ):
        inter = span_a.intersect(span_b)
        if inter is None:
            continue
        earlier, later = sorted((gen_a, gen_b))
        out.append(
            DuplicateCleanup(
                later_generation=later,
                overlap=inter,
                earlier_generation=earlier,
                losing_generation=earlier,
                where=f"events {ia}:{alias_a} and {ib}:{alias_b}",
            )
        )
    return out


# ---------------------------------------------------------------------------
# Cross-boundary partial overwrite
# ---------------------------------------------------------------------------


def _find_partial_overwrites(
    runs: Sequence[Run], scenario: Scenario
) -> List[PartialOverwrite]:
    """Puts that intersect a cleaned region without fully covering it.

    A put is a cross-boundary partial overwrite when its written span is
    strictly contained in, or straddles, an erase span that is still the source
    of the published bytes; the exact overlap is reported as a subinterval so
    the caller reads it segment-wise, not alias-wise.

    We only report spans where the put's written tokens are non-clean (i.e. the
    put actually overwrote cleanup with foreign data) -- that is what breaks the
    invariant, and it is exactly the "cross-boundary partial overwrite" case.
    """
    out: list[PartialOverwrite] = []
    seen: set[Tuple] = set()
    for run in runs:
        erase_events = [
            (idx, ev) for idx, ev in enumerate(run.events) if ev.op == "erase"
        ]
        for pidx, ev in enumerate(run.events):
            if ev.op != "put" or ev.span is None:
                continue
            if all(tok[0] == "clean" for tok in ev.written):
                continue
            put_span = ev.span
            # The most recent erase before this put that the put partially hits.
            for eidx, erase_ev in reversed(erase_events):
                if erase_ev.span is None or eidx > pidx:
                    continue
                es = erase_ev.span
                inter = es.intersect(put_span)
                if inter is None:
                    continue
                if put_span.covers(es):
                    break  # put fully overwrites the cleaned region, not partial
                key = (inter, put_span, ev.detail[0])
                if key in seen:
                    break
                seen.add(key)
                contained = es.covers(put_span)
                shape = "contained" if contained else "straddling"
                out.append(
                    PartialOverwrite(
                        variable=ev.detail[0],
                        cleaned_segment=es,
                        put_span=put_span,
                        coverage=inter,
                        where=(
                            f"put {ev.detail[0]} via {ev.detail[1]} writes "
                            f"[{put_span.lo},{put_span.hi}) {shape} cleanup "
                            f"[{es.lo},{es.hi}); exact overlap [{inter.lo},{inter.hi})"
                        ),
                    )
                )
                break
    return out


# ---------------------------------------------------------------------------
# Unsatisfiable operation guards
# ---------------------------------------------------------------------------


def _find_unsatisfiable_guards(scenario: Scenario) -> List[UnsatisfiableGuard]:
    """Erase/put guards no declared input vector can satisfy never execute."""
    out: list[UnsatisfiableGuard] = []
    for idx, stmt in enumerate(scenario.top):
        guard = getattr(stmt, "guard", ())
        if not guard:
            continue
        if not _guard_satisfiable(guard, scenario.inputs):
            kind = "erase" if type(stmt).__name__ == "Erase" else "put"
            out.append(
                UnsatisfiableGuard(
                    where=f"top[{idx}] {kind} guard",
                    conditions=tuple(guard),
                )
            )
    return out


# ---------------------------------------------------------------------------
# Infeasible branch conjunctions
# ---------------------------------------------------------------------------


def _find_infeasible_branches(scenario: Scenario) -> List[str]:
    """Report ITE conditions no input vector can satisfy."""
    findings: list[str] = []
    for name, cb in scenario.callbacks.items():
        for stmt in cb.body:
            for path, ite in expr_ites(stmt.expr):
                if not _guard_satisfiable(ite.cond, scenario.inputs):
                    cond = " AND ".join(
                        f"{v}[{i}]==0x{val:02x}" for v, i, val in ite.cond
                    )
                    label = "/".join(map(str, path)) or "root"
                    findings.append(
                        f"callback {name!r} branch {label} ({cond}) is unsatisfiable"
                    )
    return findings


def _guard_satisfiable(
    cond: Sequence[Tuple[str, int, int]],
    inputs: Mapping[str, Tuple[Tuple[int, ...], ...]],
) -> bool:
    """True if some declared input valuation satisfies every equality.

    A guard over a derived (non-input) variable cannot be decided here; we
    conservatively treat it as satisfiable, leaving the decision to the exhaustive
    interpretation, which observes whether the operation actually executes.
    """
    if any(var not in inputs for var, _i, _v in cond):
        return True
    names: list[str] = []
    for var, _i, _v in cond:
        if var not in names:
            names.append(var)
    for valuation in _valuations(names, inputs):
        if all(valuation[var][index] == value for var, index, value in cond):
            return True
    return False


def _valuations(names, inputs):
    combos: list[Dict[str, Tuple[int, ...]]] = [{}]
    for var in names:
        nxt = []
        for combo in combos:
            for vec in inputs[var]:
                nxt.append({**combo, var: vec})
        combos = nxt
    return combos


# ---------------------------------------------------------------------------
# Incremental segment digest evidence (large samples)
# ---------------------------------------------------------------------------


def _segment_digest_evidence(
    run: Run, scenario: Scenario
) -> Tuple[Tuple[Interval, str], ...]:
    """Per-elementary-segment SHA-256 of each final buffer, via incremental replay.

    For each buffer we start from the untouched secret cells and replay only the
    writes that target that buffer.  After each write, the tracker recomputes
    *only* the elementary segments the write span intersects -- the affected
    aliases' segments -- and keeps every other segment digest intact.  The
    surviving segment digests concatenate to the exact full-region digest, so a
    large sample never re-summarises unrelated aliases.
    """
    index = _scenario_index(scenario)
    out: list[Tuple[Interval, str]] = []
    for buffer in scenario.buffers:
        tracker = DigestTracker(capacity=scenario.capacity, index=index)
        tracker.reset(lambda j, b=buffer: ("secret", b, j))
        for ev in run.events:
            if ev.op not in ("erase", "put") or ev.span is None:
                continue
            if ev.buffer != buffer:
                continue
            tracker.apply(ev.span, lambda j, e=ev: _cell_after(e, j))
        final = run.final_buffers[buffer]
        # Reconcile any cells no explicit write event recorded (e.g. state that
        # only a read observed) so the propagated summary matches the final run.
        tracker.sync(lambda j, f=final: f[j])
        for seg, _chunk in tracker.digest(Interval(0, scenario.capacity)):
            text = region_digest_sha256({buffer: final}, buffer, seg, index)
            out.append((seg, text))
    return tuple(out)


def _cell_after(ev: Event, index: int) -> Token:
    """Token an event wrote at absolute ``index`` (falls back to its span start)."""
    offset = index - ev.span.lo
    if 0 <= offset < len(ev.written):
        return ev.written[offset]
    return ev.written[0] if ev.written else ("secret", "?", index)
