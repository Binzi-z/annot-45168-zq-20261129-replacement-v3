"""Exact interpreter with provenance tokens.

Every buffer cell, and every data-variable byte, is a *token* rather than a raw
byte:

``("secret", buffer, absolute_index)``
    An original byte of a fictional buffer.
``("clean", generation)``
    A placeholder byte stamped by the erase that started scrub generation
    ``generation``.
``("const", value)``
    A concrete byte computed by a pure expression.

Concrete bytes are recovered from a token together with one secret valuation.
Reading a buffer snapshots tokens (so a read *after* a scrub yields clean
tokens); writing carries tokens back into cells (so a later read sees exactly
what was written).  A public operation accepts a token only if it is
``("clean", G)`` where ``G`` is the generation current at that operation --
carrying the *current* scrub generation, not merely a byte that happens to
equal a placeholder.

Execution is a big-step interpretation under one ``(secret choice, input
choice, callback order)``.  Operation guards and callback branches are
conjunctions of pure-data byte equalities evaluated over concrete bytes, so a
write guarded by conditions that cannot hold simultaneously never executes.

Each :class:`Run` records a trace of events, which the verifier uses to cite
the shortest backward source of any published cell.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Mapping, Optional, Sequence, Tuple

from .model import (
    Asg,
    Atom,
    Call,
    Callback,
    Erase,
    Expr,
    Guard,
    ITE,
    Interval,
    Lit,
    Pub,
    Put,
    Read,
    Scenario,
    placeholder,
)

Token = Tuple  # ("secret", buf, i) | ("clean", gen) | ("const", value)


def secret_token(buffer: str, index: int) -> Token:
    return ("secret", buffer, index)


def clean_token(generation: int) -> Token:
    return ("clean", generation)


def const_token(value: int) -> Token:
    return ("const", value & 0xFF)


def token_byte(token: Token, secrets: Mapping[str, Sequence[int]]) -> int:
    """Concrete byte of a token under a fixed secret valuation."""
    kind = token[0]
    if kind == "secret":
        return secrets[token[1]][token[2]]
    if kind == "clean":
        return placeholder(token[1])
    return token[1]


def token_is_current_clean(token: Token, generation: int) -> bool:
    return token[0] == "clean" and token[1] == generation


@dataclass(frozen=True)
class Event:
    """One traced step.  ``span`` is absolute when the step touches a buffer.

    ``buffer`` names the fictional buffer a buffer-touching step wrote (or read,
    for reads); ``written`` holds the tokens an erase/put deposited into ``span``,
    so the verifier can replay writes incrementally without re-deriving state.
    """

    op: str
    span: Optional[Interval]
    detail: Tuple = ()
    written: Tuple[Token, ...] = ()
    buffer: Optional[str] = None


@dataclass(frozen=True)
class PubSnapshot:
    position: int
    event_index: int
    buffer: str
    span: Interval
    tokens: Tuple[Token, ...]
    generation: int


@dataclass
class Run:
    secret_choice: Tuple[int, ...]
    input_choice: Tuple[int, ...]
    order: Tuple[int, ...]
    final_buffers: Dict[str, List[Token]]
    events: List[Event] = field(default_factory=list)
    pubs: List[PubSnapshot] = field(default_factory=list)
    generations: Tuple[int, ...] = ()
    secret_bytes: Dict[str, List[int]] = field(default_factory=dict)

    def describe(self) -> str:
        return (
            f"secrets={self.secret_choice} inputs={self.input_choice} "
            f"order={self.order}"
        )


class Engine:
    def __init__(self, scenario: Scenario):
        self.scenario = scenario
        self._capacity = scenario.capacity

    # ------------------------------------------------------------------
    def alias_span(self, alias: str, start: int, stop: int) -> Tuple[str, Interval]:
        buf, shift = self.scenario.alias_target(alias)
        return buf, Interval(start + shift, stop + shift)

    # ------------------------------------------------------------------
    def byte_of(self, token: Token, secrets: Mapping[str, Sequence[int]]) -> int:
        return token_byte(token, secrets)

    def eval_expr(
        self,
        expr: Expr,
        data: Mapping[str, Tuple[Token, ...]],
        secrets: Mapping[str, Sequence[int]],
    ) -> int:
        if isinstance(expr, Lit):
            return expr.value
        if isinstance(expr, Atom):
            return self.byte_of(data[expr.var][expr.index], secrets)
        if isinstance(expr, ITE):
            ok = all(
                self.byte_of(data[var][index], secrets) == value
                for var, index, value in expr.cond
            )
            return self.eval_expr(expr.then if ok else expr.other, data, secrets)
        raise TypeError(f"unknown expression {expr!r}")

    # ------------------------------------------------------------------
    def run_callback(
        self,
        callback: Callback,
        data: Mapping[str, Tuple[Token, ...]],
        secrets: Mapping[str, Sequence[int]],
    ) -> Tuple[Token, ...]:
        result: List[Token] = [const_token(0)] * callback.width
        scratch = dict(data)
        scratch[callback.returns] = tuple(result)
        for stmt in callback.body:
            token = self._assign_token(stmt.expr, scratch, secrets)
            result[stmt.index] = token
            scratch[callback.returns] = tuple(result)
        return tuple(result)

    def _assign_token(
        self,
        expr: Expr,
        data: Mapping[str, Tuple[Token, ...]],
        secrets: Mapping[str, Sequence[int]],
    ) -> Token:
        # A bare variable move preserves provenance; any computed value becomes
        # a concrete constant.
        if isinstance(expr, Atom):
            return data[expr.var][expr.index]
        return const_token(self.eval_expr(expr, data, secrets))

    # ------------------------------------------------------------------
    def run(
        self,
        secret_choice: Sequence[int],
        input_choice: Sequence[int],
        order: Sequence[int],
    ) -> Run:
        s = self.scenario
        secret_bytes: Dict[str, List[int]] = {}
        for name, idx in zip(s.buffers, secret_choice):
            secret_bytes[name] = list(s.secrets[name][idx])

        data: Dict[str, Tuple[Token, ...]] = {}
        for name, idx in zip(tuple(s.inputs), input_choice):
            data[name] = tuple(const_token(b) for b in s.inputs[name][idx])

        cells: Dict[str, List[Token]] = {
            buf: [secret_token(buf, i) for i in range(self._capacity)]
            for buf in s.buffers
        }
        run = Run(
            secret_choice=tuple(secret_choice),
            input_choice=tuple(input_choice),
            order=tuple(order),
            final_buffers=cells,
            secret_bytes=secret_bytes,
        )
        self._emit(run, Event("init", Interval(0, self._capacity), ()))

        generation = 0
        gens: List[int] = []
        pub_position = 0
        call_slots = s.call_slots
        if call_slots:
            start, end = call_slots[0], call_slots[-1] + 1
        else:
            start = end = -1

        for i, stmt in enumerate(s.top):
            if call_slots and i == start:
                for slot in order:
                    call = s.top[start + slot]
                    assert isinstance(call, Call)
                    data[call.dst] = self.run_callback(
                        s.callbacks[call.target], data, secret_bytes
                    )
                    self._emit(run, Event("callback", None, (call.target, call.dst)))
                continue
            if call_slots and start <= i < end:
                continue

            if isinstance(stmt, Erase):
                if not self._holds(stmt.guard, data, secret_bytes):
                    continue
                buf, span = self.alias_span(stmt.alias, stmt.start, stmt.stop)
                generation += 1
                gens.append(generation)
                written = tuple(clean_token(generation) for _ in span.iter_bytes())
                for j in span.iter_bytes():
                    cells[buf][j] = clean_token(generation)
                self._emit(
                    run,
                    Event("erase", span, (generation, stmt.alias), written, buf),
                )
            elif isinstance(stmt, Read):
                buf, span = self.alias_span(
                    stmt.src, stmt.start, stmt.start + stmt.length
                )
                data[stmt.dst] = tuple(cells[buf][j] for j in span.iter_bytes())
                self._emit(run, Event("read", span, (stmt.dst, stmt.src)))
            elif isinstance(stmt, Asg):
                target = list(data[stmt.dst])
                target[stmt.index] = self._assign_token(
                    stmt.expr, data, secret_bytes
                )
                data[stmt.dst] = tuple(target)
                self._emit(run, Event("assign", None, (stmt.dst, stmt.index)))
            elif isinstance(stmt, Put):
                if not self._holds(stmt.guard, data, secret_bytes):
                    continue
                buf, span = self.alias_span(
                    stmt.alias, stmt.start, stmt.start + len(data[stmt.src])
                )
                written = tuple(data[stmt.src][offset] for offset in range(span.width))
                for offset, j in enumerate(span.iter_bytes()):
                    cells[buf][j] = data[stmt.src][offset]
                self._emit(
                    run, Event("put", span, (stmt.src, stmt.alias), written, buf)
                )
            elif isinstance(stmt, Pub):
                buf, span = self.alias_span(
                    stmt.src, stmt.start, stmt.start + stmt.length
                )
                tokens = tuple(cells[buf][j] for j in span.iter_bytes())
                event_index = len(run.events)
                run.pubs.append(
                    PubSnapshot(
                        position=pub_position,
                        event_index=event_index,
                        buffer=buf,
                        span=span,
                        tokens=tokens,
                        generation=generation,
                    )
                )
                pub_position += 1
                self._emit(run, Event("pub", span, (generation, buf)))
            else:  # pragma: no cover
                raise TypeError(f"unknown instruction {stmt!r}")

        run.generations = tuple(gens)
        return run

    def _holds(
        self,
        guard: Guard,
        data: Mapping[str, Tuple[Token, ...]],
        secrets: Mapping[str, Sequence[int]],
    ) -> bool:
        return all(
            self.byte_of(data[var][index], secrets) == value
            for var, index, value in guard
        )

    @staticmethod
    def _emit(run: Run, event: Event) -> None:
        run.events.append(event)

    def interpretations(self):
        s = self.scenario
        for secret_choice in s.secret_choices():
            for input_choice in s.input_choices():
                for order in s.paths:
                    yield secret_choice, input_choice, order


def execute(scenario: Scenario):
    engine = Engine(scenario)
    return [
        engine.run(secret_choice, input_choice, order)
        for secret_choice, input_choice, order in engine.interpretations()
    ]
