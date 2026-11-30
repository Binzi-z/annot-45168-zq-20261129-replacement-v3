"""Sealed input model for synthetic publication-guard scenarios.

This module performs **no execution**.  It parses a JSON scenario, validates
it, and canonicalises it into immutable structures.

The modelled guard scrubs dangerous fields of a to-be-published buffer into
*generation-stamped placeholder bytes*.  Every executed ``erase`` starts a new
scrub generation and stamps the bytes it covers with ``placeholder(generation)``.
Writes may travel through local aliases, be bounded to an interval, and be
re-read only after pure-data callbacks return.  All operation guards and
callback branches are conjunctions of pure-data byte equalities.

The proof obligation (checked in :mod:`scrubguard.verify`) is:

    For every public operation, every feasible interpretation publishes only
    bytes whose provenance is the cleanup generation current at that operation.

Feasible interpretations are the cross product of declared secret vectors,
declared input vectors and callback orders.  The checker therefore never
"trusts the graph": a scenario that contains an erase but later overwrites part
of the published interval fails, and a write guarded by branch conditions that
cannot hold together is proven unreachable by enumeration.

Validation performed here
-------------------------

* aliases may only name *declared fictional buffers* -- anything else raises
  :class:`SchemaError`;
* every interval (erase, put, read, publish) stays inside its buffer after the
  alias shift;
* data variables have fixed widths derived from inputs, reads and call results,
  and top-level dataflow is ordered (used only after defined);
* callbacks are pure: they assign only their return variable, read only inputs
  and that return variable, and branch only on inputs;
* callback orders are explicit permutations over the call block.

The canonical form also computes the **elementary segment** partition of the
buffer from every operation boundary and every alias window, so a digest that
spans several aliases is interpreted by exact subintervals rather than
alias-level granularity.
"""

from __future__ import annotations

from dataclasses import dataclass
from itertools import permutations
from typing import Iterable, Mapping, Optional, Sequence, Tuple

PLACEHOLDER_BASE = 0x3C
PLACEHOLDER_STEP = 0x5D


def placeholder(generation: int) -> int:
    """Deterministic placeholder byte for scrub generation ``generation``."""
    return (PLACEHOLDER_BASE + PLACEHOLDER_STEP * generation) & 0xFF


class SchemaError(ValueError):
    """The given input is not a well-formed synthetic scenario."""


# ---------------------------------------------------------------------------
# Intervals and the segment partition
# ---------------------------------------------------------------------------


@dataclass(frozen=True, order=True)
class Interval:
    """A half-open byte interval ``[lo, hi)`` with ``0 <= lo < hi``."""

    lo: int
    hi: int

    def __post_init__(self) -> None:
        if (
            isinstance(self.lo, bool)
            or isinstance(self.hi, bool)
            or not isinstance(self.lo, int)
            or not isinstance(self.hi, int)
        ):
            raise SchemaError("interval bounds must be integers")
        if self.lo < 0 or self.lo >= self.hi:
            raise SchemaError(
                f"interval [{self.lo},{self.hi}) is empty, inverted or negative"
            )

    @property
    def width(self) -> int:
        return self.hi - self.lo

    def overlaps(self, other: "Interval") -> bool:
        return self.lo < other.hi and other.lo < self.hi

    def covers(self, other: "Interval") -> bool:
        return self.lo <= other.lo and other.hi <= self.hi

    def intersect(self, other: "Interval") -> Optional["Interval"]:
        lo = max(self.lo, other.lo)
        hi = min(self.hi, other.hi)
        return Interval(lo, hi) if lo < hi else None

    def iter_bytes(self) -> range:
        return range(self.lo, self.hi)


def split_points(intervals: Iterable[Interval], capacity: int) -> Tuple[int, ...]:
    """Return ``{0, capacity} U {lo, hi}`` sorted, clipped to the buffer."""
    points = {0, capacity}
    for iv in intervals:
        if 0 <= iv.lo <= capacity:
            points.add(iv.lo)
        if 0 <= iv.hi <= capacity:
            points.add(iv.hi)
    return tuple(sorted(points))


def segments(points: Sequence[int]) -> Tuple[Interval, ...]:
    """Turn ordered split points into consecutive non-empty intervals."""
    return tuple(Interval(a, b) for a, b in zip(points, points[1:]) if a < b)


# ---------------------------------------------------------------------------
# Pure-data expressions
# ---------------------------------------------------------------------------


class Expr:
    """Base class for byte-valued pure-data expressions."""

    __slots__ = ()

    def reads(self) -> Tuple[Tuple[str, int], ...]:
        """``(variable, index)`` reads performed, in evaluation order."""
        raise NotImplementedError


@dataclass(frozen=True)
class Atom(Expr):
    """Read one byte of a data variable."""

    var: str
    index: int

    def reads(self) -> Tuple[Tuple[str, int], ...]:
        return ((self.var, self.index),)


@dataclass(frozen=True)
class Lit(Expr):
    """A constant byte."""

    value: int

    def reads(self) -> Tuple[Tuple[str, int], ...]:
        return ()


@dataclass(frozen=True)
class ITE(Expr):
    """Pure-data branch; ``cond`` is a non-empty conjunction of byte equalities."""

    cond: Tuple[Tuple[str, int, int], ...]
    then: Expr
    other: Expr

    def reads(self) -> Tuple[Tuple[str, int], ...]:
        out = [(var, index) for var, index, _ in self.cond]
        out.extend(self.then.reads())
        out.extend(self.other.reads())
        return tuple(out)

    def cond_vars(self) -> Tuple[str, ...]:
        seen: list[str] = []
        for var, _index, _value in self.cond:
            if var not in seen:
                seen.append(var)
        return tuple(seen)


def expr_ites(expr: Expr) -> Tuple[Tuple[Tuple[int, ...], ITE], ...]:
    """All ``ITE`` nodes of an expression with a stable path, outermost first."""

    def walk(node: Expr, path: Tuple[int, ...]):
        if isinstance(node, ITE):
            yield path, node
            yield from walk(node.then, path + (0,))
            yield from walk(node.other, path + (1,))

    return tuple(walk(expr, ()))


Guard = Tuple[Tuple[str, int, int], ...]


# ---------------------------------------------------------------------------
# Instructions
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Read:
    """Copy ``length`` bytes from ``src`` (buffer/alias) at ``start`` into ``dst``."""

    dst: str
    src: str
    start: int
    length: int


@dataclass(frozen=True)
class Asg:
    """Assign one byte of a data variable from a pure expression."""

    dst: str
    index: int
    expr: Expr


@dataclass(frozen=True)
class Put:
    """Write data variable ``src`` into a buffer through ``alias`` at ``start``.

    Executes only when ``guard`` holds for the current data valuation.
    """

    alias: str
    src: str
    start: int
    guard: Guard = ()


@dataclass(frozen=True)
class Erase:
    """Narrow scrub of ``[start, stop)`` through an alias; stamps a new generation.

    Executes only when ``guard`` holds.
    """

    alias: str
    start: int
    stop: int
    guard: Guard = ()


@dataclass(frozen=True)
class Call:
    """Invoke a pure-data callback, binding its returned bytes to ``dst``."""

    target: str
    dst: str


@dataclass(frozen=True)
class Pub:
    """A public operation over buffer interval ``[start, start+length)``."""

    src: str
    start: int
    length: int


Stmt = Read | Asg | Put | Erase | Call | Pub


@dataclass(frozen=True)
class Callback:
    """A pure-data callback returning a ``width``-byte data variable."""

    name: str
    width: int
    returns: str
    body: Tuple[Asg, ...]


# ---------------------------------------------------------------------------
# Scenario
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Scenario:
    capacity: int
    buffers: Tuple[str, ...]
    aliases: Mapping[str, Tuple[str, int]]
    secrets: Mapping[str, Tuple[Tuple[int, ...], ...]]
    inputs: Mapping[str, Tuple[Tuple[int, ...], ...]]
    callbacks: Mapping[str, Callback]
    top: Tuple[Stmt, ...]
    paths: Tuple[Tuple[int, ...], ...]
    call_slots: Tuple[int, ...]
    call_width: int
    data_widths: Mapping[str, int]
    segments: Tuple[Interval, ...]

    # -- convenience -------------------------------------------------------

    def alias_target(self, name: str) -> Tuple[str, int]:
        """``(buffer, shift)`` for a buffer or alias name."""
        if name in self.buffers:
            return name, 0
        if name in self.aliases:
            return self.aliases[name]
        raise SchemaError(f"{name!r} is neither a buffer nor an alias")

    def alias_names(self, buffer: str) -> Tuple[str, ...]:
        return tuple(
            name for name, (buf, _s) in self.aliases.items() if buf == buffer
        )

    def alias_window(self, name: str) -> Tuple[str, Interval]:
        buf, shift = self.alias_target(name)
        return buf, Interval(shift, self.capacity)

    def aliases_covering(self, buffer: str, segment: Interval) -> Tuple[str, ...]:
        """Aliases (plus the buffer itself) whose window exactly covers a segment."""
        names = [name for name in self.alias_names(buffer)
                 if self.alias_window(name)[1].covers(segment)]
        return tuple(names) if names else (buffer,)

    def is_buffer_like(self, name: str) -> bool:
        return name in self.buffers or name in self.aliases

    @property
    def callback_names(self) -> Tuple[str, ...]:
        return tuple(self.callbacks)

    def secret_choices(self) -> Tuple[Tuple[int, ...], ...]:
        combos: list[Tuple[int, ...]] = [()]
        for name in self.buffers:
            combos = [
                combo + (idx,)
                for combo in combos
                for idx in range(len(self.secrets[name]))
            ]
        return tuple(combos)

    def input_choices(self) -> Tuple[Tuple[int, ...], ...]:
        combos: list[Tuple[int, ...]] = [()]
        for name in self.inputs:
            combos = [
                combo + (idx,)
                for combo in combos
                for idx in range(len(self.inputs[name]))
            ]
        return tuple(combos)

    @property
    def interpretation_count(self) -> int:
        return (
            len(self.secret_choices())
            * len(self.input_choices())
            * len(self.paths)
        )

    @classmethod
    def from_json(cls, raw: Mapping) -> "Scenario":
        if not isinstance(raw, Mapping):
            raise SchemaError("scenario must be a JSON object")
        return seal(_parse(raw))


# ---------------------------------------------------------------------------
# JSON parsing
# ---------------------------------------------------------------------------


def _expr_from_json(raw: object) -> Expr:
    if not isinstance(raw, Mapping):
        raise SchemaError(f"expression must be an object, got {raw!r}")
    keys = set(raw)
    if keys == {"var", "index"}:
        return Atom(raw["var"], raw["index"])
    if keys == {"const"}:
        return Lit(raw["const"])
    if keys == {"ite", "then", "else"}:
        cond = raw["ite"]
        if not isinstance(cond, Sequence) or isinstance(cond, (str, bytes)) or not cond:
            raise SchemaError("ite condition must be a non-empty list")
        return ITE(
            tuple(_cond_pair(p) for p in cond),
            _expr_from_json(raw["then"]),
            _expr_from_json(raw["else"]),
        )
    raise SchemaError(f"unrecognised expression keys: {sorted(keys)}")


def _cond_pair(raw: object) -> Tuple[str, int, int]:
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)) or len(raw) != 3:
        raise SchemaError(f"branch condition must be [var, index, value], got {raw!r}")
    var, index, value = raw
    return var, index, value


def _guard_from_json(raw: object) -> Guard:
    if raw is None:
        return ()
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)):
        raise SchemaError("guard must be a list of conditions")
    return tuple(_cond_pair(p) for p in raw)


def _stmt_from_json(raw: object) -> Stmt:
    if not isinstance(raw, Mapping) or len(raw) != 1:
        raise SchemaError(f"statement must be a single-key object, got {raw!r}")
    ((op, body),) = raw.items()
    if isinstance(body, Mapping) and op in ("erase", "put"):
        fields = dict(body)
        guard = _guard_from_json(fields.pop("guard", None))
        if op == "erase":
            return Erase(
                _get(fields, "alias", op), _get(fields, "start", op),
                _get(fields, "stop", op), guard,
            )
        return Put(
            _get(fields, "alias", op), _get(fields, "src", op),
            _get(fields, "start", op), guard,
        )
    if op == "read":
        return Read(*_unpack(body, 4, op))
    if op == "asg":
        dst, index, expr = _unpack(body, 3, op)
        return Asg(dst, index, _expr_from_json(expr))
    if op == "put":
        return Put(*_unpack(body, 3, op))
    if op == "erase":
        return Erase(*_unpack(body, 3, op))
    if op == "call":
        return Call(*_unpack(body, 2, op))
    if op == "pub":
        return Pub(*_unpack(body, 3, op))
    raise SchemaError(f"unknown instruction {op!r}")


def _get(fields: Mapping, key: str, op: str):
    if key not in fields:
        raise SchemaError(f"{op} is missing field {key!r}")
    return fields[key]


def _unpack(body: object, size: int, op: str) -> Tuple:
    if not isinstance(body, Sequence) or isinstance(body, (str, bytes)):
        raise SchemaError(f"{op} body must be a {size}-element list")
    if len(body) != size:
        raise SchemaError(f"{op} needs {size} fields, got {len(body)}")
    return tuple(body)


def _parse(raw: Mapping) -> dict:
    buffers = raw.get("buffers", ())
    if not isinstance(buffers, Sequence) or isinstance(buffers, (str, bytes)):
        raise SchemaError("buffers must be a list")

    aliases_raw = raw.get("aliases", {})
    if not isinstance(aliases_raw, Mapping):
        raise SchemaError("aliases must be an object")
    aliases = {}
    for name, spec in aliases_raw.items():
        if (
            not isinstance(spec, Sequence)
            or isinstance(spec, (str, bytes))
            or len(spec) != 2
        ):
            raise SchemaError(f"alias {name!r} must be [buffer, shift]")
        aliases[name] = (spec[0], spec[1])

    def vectors(obj: object, what: str) -> dict:
        if not isinstance(obj, Mapping):
            raise SchemaError(f"{what} must be an object")
        return {name: tuple(tuple(vec) for vec in vs) for name, vs in obj.items()}

    callbacks = {}
    callbacks_raw = raw.get("callbacks", {})
    if not isinstance(callbacks_raw, Mapping):
        raise SchemaError("callbacks must be an object")
    for name, spec in callbacks_raw.items():
        if not isinstance(spec, Mapping):
            raise SchemaError(f"callback {name!r} must be an object")
        callbacks[name] = {
            "width": spec.get("width"),
            "returns": spec.get("returns", "ret"),
            "body": tuple(_stmt_from_json(s) for s in spec.get("body", ())),
        }

    top = tuple(_stmt_from_json(s) for s in raw.get("top", ()))
    paths_raw = raw.get("paths")
    paths = None if paths_raw is None else tuple(tuple(p) for p in paths_raw)
    return {
        "capacity": raw.get("capacity"),
        "buffers": tuple(buffers),
        "aliases": aliases,
        "inputs": vectors(raw.get("inputs", {}), "inputs"),
        "secrets": vectors(raw.get("secrets", {}), "secrets"),
        "callbacks": callbacks,
        "top": top,
        "paths": paths,
    }


# ---------------------------------------------------------------------------
# Sealing / validation
# ---------------------------------------------------------------------------


def seal(parsed: Mapping) -> Scenario:
    """Validate and canonicalise a parsed scenario."""
    capacity = parsed["capacity"]
    if isinstance(capacity, bool) or not isinstance(capacity, int) or capacity <= 0:
        raise SchemaError("capacity must be a positive integer")

    buffers = tuple(parsed["buffers"])
    if not buffers:
        raise SchemaError("at least one fictional buffer is required")
    if len(set(buffers)) != len(buffers):
        raise SchemaError("buffer names must be unique")
    for name in buffers:
        if not isinstance(name, str) or not name:
            raise SchemaError("buffer names must be non-empty strings")

    aliases = dict(parsed["aliases"])
    for name, (buf, shift) in aliases.items():
        if not isinstance(name, str) or not name:
            raise SchemaError("alias names must be non-empty strings")
        if name in buffers:
            raise SchemaError(f"alias {name!r} shadows a declared buffer")
        if not isinstance(buf, str) or buf not in buffers:
            raise SchemaError(
                f"alias {name!r} refers to {buf!r}, which is not a declared "
                "fictional buffer"
            )
        if isinstance(shift, bool) or not isinstance(shift, int):
            raise SchemaError(f"alias {name!r} shift must be an integer")
        if shift < 0 or shift >= capacity:
            raise SchemaError(
                f"alias {name!r} shift {shift} lies outside the fictional buffer"
            )

    secrets = dict(parsed["secrets"])
    for buf in buffers:
        vectors = secrets.get(buf)
        if not vectors:
            raise SchemaError(f"buffer {buf!r} needs at least one secret vector")
        for vec in vectors:
            if len(vec) != capacity:
                raise SchemaError(
                    f"secret vector for {buf!r} has width {len(vec)}, "
                    f"expected {capacity}"
                )
            _check_bytes(vec, f"secret vector for {buf!r}")
    extra = set(secrets) - set(buffers)
    if extra:
        raise SchemaError(f"secrets declared for undeclared buffers: {sorted(extra)}")

    inputs = dict(parsed["inputs"])
    for name, vectors in inputs.items():
        if not isinstance(name, str) or not name:
            raise SchemaError("input names must be non-empty strings")
        if name in buffers or name in aliases:
            raise SchemaError(f"input {name!r} shadows a buffer/alias")
        if not vectors:
            raise SchemaError(f"input {name!r} needs at least one value vector")
        width = len(vectors[0])
        if width == 0:
            raise SchemaError(f"input {name!r} vectors must be non-empty")
        for vec in vectors:
            if len(vec) != width:
                raise SchemaError(f"input {name!r} vectors differ in width")
            _check_bytes(vec, f"input {name!r}")
    input_widths = {name: len(vs[0]) for name, vs in inputs.items()}

    raw_callbacks = dict(parsed["callbacks"])
    for name in raw_callbacks:
        if not isinstance(name, str) or not name:
            raise SchemaError("callback names must be non-empty strings")
        if name in buffers or name in aliases or name in inputs:
            raise SchemaError(f"callback {name!r} shadows another name")

    widths = {name: spec["width"] for name, spec in raw_callbacks.items()}
    for name, width in widths.items():
        if isinstance(width, bool) or not isinstance(width, int) or width <= 0:
            raise SchemaError(f"callback {name!r} needs a positive integer width")
    if raw_callbacks:
        distinct = set(widths.values())
        if len(distinct) != 1:
            raise SchemaError(
                "all callbacks must share one width so their order can permute"
            )
        call_width = distinct.pop()
    else:
        call_width = 0

    # Shared data variables: inputs, bounded reads, callback results.
    data_widths = dict(input_widths)
    for stmt in parsed["top"]:
        if isinstance(stmt, Read):
            if stmt.dst in input_widths:
                raise SchemaError(f"read destination {stmt.dst!r} shadows an input")
            if stmt.dst in data_widths and data_widths[stmt.dst] != stmt.length:
                raise SchemaError(f"read {stmt.dst!r} width conflicts")
            data_widths[stmt.dst] = stmt.length
        elif isinstance(stmt, Call):
            if stmt.dst in input_widths:
                raise SchemaError(f"call destination {stmt.dst!r} shadows an input")
            if stmt.dst in data_widths and data_widths[stmt.dst] != call_width:
                raise SchemaError(f"call result {stmt.dst!r} width conflicts")
            data_widths[stmt.dst] = call_width

    callbacks: dict[str, Callback] = {}
    for name, spec in raw_callbacks.items():
        returns = spec["returns"]
        if not isinstance(returns, str) or not returns:
            raise SchemaError(f"callback {name!r} needs a return variable")
        body = tuple(spec["body"])
        _validate_callback(name, body, returns, call_width, input_widths)
        callbacks[name] = Callback(
            name=name, width=call_width, returns=returns, body=body
        )

    top = tuple(parsed["top"])
    call_slots = _validate_top(
        top, inputs, data_widths, buffers, aliases, capacity, callbacks
    )

    n_slots = len(call_slots)
    if callbacks and n_slots != len(callbacks):
        raise SchemaError(
            f"top level has {n_slots} call slots for {len(callbacks)} callbacks"
        )
    if not callbacks and n_slots:
        raise SchemaError("top level calls a callback but none are declared")
    if call_slots and tuple(call_slots) != tuple(
        range(call_slots[0], call_slots[-1] + 1)
    ):
        raise SchemaError("callback slots must form one contiguous block")

    paths = parsed["paths"]
    if paths is None:
        paths = tuple(permutations(range(n_slots)))
    else:
        checked = []
        for path in paths:
            if sorted(path) != list(range(n_slots)):
                raise SchemaError(
                    f"callback order {tuple(path)!r} is not a permutation of "
                    f"{n_slots} callback slots"
                )
            checked.append(tuple(path))
        paths = tuple(checked)

    ivs = _collect_intervals(top, buffers, aliases, capacity, data_widths)
    pts = split_points(ivs, capacity)

    return Scenario(
        capacity=capacity,
        buffers=buffers,
        aliases=aliases,
        secrets=secrets,
        inputs=inputs,
        callbacks=callbacks,
        top=top,
        paths=paths,
        call_slots=tuple(call_slots),
        call_width=call_width,
        data_widths=data_widths,
        segments=segments(pts),
    )


def _check_bytes(vec: Iterable[int], where: str) -> None:
    for b in vec:
        if isinstance(b, bool) or not isinstance(b, int) or not (0 <= b <= 255):
            raise SchemaError(f"{where} contains non-byte value {b!r}")


def _validate_callback(name, body, returns, width, input_widths) -> None:
    if not body:
        raise SchemaError(f"callback {name!r} needs a non-empty body")
    if returns in input_widths:
        raise SchemaError(f"callback {name!r} returns an input variable")
    visible = dict(input_widths)
    visible[returns] = width
    for stmt in body:
        if not isinstance(stmt, Asg):
            raise SchemaError(
                f"callback {name!r} may contain only assignments, got "
                f"{type(stmt).__name__}"
            )
        if stmt.dst != returns:
            raise SchemaError(
                f"callback {name!r} assigns {stmt.dst!r}; only its return "
                f"variable {returns!r} is writable"
            )
        if isinstance(stmt.index, bool) or not isinstance(stmt.index, int):
            raise SchemaError(f"callback {name!r} assignment index must be an int")
        if stmt.index < 0 or stmt.index >= width:
            raise SchemaError(f"callback {name!r} assignment index out of range")
        _check_expr(
            stmt.expr,
            visible,
            branch_vars=set(input_widths),
            where=f"callback {name!r}",
        )


def _validate_top(top, inputs, data_widths, buffers, aliases, capacity, callbacks):
    call_slots: list[int] = []
    targets: list[str] = []
    defined = set(inputs)
    for i, stmt in enumerate(top):
        if isinstance(stmt, Read):
            _validate_read(stmt, buffers, aliases, capacity)
            defined.add(stmt.dst)
        elif isinstance(stmt, Asg):
            if stmt.dst in inputs:
                raise SchemaError("top level may not overwrite an input variable")
            if stmt.dst not in defined:
                raise SchemaError(f"top level assigns {stmt.dst!r} before definition")
            _validate_asg(stmt, data_widths, defined, defined, where="top level")
        elif isinstance(stmt, Put):
            if stmt.src not in defined:
                raise SchemaError(f"put source {stmt.src!r} is not defined yet")
            _validate_put(stmt, data_widths, buffers, aliases, capacity)
            _validate_guard(stmt.guard, data_widths, defined, "put guard")
        elif isinstance(stmt, Erase):
            _validate_erase(stmt, buffers, aliases, capacity)
            _validate_guard(stmt.guard, data_widths, defined, "erase guard")
        elif isinstance(stmt, Call):
            if stmt.target not in callbacks:
                raise SchemaError(f"top level calls unknown callback {stmt.target!r}")
            defined.add(stmt.dst)
            call_slots.append(i)
            targets.append(stmt.target)
        elif isinstance(stmt, Pub):
            _validate_pub(stmt, buffers, aliases, capacity)
        else:  # pragma: no cover
            raise SchemaError(f"unknown top-level instruction {stmt!r}")
    if targets and sorted(targets) != sorted(callbacks):
        raise SchemaError(
            "the multiset of call targets must equal the declared callbacks"
        )
    return call_slots


def _validate_guard(guard, widths, defined, where) -> None:
    if not isinstance(guard, tuple):
        raise SchemaError(f"{where} must be a tuple of conditions")
    for item in guard:
        if not (isinstance(item, tuple) and len(item) == 3):
            raise SchemaError(f"{where} entries must be (var, index, value)")
        var, index, value = item
        if var not in widths:
            raise SchemaError(f"{where} reads unknown {var!r}")
        if var not in defined:
            raise SchemaError(f"{where} reads {var!r} before definition")
        if (
            isinstance(index, bool)
            or not isinstance(index, int)
            or not (0 <= index < widths[var])
        ):
            raise SchemaError(f"{where} index out of range")
        if isinstance(value, bool) or not isinstance(value, int) or not (
            0 <= value <= 255
        ):
            raise SchemaError(f"{where} value must be a byte")


def _validate_span(start, stop, shift, capacity, where) -> None:
    if isinstance(start, bool) or not isinstance(start, int):
        raise SchemaError(f"{where} start must be an integer")
    if isinstance(stop, bool) or not isinstance(stop, int):
        raise SchemaError(f"{where} stop must be an integer")
    if start < 0 or stop <= start:
        raise SchemaError(f"{where} needs 0 <= start < stop")
    if start + shift < 0 or stop + shift > capacity:
        raise SchemaError(f"{where} leaves the fictional buffer")


def _validate_window(start, length, shift, capacity, where) -> None:
    if isinstance(start, bool) or not isinstance(start, int):
        raise SchemaError(f"{where} start must be an integer")
    if isinstance(length, bool) or not isinstance(length, int):
        raise SchemaError(f"{where} length must be an integer")
    if start < 0 or length <= 0:
        raise SchemaError(f"{where} needs 0 <= start and positive length")
    if start + shift < 0 or start + length + shift > capacity:
        raise SchemaError(f"{where} leaves the fictional buffer")


def _resolve(name, buffers, aliases) -> Tuple[str, int]:
    if name in buffers:
        return name, 0
    if name in aliases:
        return aliases[name]
    raise SchemaError(f"{name!r} is not a declared fictional buffer/alias")


def _is_buffer_like(name, buffers, aliases) -> bool:
    return name in buffers or name in aliases


def _validate_read(stmt, buffers, aliases, capacity) -> None:
    if not _is_buffer_like(stmt.src, buffers, aliases):
        raise SchemaError(f"read source {stmt.src!r} must be a buffer/alias")
    if _is_buffer_like(stmt.dst, buffers, aliases):
        raise SchemaError("read destination may not shadow a buffer/alias")
    _buf, shift = _resolve(stmt.src, buffers, aliases)
    _validate_window(stmt.start, stmt.length, shift, capacity, "read")


def _validate_asg(stmt, widths, branch_vars, defined, where) -> None:
    if stmt.dst not in widths:
        raise SchemaError(f"{where} assigns unknown variable {stmt.dst!r}")
    if isinstance(stmt.index, bool) or not isinstance(stmt.index, int):
        raise SchemaError(f"{where} assignment index must be an integer")
    if stmt.index < 0 or stmt.index >= widths[stmt.dst]:
        raise SchemaError(f"{where} assignment index out of range")
    _check_expr(stmt.expr, widths, branch_vars, where, defined=defined)


def _check_expr(expr, widths, branch_vars, where, defined=None) -> None:
    if isinstance(expr, Atom):
        if expr.var not in widths:
            raise SchemaError(f"{where} expression reads unknown {expr.var!r}")
        if defined is not None and expr.var not in defined:
            raise SchemaError(f"{where} reads {expr.var!r} before definition")
        if (
            isinstance(expr.index, bool)
            or not isinstance(expr.index, int)
            or not (0 <= expr.index < widths[expr.var])
        ):
            raise SchemaError(f"{where} expression index out of range")
        return
    if isinstance(expr, Lit):
        if isinstance(expr.value, bool) or not isinstance(expr.value, int) or not (
            0 <= expr.value <= 255
        ):
            raise SchemaError(f"{where} literal must be a byte")
        return
    if isinstance(expr, ITE):
        if not expr.cond:
            raise SchemaError(f"{where} branch condition must be non-empty")
        for var, index, value in expr.cond:
            if var not in widths:
                raise SchemaError(f"{where} branch reads unknown {var!r}")
            if var not in branch_vars:
                raise SchemaError(
                    f"{where} branches on {var!r}; branch conditions must "
                    "reference data variables visible to the callback"
                )
            if (
                isinstance(index, bool)
                or not isinstance(index, int)
                or not (0 <= index < widths[var])
            ):
                raise SchemaError(f"{where} branch index out of range")
            if isinstance(value, bool) or not isinstance(value, int) or not (
                0 <= value <= 255
            ):
                raise SchemaError(f"{where} branch literal must be a byte")
        _check_expr(expr.then, widths, branch_vars, where, defined)
        _check_expr(expr.other, widths, branch_vars, where, defined)
        return
    raise SchemaError(f"{where} has an unknown expression {expr!r}")


def _validate_put(stmt, widths, buffers, aliases, capacity) -> None:
    if not _is_buffer_like(stmt.alias, buffers, aliases):
        raise SchemaError(f"put alias {stmt.alias!r} is not a buffer/alias")
    if stmt.src not in widths:
        raise SchemaError(f"put source {stmt.src!r} is unknown")
    _buf, shift = _resolve(stmt.alias, buffers, aliases)
    _validate_span(stmt.start, stmt.start + widths[stmt.src], shift, capacity, "put")


def _validate_erase(stmt, buffers, aliases, capacity) -> None:
    if not _is_buffer_like(stmt.alias, buffers, aliases):
        raise SchemaError(f"erase alias {stmt.alias!r} is not a buffer/alias")
    _buf, shift = _resolve(stmt.alias, buffers, aliases)
    _validate_span(stmt.start, stmt.stop, shift, capacity, "erase")


def _validate_pub(stmt, buffers, aliases, capacity) -> None:
    if not _is_buffer_like(stmt.src, buffers, aliases):
        raise SchemaError(f"publication source {stmt.src!r} must be a buffer/alias")
    _buf, shift = _resolve(stmt.src, buffers, aliases)
    _validate_window(stmt.start, stmt.length, shift, capacity, "pub")


def _collect_intervals(top, buffers, aliases, capacity, widths):
    ivs: list[Interval] = []
    for stmt in top:
        if isinstance(stmt, Erase):
            _buf, shift = _resolve(stmt.alias, buffers, aliases)
            ivs.append(Interval(stmt.start + shift, stmt.stop + shift))
        elif isinstance(stmt, Put):
            _buf, shift = _resolve(stmt.alias, buffers, aliases)
            width = widths.get(stmt.src, 1)
            ivs.append(Interval(stmt.start + shift, stmt.start + width + shift))
        elif isinstance(stmt, Pub):
            _buf, shift = _resolve(stmt.src, buffers, aliases)
            ivs.append(Interval(stmt.start + shift, stmt.start + stmt.length + shift))
        elif isinstance(stmt, Read):
            _buf, shift = _resolve(stmt.src, buffers, aliases)
            ivs.append(Interval(stmt.start + shift, stmt.start + stmt.length + shift))
    for _name, (_buf, shift) in aliases.items():
        ivs.append(Interval(shift, capacity))
    return ivs
