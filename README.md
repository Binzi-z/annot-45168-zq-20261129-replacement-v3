# scrubguard — offline publication-guard checker

An offline checker for a *synthetic* publication guard. The guard scrubs
dangerous fields of a to-be-published buffer into **generation-stamped
placeholder bytes**; writes may travel through local aliases, be bounded to an
interval, and be re-read only after pure-data callbacks return. The checker
interprets the scenario and proves, for every public operation and every
feasible interpretation, that published bytes carry the **current** scrub
generation.

There is no real buffer pool, no runnable vulnerability, and no networking.
Buffers are fictional and every operation is interpreted on abstract provenance
tokens.

## What is proven

For each public operation, under **every** feasible interpretation (the cross
product of declared secret vectors, declared input vectors, and callback
orders):

> every published byte is a `("clean", G)` token, where `G` is the scrub
> generation current at that operation.

This is stronger than "an erase node appears in the program graph":

* a partial erase that leaves part of the window unscrubbed **fails**;
* a callback-driven write that only partially covers cleanup, or reintroduces a
  pre-scrub snapshot, **fails** even though an erase ran earlier;
* a write whose guard cannot hold together under any input never executes, and
  is not credited as cleanup.

The checker also produces the artefacts the task asks for:

* **shortest backward source** — the minimal trace slice explaining each
  publish: the erase(s) that stamped the current generation, or the write that
  reintroduced a leak, ending at the publish;
* **two indistinguishable interpretations** — two distinct feasible runs that
  publish identical bytes (same generation, same exact token sequence), proving
  the public output distinguishes nothing;
* **duplicate cleanup** — overlapping erases reported with the surviving (later)
  generation;
* **cross-boundary partial overwrite** — a put that intersects cleanup without
  fully covering it, reported on the **exact subinterval**;
* **infeasible branch conditions** — conjunctions no input satisfies, reported
  as dead and never credited;
* **per-segment digest** — a lossless summary keyed by the scenario's
  elementary segments.

## Shared variables and exact subintervals

Constraints share one variable space: inputs, bounded reads and callback results
are all data variables with fixed widths. The canonical form partitions the
buffer at **every** operation boundary and **every** alias window, so a digest
that spans several aliases is read back per **exact subinterval**, never at
alias-level granularity. The incremental digest tracker updates only the
elementary segments an update intersects (the affected aliases) and keeps every
other segment digest intact; concatenating them reproduces the exact full-region
digest.

## Scenario schema

```jsonc
{
  "capacity": 6,
  "buffers": ["frame"],                       // fictional buffers
  "aliases": {                                // alias -> [declared buffer, shift]
    "full":  ["frame", 0],
    "inner": ["frame", 2]                     // alias names may ONLY point at
  },                                          //   declared fictional buffers
  "secrets": {                                // >=1 full-width vector per buffer
    "frame": [[17,34,51,68,85,102], [9,18,27,36,45,54]]
  },
  "inputs": {                                 // pure-data vectors (finite domain)
    "flag": [[1], [0]]
  },
  "callbacks": {                              // pure data: assign return var only
    "probe": {
      "width": 2,
      "returns": "t",
      "body": [
        {"asg": ["t", 0, {"var": "flag", "index": 0}]},
        {"asg": ["t", 1, {"ite": [["flag", 0, 1]],
                          "then": {"var": "flag", "index": 0},
                          "else": {"const": 0}}]}
      ]
    }
  },
  "top": [                                    // the program
    {"erase": {"alias": "inner", "start": 0, "stop": 2}},
    {"call": ["probe", "t"]},
    {"erase": {"alias": "full", "start": 0, "stop": 6}},
    {"pub": ["full", 0, 6]}
  ],
  "paths": [[0], [0]]                         // optional callback orders
}
```

### Instructions

| instruction | meaning |
|---|---|
| `read [dst, src, start, len]` | snapshot buffer/alias bytes into a data variable |
| `asg [dst, index, expr]` | assign one byte from a pure expression |
| `call [target, dst]` | invoke a pure-data callback, bind its result |
| `erase {alias,start,stop[,guard]}` | narrow scrub; stamps a **new generation** |
| `put {alias,src,start[,guard]}` | write a data variable back into the buffer |
| `pub [src, start, len]` | a public operation |

Expressions: `{"var": v, "index": i}`, `{"const": b}`, and
`{"ite": [[v,i,b], ...], "then": e1, "else": e2}` (a conjunction of byte
equalities).

### Semantics

* Each `erase` increments one global generation; the bytes it covers become
  `("clean", G)`. A later `erase` with a higher `G` supersedes an earlier one
  (duplicate cleanup).
* `read` copies the **current** tokens, so reading after a scrub yields clean
  tokens, and reading before a scrub and writing them back reintroduces secrets.
* A `guard` is a conjunction of byte equalities over data variables; when it
  does not hold the operation is skipped.
* Callbacks are pure: they assign only their return variable, may branch only on
  declared inputs, and never erase/put/publish.

## Running

```powershell
python -m scrubguard scenarios/clean_publish.json      # PASS, exit 0
python -m scrubguard scenarios/partial_erase.json      # FAIL, exit 1
python -m scrubguard scenarios/unknown_alias.json      # schema error, exit 2
python -m scrubguard scenarios/clean_publish.json --json
```

Exit codes: `0` proven clean, `1` invariant violated (counterexample printed),
`2` malformed scenario.

## Tests

```powershell
python -m unittest discover -s tests
```

The suite enumerates small input/callback-order spaces exhaustively, checks
repeated cleanup, cross-boundary partial coverage, infeasible branch
conjunctions, exact-subinterval digest decomposition, and the large-sample path
where an update touches only the affected alias's segments.

## Layout

```
scrubguard/
  model.py     sealed input model, validation, segment partition
  engine.py    exact provenance-token interpreter
  digest.py    exact-subinterval / incremental digest
  verify.py    exhaustive verifier and evidence extraction
  cli.py       command-line front end
scenarios/     fully-specified synthetic programs
tests/         unit tests + programmatic scenario builders
fixture.json   minimal input-shape smoke fixture (see tests/test_fixture.py)
```

`fixture.json` is the small shape fixture shipped with the workspace (intervals
and paths). Fully-specified programs in the checker's schema live under
`scenarios/`.
