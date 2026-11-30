"""Offline checker for a synthetic publication guard.

The guard scrubs dangerous fields of a to-be-published buffer into
generation-stamped placeholder bytes.  Writes may travel through local
aliases, be bounded to an interval, and be re-read only after pure-data
callbacks return.  This package interprets the synthetic instruction language
and proves, for every public operation and every feasible interpretation,
that published bytes carry the *current* scrub generation.

There is no real buffer pool, no runnable vulnerability, and no networking:
buffers are fictional and every operation is interpreted on abstract
provenance tokens.
"""

from .digest import DigestIndex, DigestTracker, region_digest, region_digest_sha256
from .engine import (
    Engine,
    Event,
    PubSnapshot,
    Run,
    clean_token,
    const_token,
    execute,
    secret_token,
    token_byte,
)
from .model import (
    Asg,
    Atom,
    Call,
    Callback,
    Erase,
    Expr,
    Guard,
    Interval,
    ITE,
    Lit,
    Pub,
    Put,
    Read,
    Scenario,
    SchemaError,
    placeholder,
)
from .verify import (
    CheckResult,
    DuplicateCleanup,
    IndistinguishablePair,
    OriginStep,
    PartialOverwrite,
    PublicResult,
    UnsatisfiableGuard,
    check_scenario,
)

__version__ = "1.0.0"

__all__ = [
    "Asg",
    "Atom",
    "Call",
    "Callback",
    "Erase",
    "Expr",
    "Guard",
    "Interval",
    "ITE",
    "Lit",
    "Pub",
    "Put",
    "Read",
    "Scenario",
    "SchemaError",
    "placeholder",
    "Engine",
    "Event",
    "PubSnapshot",
    "Run",
    "clean_token",
    "const_token",
    "execute",
    "secret_token",
    "token_byte",
    "DigestIndex",
    "DigestTracker",
    "region_digest",
    "region_digest_sha256",
    "CheckResult",
    "DuplicateCleanup",
    "IndistinguishablePair",
    "OriginStep",
    "PartialOverwrite",
    "PublicResult",
    "UnsatisfiableGuard",
    "check_scenario",
    "__version__",
]
