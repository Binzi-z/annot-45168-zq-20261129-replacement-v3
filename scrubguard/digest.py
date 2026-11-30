"""Exact-subinterval digest interpretation for shared summaries.

A "digest" in this model is a summary of a contiguous buffer interval -- for
example a checksum a callback returns, or a tracing record emitted at publish
time.  A digest may span several aliases.  This module interprets such a digest
*bottom-up by elementary segment*: the summary of a region is the ordered
concatenation of the summaries of the exact subintervals the scenario's own
boundaries induce, so no information is lost by reading it back.

The digest is a structural tuple (not a hash function) so that exactness is
testable: two regions have equal digests iff they have equal token sequences.
A SHA-256 convenience wrapper is provided for reporting, but the verifier uses
the structural form to compare candidate interpretations.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Mapping, Sequence, Tuple

from .model import Interval, segments, split_points

Token = Tuple


@dataclass(frozen=True)
class DigestIndex:
    """Maps a region to its exact elementary-segment decomposition."""

    capacity: int
    points: Tuple[int, ...]

    @classmethod
    def for_regions(cls, regions: Sequence[Interval], capacity: int) -> "DigestIndex":
        return cls(capacity=capacity, points=split_points(regions, capacity))

    @classmethod
    def from_segments(cls, segs: Sequence[Interval], capacity: int) -> "DigestIndex":
        """Build the index from a scenario's elementary segment partition."""
        points = {0, capacity}
        for seg in segs:
            points.add(seg.lo)
            points.add(seg.hi)
        return cls(capacity=capacity, points=tuple(sorted(points)))

    def decompose(self, region: Interval) -> Tuple[Interval, ...]:
        """Split ``region`` at every elementary boundary it encloses.

        The resulting pieces are the exact subintervals of the region that no
        operation in the scenario can further split; a digest over the region
        is the concatenation over these pieces, so a summary spanning several
        aliases is read back per exact subinterval.
        """
        inner = [p for p in self.points if region.lo < p < region.hi]
        ordered = [region.lo, *inner, region.hi]
        return segments(ordered)


def region_digest(
    tokens: Mapping[str, Sequence[Token]],
    buffer: str,
    region: Interval,
    index: DigestIndex,
) -> Tuple:
    """Structural digest of ``region`` in ``buffer``, segment by segment.

    The digest is exact: it is the tuple of per-segment token tuples, so it can
    be compared for equality without collisions and read back per subinterval.
    """
    cells = tokens[buffer]
    pieces = index.decompose(region)
    out = []
    for piece in pieces:
        out.append((piece, tuple(cells[j] for j in piece.iter_bytes())))
    return tuple(out)


def region_digest_sha256(
    tokens: Mapping[str, Sequence[Token]],
    buffer: str,
    region: Interval,
    index: DigestIndex,
) -> str:
    """SHA-256 of the exact structural digest, for compact reporting."""
    h = hashlib.sha256()
    for piece, chunk in region_digest(tokens, buffer, region, index):
        h.update(bytes([piece.lo, piece.hi]))
        for token in chunk:
            h.update(repr(token).encode("utf-8"))
            h.update(b"|")
    return h.hexdigest()


@dataclass
class DigestTracker:
    """Incremental per-segment digest for large samples.

    A large sample must not re-summarise the whole buffer after every write.
    The tracker keeps one structural digest per elementary segment of the
    scenario; applying a write recomputes **only the segments that intersect the
    written span** (the affected aliases' segments) and leaves the rest intact.
    Concatenating the surviving per-segment digests yields exactly the full
    region digest, so propagation is lossless.

    ``applied`` records the segments recomputed by the most recent update, which
    the verifier cites to show that only affected aliases were touched.
    """

    capacity: int
    index: DigestIndex

    def __post_init__(self) -> None:
        self.segments = tuple(
            Interval(a, b)
            for a, b in zip(self.index.points, self.index.points[1:])
            if a < b
        )
        self._seg_digest = {seg: () for seg in self.segments}
        self.applied: Tuple[Interval, ...] = ()

    def reset(self, cell_at) -> None:
        """Initialise every segment from ``cell_at(absolute_index) -> Token``."""
        for seg in self.segments:
            self._seg_digest[seg] = tuple(cell_at(j) for j in seg.iter_bytes())
        self.applied = self.segments

    def sync(self, cell_at) -> None:
        """Reconcile every segment with ``cell_at`` (used once at the end)."""
        for seg in self.segments:
            self._seg_digest[seg] = tuple(cell_at(j) for j in seg.iter_bytes())
        self.applied = self.segments

    def affected_segments(self, span: Interval) -> Tuple[Interval, ...]:
        return tuple(seg for seg in self.segments if seg.overlaps(span))

    def apply(self, span: Interval, cell_at) -> Tuple[Interval, ...]:
        """Update only the segments intersecting ``span``.

        ``cell_at(absolute_index) -> Token`` returns the current content of a
        cell after the write.  The tracker recomputes exactly the segments that
        overlap ``span`` (the affected aliases' segments) and leaves every other
        segment untouched.  Because segments are the elementary partition, each
        recomputed segment is fully determined by ``cell_at``, so propagation is
        lossless.
        """
        affected = self.affected_segments(span)
        for seg in affected:
            self._seg_digest[seg] = tuple(cell_at(j) for j in seg.iter_bytes())
        self.applied = affected
        return affected

    def digest(self, region: Interval) -> Tuple:
        out = []
        for seg in self.segments:
            inter = seg.intersect(region)
            if inter is None:
                continue
            out.append((seg, self._seg_digest[seg]))
        return tuple(out)

