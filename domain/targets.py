"""Every scanned target, each with its latest completed scan (ADR-0015)."""
from dataclasses import dataclass
from typing import Iterable

from domain.changes import NetworkKey, network_key


@dataclass(frozen=True)
class CompletedScan:
    id: int
    target: str
    completed_at: str


@dataclass(frozen=True)
class TargetSummary:
    target: str  # as its latest scan wrote it
    latest_scan_id: int
    last_completed: str
    completed_scans: int


def summarise_targets(scans: Iterable[CompletedScan]) -> list[TargetSummary]:
    """One summary per network, newest-scanned first; latest is the highest scan id."""
    latest: dict[NetworkKey, CompletedScan] = {}
    counts: dict[NetworkKey, int] = {}
    for scan in scans:
        key = network_key(scan.target)
        counts[key] = counts.get(key, 0) + 1
        if key not in latest or scan.id > latest[key].id:
            latest[key] = scan
    rows = [TargetSummary(s.target, s.id, s.completed_at, counts[key]) for key, s in latest.items()]
    return sorted(rows, key=lambda row: row.latest_scan_id, reverse=True)
