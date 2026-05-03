"""
Bug bounty program management — scope, reward tables, disclosure policy.
"""
from __future__ import annotations
import ipaddress
import re
import uuid
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


@dataclass
class RewardTier:
    """Maps a severity level to a reward range (min, max) in USD."""
    critical: Tuple[float, float] = (5000.0, 10000.0)
    high:     Tuple[float, float] = (1000.0,  5000.0)
    medium:   Tuple[float, float] = (  200.0,  1000.0)
    low:      Tuple[float, float] = (   50.0,   200.0)
    info:     Tuple[float, float] = (    0.0,     0.0)

    def reward_for(self, severity: str) -> Tuple[float, float]:
        return getattr(self, severity.lower(), self.info)

    def midpoint(self, severity: str) -> float:
        lo, hi = self.reward_for(severity)
        return (lo + hi) / 2


@dataclass
class ScopeEntry:
    """A single in/out-of-scope target definition."""
    target:     str        # domain, IP, or CIDR
    in_scope:   bool = True
    notes:      str  = ""

    def matches(self, value: str) -> bool:
        """Return True if *value* (domain or IP) matches this scope entry."""
        # Exact / wildcard domain
        pattern = self.target.lstrip("*.")
        if value == self.target or value.endswith("." + pattern):
            return True
        # IP / CIDR
        try:
            net = ipaddress.ip_network(self.target, strict=False)
            return ipaddress.ip_address(value) in net
        except ValueError:
            pass
        return False


@dataclass
class Program:
    """A bug bounty or VDP program."""
    name:              str
    description:       str
    disclosure_policy: str              = "90 days"
    id:                str              = field(default_factory=lambda: str(uuid.uuid4())[:8])
    scope:             List[ScopeEntry] = field(default_factory=list)
    reward_tiers:      RewardTier       = field(default_factory=RewardTier)
    active:            bool             = True
    total_paid:        float            = 0.0
    submission_count:  int              = 0

    def add_scope(self, target: str, in_scope: bool = True, notes: str = "") -> ScopeEntry:
        entry = ScopeEntry(target=target, in_scope=in_scope, notes=notes)
        self.scope.append(entry)
        return entry

    def is_in_scope(self, target: str) -> bool:
        """Return True if *target* is in scope (not excluded)."""
        result = False
        for entry in self.scope:
            if entry.matches(target):
                result = entry.in_scope
        return result

    def pay_reward(self, severity: str, override: Optional[float] = None) -> float:
        amount = override if override is not None else self.reward_tiers.midpoint(severity)
        self.total_paid += amount
        return amount

    def stats(self) -> Dict[str, float]:
        return {
            "total_paid":       self.total_paid,
            "submission_count": float(self.submission_count),
            "avg_reward":       self.total_paid / self.submission_count if self.submission_count else 0.0,
        }
