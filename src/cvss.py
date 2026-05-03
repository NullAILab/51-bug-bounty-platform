"""
CVSS v3.1 calculator — pure Python, no external dependencies.

Implements Base Score and Temporal Score computation per the CVSS v3.1
specification (https://www.first.org/cvss/specification-document).
"""
from __future__ import annotations
from dataclasses import dataclass
from enum import Enum
from typing import Optional
import math


# ── Metric enumerations ───────────────────────────────────────────────────────

class AttackVector(Enum):
    NETWORK          = "N"
    ADJACENT         = "A"
    LOCAL            = "L"
    PHYSICAL         = "P"

class AttackComplexity(Enum):
    LOW  = "L"
    HIGH = "H"

class PrivilegesRequired(Enum):
    NONE = "N"
    LOW  = "L"
    HIGH = "H"

class UserInteraction(Enum):
    NONE     = "N"
    REQUIRED = "R"

class Scope(Enum):
    UNCHANGED = "U"
    CHANGED   = "C"

class Impact(Enum):
    NONE = "N"
    LOW  = "L"
    HIGH = "H"

class ExploitCodeMaturity(Enum):
    NOT_DEFINED      = "X"
    UNPROVEN         = "U"
    PROOF_OF_CONCEPT = "P"
    FUNCTIONAL       = "F"
    HIGH             = "H"

class RemediationLevel(Enum):
    NOT_DEFINED    = "X"
    OFFICIAL_FIX   = "O"
    TEMPORARY_FIX  = "T"
    WORKAROUND     = "W"
    UNAVAILABLE    = "U"

class ReportConfidence(Enum):
    NOT_DEFINED = "X"
    UNKNOWN     = "U"
    REASONABLE  = "R"
    CONFIRMED   = "C"


# ── Numeric weights ───────────────────────────────────────────────────────────

_AV  = {AttackVector.NETWORK: 0.85, AttackVector.ADJACENT: 0.62,
        AttackVector.LOCAL: 0.55, AttackVector.PHYSICAL: 0.20}
_AC  = {AttackComplexity.LOW: 0.77, AttackComplexity.HIGH: 0.44}
_PR_U = {PrivilegesRequired.NONE: 0.85, PrivilegesRequired.LOW: 0.62,
         PrivilegesRequired.HIGH: 0.27}
_PR_C = {PrivilegesRequired.NONE: 0.85, PrivilegesRequired.LOW: 0.68,
         PrivilegesRequired.HIGH: 0.50}
_UI  = {UserInteraction.NONE: 0.85, UserInteraction.REQUIRED: 0.62}
_IMP = {Impact.NONE: 0.00, Impact.LOW: 0.22, Impact.HIGH: 0.56}
_ECM = {ExploitCodeMaturity.NOT_DEFINED: 1.00, ExploitCodeMaturity.UNPROVEN: 0.91,
        ExploitCodeMaturity.PROOF_OF_CONCEPT: 0.94, ExploitCodeMaturity.FUNCTIONAL: 0.97,
        ExploitCodeMaturity.HIGH: 1.00}
_RL  = {RemediationLevel.NOT_DEFINED: 1.00, RemediationLevel.OFFICIAL_FIX: 0.95,
        RemediationLevel.TEMPORARY_FIX: 0.96, RemediationLevel.WORKAROUND: 0.97,
        RemediationLevel.UNAVAILABLE: 1.00}
_RC  = {ReportConfidence.NOT_DEFINED: 1.00, ReportConfidence.UNKNOWN: 0.92,
        ReportConfidence.REASONABLE: 0.96, ReportConfidence.CONFIRMED: 1.00}


def _roundup(x: float) -> float:
    """CVSS roundup: nearest 0.1 towards positive infinity."""
    return math.ceil(x * 10) / 10


@dataclass
class CVSSVector:
    """CVSS v3.1 Base + Temporal metrics."""
    attack_vector:        AttackVector         = AttackVector.NETWORK
    attack_complexity:    AttackComplexity     = AttackComplexity.LOW
    privileges_required:  PrivilegesRequired   = PrivilegesRequired.NONE
    user_interaction:     UserInteraction      = UserInteraction.NONE
    scope:                Scope                = Scope.UNCHANGED
    confidentiality:      Impact               = Impact.HIGH
    integrity:            Impact               = Impact.HIGH
    availability:         Impact               = Impact.HIGH
    # Temporal (optional)
    exploit_code_maturity: ExploitCodeMaturity = ExploitCodeMaturity.NOT_DEFINED
    remediation_level:    RemediationLevel     = RemediationLevel.NOT_DEFINED
    report_confidence:    ReportConfidence     = ReportConfidence.NOT_DEFINED

    def base_score(self) -> float:
        scope_changed = self.scope == Scope.CHANGED
        pr_weights = _PR_C if scope_changed else _PR_U

        isc_base = (
            1.0
            - (1 - _IMP[self.confidentiality])
            * (1 - _IMP[self.integrity])
            * (1 - _IMP[self.availability])
        )
        if scope_changed:
            impact = 7.52 * (isc_base - 0.029) - 3.25 * ((isc_base - 0.02) ** 15)
        else:
            impact = 6.42 * isc_base

        if impact <= 0:
            return 0.0

        exploitability = (
            8.22
            * _AV[self.attack_vector]
            * _AC[self.attack_complexity]
            * pr_weights[self.privileges_required]
            * _UI[self.user_interaction]
        )
        if scope_changed:
            raw = min(1.08 * (impact + exploitability), 10.0)
        else:
            raw = min(impact + exploitability, 10.0)
        return _roundup(raw)

    def temporal_score(self) -> float:
        base = self.base_score()
        return _roundup(
            base
            * _ECM[self.exploit_code_maturity]
            * _RL[self.remediation_level]
            * _RC[self.report_confidence]
        )

    def severity(self) -> str:
        s = self.base_score()
        if s == 0.0:    return "NONE"
        if s < 4.0:     return "LOW"
        if s < 7.0:     return "MEDIUM"
        if s < 9.0:     return "HIGH"
        return "CRITICAL"

    def to_vector_string(self) -> str:
        v = self
        parts = [
            "CVSS:3.1",
            f"AV:{v.attack_vector.value}",
            f"AC:{v.attack_complexity.value}",
            f"PR:{v.privileges_required.value}",
            f"UI:{v.user_interaction.value}",
            f"S:{v.scope.value}",
            f"C:{v.confidentiality.value}",
            f"I:{v.integrity.value}",
            f"A:{v.availability.value}",
        ]
        if v.exploit_code_maturity != ExploitCodeMaturity.NOT_DEFINED:
            parts.append(f"E:{v.exploit_code_maturity.value}")
        if v.remediation_level != RemediationLevel.NOT_DEFINED:
            parts.append(f"RL:{v.remediation_level.value}")
        if v.report_confidence != ReportConfidence.NOT_DEFINED:
            parts.append(f"RC:{v.report_confidence.value}")
        return "/".join(parts)

    @classmethod
    def from_vector_string(cls, s: str) -> "CVSSVector":
        """Parse CVSS:3.1/AV:N/AC:L/... string."""
        _AV_MAP  = {e.value: e for e in AttackVector}
        _AC_MAP  = {e.value: e for e in AttackComplexity}
        _PR_MAP  = {e.value: e for e in PrivilegesRequired}
        _UI_MAP  = {e.value: e for e in UserInteraction}
        _S_MAP   = {e.value: e for e in Scope}
        _IMP_MAP = {e.value: e for e in Impact}
        _ECM_MAP = {e.value: e for e in ExploitCodeMaturity}
        _RL_MAP  = {e.value: e for e in RemediationLevel}
        _RC_MAP  = {e.value: e for e in ReportConfidence}

        tokens = s.split("/")
        if tokens[0] != "CVSS:3.1":
            raise ValueError(f"Unsupported CVSS version: {tokens[0]}")
        kv = dict(t.split(":") for t in tokens[1:])
        return cls(
            attack_vector=_AV_MAP[kv["AV"]],
            attack_complexity=_AC_MAP[kv["AC"]],
            privileges_required=_PR_MAP[kv["PR"]],
            user_interaction=_UI_MAP[kv["UI"]],
            scope=_S_MAP[kv["S"]],
            confidentiality=_IMP_MAP[kv["C"]],
            integrity=_IMP_MAP[kv["I"]],
            availability=_IMP_MAP[kv["A"]],
            exploit_code_maturity=_ECM_MAP.get(kv.get("E", "X"), ExploitCodeMaturity.NOT_DEFINED),
            remediation_level=_RL_MAP.get(kv.get("RL", "X"), RemediationLevel.NOT_DEFINED),
            report_confidence=_RC_MAP.get(kv.get("RC", "X"), ReportConfidence.NOT_DEFINED),
        )
