"""
Vulnerability submission workflow — state machine.

States:  NEW → TRIAGING → TRIAGED → IN_REMEDIATION → RESOLVED → DISCLOSED
                        ↘ NEEDS_MORE_INFO → TRIAGING
                        ↘ REJECTED
"""
from __future__ import annotations
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Optional, List


class Status(Enum):
    NEW            = "NEW"
    TRIAGING       = "TRIAGING"
    NEEDS_INFO     = "NEEDS_INFO"
    TRIAGED        = "TRIAGED"
    REJECTED       = "REJECTED"
    IN_REMEDIATION = "IN_REMEDIATION"
    RESOLVED       = "RESOLVED"
    DISCLOSED      = "DISCLOSED"


class Priority(Enum):
    CRITICAL = "CRITICAL"
    HIGH     = "HIGH"
    MEDIUM   = "MEDIUM"
    LOW      = "LOW"
    INFO     = "INFO"


# Valid transitions: (from_state, to_state)
_TRANSITIONS: set[tuple[Status, Status]] = {
    (Status.NEW,            Status.TRIAGING),
    (Status.TRIAGING,       Status.TRIAGED),
    (Status.TRIAGING,       Status.NEEDS_INFO),
    (Status.TRIAGING,       Status.REJECTED),
    (Status.NEEDS_INFO,     Status.TRIAGING),
    (Status.TRIAGED,        Status.IN_REMEDIATION),
    (Status.IN_REMEDIATION, Status.RESOLVED),
    (Status.RESOLVED,       Status.DISCLOSED),
}


@dataclass
class Comment:
    author:    str
    body:      str
    timestamp: float = field(default_factory=time.time)


@dataclass
class Submission:
    """A vulnerability report submission."""
    title:          str
    description:    str
    researcher:     str
    program_id:     str
    id:             str            = field(default_factory=lambda: str(uuid.uuid4())[:8])
    status:         Status         = Status.NEW
    priority:       Optional[Priority] = None
    cvss_vector:    Optional[str]  = None
    cvss_score:     Optional[float] = None
    severity:       Optional[str]  = None
    reward:         float          = 0.0
    comments:       List[Comment]  = field(default_factory=list)
    created_at:     float          = field(default_factory=time.time)
    updated_at:     float          = field(default_factory=time.time)
    resolved_at:    Optional[float] = None
    disclosed_at:   Optional[float] = None

    def transition(self, new_status: Status, actor: str = "system") -> None:
        """Advance the submission to *new_status* (validates the transition)."""
        if (self.status, new_status) not in _TRANSITIONS:
            raise ValueError(
                f"Invalid transition: {self.status.value} → {new_status.value}"
            )
        old = self.status
        self.status = new_status
        self.updated_at = time.time()
        if new_status == Status.RESOLVED:
            self.resolved_at = self.updated_at
        if new_status == Status.DISCLOSED:
            self.disclosed_at = self.updated_at
        self.comments.append(Comment(
            author=actor,
            body=f"Status changed: {old.value} → {new_status.value}",
        ))

    def add_comment(self, author: str, body: str) -> Comment:
        c = Comment(author=author, body=body)
        self.comments.append(c)
        self.updated_at = time.time()
        return c

    def set_cvss(self, vector: str, score: float, severity: str) -> None:
        self.cvss_vector = vector
        self.cvss_score  = score
        self.severity    = severity
        self.priority    = _severity_to_priority(severity)
        self.updated_at  = time.time()

    def time_to_resolve(self) -> Optional[float]:
        """Seconds from creation to resolution, or None."""
        if self.resolved_at is None:
            return None
        return self.resolved_at - self.created_at

    def __str__(self) -> str:
        score_str = f" CVSS:{self.cvss_score}" if self.cvss_score else ""
        return (
            f"[{self.id}] {self.title} "
            f"({self.status.value}{score_str}) "
            f"by {self.researcher}"
        )


def _severity_to_priority(severity: str) -> Priority:
    return {
        "CRITICAL": Priority.CRITICAL,
        "HIGH":     Priority.HIGH,
        "MEDIUM":   Priority.MEDIUM,
        "LOW":      Priority.LOW,
    }.get(severity.upper(), Priority.INFO)
