"""
BugBountyPlatform — top-level facade combining programs and submissions.
"""
from __future__ import annotations
from typing import Dict, List, Optional

from .cvss import CVSSVector
from .submission import Submission, Status
from .program import Program


class BugBountyPlatform:
    """
    In-memory bug bounty platform.

    Usage::

        p = BugBountyPlatform()
        prog = p.create_program("Acme VDP", "Test our infrastructure")
        prog.add_scope("acme.com")

        sub = p.submit("XSS in login form", "...", researcher="alice", program_id=prog.id)
        p.triage(sub.id, cvss_string="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")
        p.resolve(sub.id)
        print(p.leaderboard())
    """

    def __init__(self) -> None:
        self._programs:    Dict[str, Program]    = {}
        self._submissions: Dict[str, Submission] = {}

    # ── Programs ──────────────────────────────────────────────────────────────

    def create_program(self, name: str, description: str, **kwargs) -> Program:
        prog = Program(name=name, description=description, **kwargs)
        self._programs[prog.id] = prog
        return prog

    def get_program(self, program_id: str) -> Program:
        if program_id not in self._programs:
            raise KeyError(f"Program {program_id!r} not found")
        return self._programs[program_id]

    def list_programs(self, active_only: bool = False) -> List[Program]:
        progs = list(self._programs.values())
        if active_only:
            progs = [p for p in progs if p.active]
        return progs

    # ── Submissions ───────────────────────────────────────────────────────────

    def submit(
        self,
        title: str,
        description: str,
        researcher: str,
        program_id: str,
    ) -> Submission:
        """Create a new submission in NEW state."""
        prog = self.get_program(program_id)
        sub = Submission(
            title=title,
            description=description,
            researcher=researcher,
            program_id=program_id,
        )
        self._submissions[sub.id] = sub
        prog.submission_count += 1
        return sub

    def get_submission(self, sub_id: str) -> Submission:
        if sub_id not in self._submissions:
            raise KeyError(f"Submission {sub_id!r} not found")
        return self._submissions[sub_id]

    def triage(
        self,
        sub_id: str,
        cvss_string: Optional[str] = None,
        actor: str = "triage",
    ) -> Submission:
        """Move submission through NEW→TRIAGING→TRIAGED, optionally scoring CVSS."""
        sub = self.get_submission(sub_id)
        if sub.status == Status.NEW:
            sub.transition(Status.TRIAGING, actor=actor)
        if cvss_string:
            vec = CVSSVector.from_vector_string(cvss_string)
            sub.set_cvss(cvss_string, vec.base_score(), vec.severity())
            sub.transition(Status.TRIAGED, actor=actor)
        return sub

    def request_info(self, sub_id: str, actor: str = "triage") -> Submission:
        sub = self.get_submission(sub_id)
        sub.transition(Status.NEEDS_INFO, actor=actor)
        return sub

    def provide_info(self, sub_id: str, info: str, researcher: str) -> Submission:
        sub = self.get_submission(sub_id)
        sub.add_comment(researcher, info)
        sub.transition(Status.TRIAGING, actor=researcher)
        return sub

    def reject(self, sub_id: str, reason: str, actor: str = "triage") -> Submission:
        sub = self.get_submission(sub_id)
        if sub.status == Status.NEW:
            sub.transition(Status.TRIAGING, actor=actor)
        sub.add_comment(actor, f"Rejected: {reason}")
        sub.transition(Status.REJECTED, actor=actor)
        return sub

    def start_remediation(self, sub_id: str, actor: str = "dev") -> Submission:
        sub = self.get_submission(sub_id)
        sub.transition(Status.IN_REMEDIATION, actor=actor)
        return sub

    def resolve(
        self,
        sub_id: str,
        actor: str = "dev",
        reward_override: Optional[float] = None,
    ) -> Submission:
        sub = self.get_submission(sub_id)
        if sub.status == Status.TRIAGED:
            sub.transition(Status.IN_REMEDIATION, actor=actor)
        sub.transition(Status.RESOLVED, actor=actor)
        # Pay reward
        prog = self.get_program(sub.program_id)
        if sub.severity:
            sub.reward = prog.pay_reward(sub.severity, override=reward_override)
        return sub

    def disclose(self, sub_id: str, actor: str = "triage") -> Submission:
        sub = self.get_submission(sub_id)
        sub.transition(Status.DISCLOSED, actor=actor)
        return sub

    # ── Analytics ─────────────────────────────────────────────────────────────

    def submissions_by_status(self, status: Status) -> List[Submission]:
        return [s for s in self._submissions.values() if s.status == status]

    def leaderboard(self) -> List[Dict]:
        """Return researcher leaderboard sorted by total reward."""
        totals: Dict[str, Dict] = {}
        for sub in self._submissions.values():
            r = sub.researcher
            if r not in totals:
                totals[r] = {"researcher": r, "submissions": 0, "resolved": 0, "total_reward": 0.0}
            totals[r]["submissions"] += 1
            if sub.status in (Status.RESOLVED, Status.DISCLOSED):
                totals[r]["resolved"] += 1
                totals[r]["total_reward"] += sub.reward
        return sorted(totals.values(), key=lambda x: x["total_reward"], reverse=True)
