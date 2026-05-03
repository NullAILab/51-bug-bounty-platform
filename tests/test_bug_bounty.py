"""Tests for Bug Bounty Platform — CVSS, submissions, program, platform."""
from __future__ import annotations
import unittest

from src.cvss import (
    CVSSVector, AttackVector, AttackComplexity, PrivilegesRequired,
    UserInteraction, Scope, Impact, ExploitCodeMaturity, RemediationLevel,
)
from src.submission import Submission, Status, Priority
from src.program import Program, RewardTier, ScopeEntry
from src.platform import BugBountyPlatform


# ── CVSS ──────────────────────────────────────────────────────────────────────

class TestCVSS(unittest.TestCase):

    def _critical_vector(self):
        return CVSSVector(
            attack_vector=AttackVector.NETWORK,
            attack_complexity=AttackComplexity.LOW,
            privileges_required=PrivilegesRequired.NONE,
            user_interaction=UserInteraction.NONE,
            scope=Scope.UNCHANGED,
            confidentiality=Impact.HIGH,
            integrity=Impact.HIGH,
            availability=Impact.HIGH,
        )

    def test_critical_base_score(self):
        v = self._critical_vector()
        self.assertEqual(v.base_score(), 9.8)

    def test_critical_severity(self):
        v = self._critical_vector()
        self.assertEqual(v.severity(), "CRITICAL")

    def test_none_severity(self):
        v = CVSSVector(confidentiality=Impact.NONE, integrity=Impact.NONE, availability=Impact.NONE)
        self.assertEqual(v.base_score(), 0.0)
        self.assertEqual(v.severity(), "NONE")

    def test_scope_changed_increases_score(self):
        base = CVSSVector(scope=Scope.UNCHANGED)
        changed = CVSSVector(scope=Scope.CHANGED)
        self.assertGreaterEqual(changed.base_score(), base.base_score())

    def test_temporal_score_le_base(self):
        v = self._critical_vector()
        v.exploit_code_maturity = ExploitCodeMaturity.UNPROVEN
        v.remediation_level = RemediationLevel.OFFICIAL_FIX
        self.assertLessEqual(v.temporal_score(), v.base_score())

    def test_temporal_score_not_defined_equals_base(self):
        v = self._critical_vector()
        self.assertAlmostEqual(v.temporal_score(), v.base_score(), places=1)

    def test_roundtrip_vector_string(self):
        v = self._critical_vector()
        s = v.to_vector_string()
        self.assertTrue(s.startswith("CVSS:3.1"))
        v2 = CVSSVector.from_vector_string(s)
        self.assertAlmostEqual(v2.base_score(), v.base_score(), places=1)

    def test_parse_known_vector(self):
        s = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        v = CVSSVector.from_vector_string(s)
        self.assertEqual(v.base_score(), 9.8)

    def test_medium_severity_range(self):
        v = CVSSVector(
            attack_vector=AttackVector.NETWORK,
            attack_complexity=AttackComplexity.HIGH,
            privileges_required=PrivilegesRequired.LOW,
            user_interaction=UserInteraction.REQUIRED,
            scope=Scope.UNCHANGED,
            confidentiality=Impact.LOW,
            integrity=Impact.LOW,
            availability=Impact.NONE,
        )
        self.assertIn(v.severity(), ("LOW", "MEDIUM"))

    def test_high_ac_reduces_score(self):
        low = CVSSVector(attack_complexity=AttackComplexity.LOW)
        high = CVSSVector(attack_complexity=AttackComplexity.HIGH)
        self.assertGreater(low.base_score(), high.base_score())

    def test_pr_none_higher_than_pr_high(self):
        none_ = CVSSVector(privileges_required=PrivilegesRequired.NONE)
        high_ = CVSSVector(privileges_required=PrivilegesRequired.HIGH)
        self.assertGreater(none_.base_score(), high_.base_score())

    def test_physical_av_lowest_score(self):
        net  = CVSSVector(attack_vector=AttackVector.NETWORK)
        phys = CVSSVector(attack_vector=AttackVector.PHYSICAL)
        self.assertGreater(net.base_score(), phys.base_score())


# ── Submission state machine ──────────────────────────────────────────────────

class TestSubmission(unittest.TestCase):

    def _make_sub(self):
        return Submission(title="XSS", description="desc", researcher="alice", program_id="p1")

    def test_initial_status_new(self):
        sub = self._make_sub()
        self.assertEqual(sub.status, Status.NEW)

    def test_transition_new_to_triaging(self):
        sub = self._make_sub()
        sub.transition(Status.TRIAGING)
        self.assertEqual(sub.status, Status.TRIAGING)

    def test_invalid_transition_raises(self):
        sub = self._make_sub()
        with self.assertRaises(ValueError):
            sub.transition(Status.RESOLVED)

    def test_full_happy_path(self):
        sub = self._make_sub()
        for st in [Status.TRIAGING, Status.TRIAGED, Status.IN_REMEDIATION, Status.RESOLVED, Status.DISCLOSED]:
            sub.transition(st)
        self.assertEqual(sub.status, Status.DISCLOSED)

    def test_needs_info_cycle(self):
        sub = self._make_sub()
        sub.transition(Status.TRIAGING)
        sub.transition(Status.NEEDS_INFO)
        sub.transition(Status.TRIAGING)
        self.assertEqual(sub.status, Status.TRIAGING)

    def test_reject_from_triaging(self):
        sub = self._make_sub()
        sub.transition(Status.TRIAGING)
        sub.transition(Status.REJECTED)
        self.assertEqual(sub.status, Status.REJECTED)

    def test_comment_added(self):
        sub = self._make_sub()
        sub.add_comment("triage", "Looks valid")
        self.assertEqual(len(sub.comments), 1)
        self.assertEqual(sub.comments[0].body, "Looks valid")

    def test_set_cvss(self):
        sub = self._make_sub()
        sub.set_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "CRITICAL")
        self.assertEqual(sub.cvss_score, 9.8)
        self.assertEqual(sub.priority, Priority.CRITICAL)

    def test_str_representation(self):
        sub = self._make_sub()
        s = str(sub)
        self.assertIn("XSS", s)
        self.assertIn("NEW", s)

    def test_time_to_resolve_none_if_open(self):
        sub = self._make_sub()
        self.assertIsNone(sub.time_to_resolve())


# ── Program ───────────────────────────────────────────────────────────────────

class TestProgram(unittest.TestCase):

    def test_add_scope_in_scope(self):
        prog = Program(name="Test", description="")
        prog.add_scope("example.com")
        self.assertTrue(prog.is_in_scope("example.com"))

    def test_wildcard_subdomain_in_scope(self):
        prog = Program(name="Test", description="")
        prog.add_scope("*.example.com")
        self.assertTrue(prog.is_in_scope("api.example.com"))
        self.assertFalse(prog.is_in_scope("evil.com"))

    def test_out_of_scope_exclusion(self):
        prog = Program(name="Test", description="")
        prog.add_scope("example.com")
        prog.add_scope("admin.example.com", in_scope=False)
        self.assertFalse(prog.is_in_scope("admin.example.com"))

    def test_cidr_scope(self):
        prog = Program(name="Test", description="")
        prog.add_scope("10.0.0.0/8")
        self.assertTrue(prog.is_in_scope("10.1.2.3"))
        self.assertFalse(prog.is_in_scope("192.168.1.1"))

    def test_reward_midpoint(self):
        tiers = RewardTier(critical=(5000.0, 10000.0))
        self.assertEqual(tiers.midpoint("critical"), 7500.0)

    def test_pay_reward_updates_total(self):
        prog = Program(name="Test", description="")
        prog.pay_reward("HIGH")
        self.assertGreater(prog.total_paid, 0)

    def test_stats_avg_reward(self):
        prog = Program(name="Test", description="", submission_count=2, total_paid=2000.0)
        stats = prog.stats()
        self.assertEqual(stats["avg_reward"], 1000.0)


# ── BugBountyPlatform ─────────────────────────────────────────────────────────

class TestBugBountyPlatform(unittest.TestCase):

    def setUp(self):
        self.platform = BugBountyPlatform()
        self.prog = self.platform.create_program("Acme VDP", "Test our infra")
        self.prog.add_scope("acme.com")

    def test_create_program(self):
        self.assertIn(self.prog.id, self.platform._programs)

    def test_submit_creates_submission(self):
        sub = self.platform.submit("XSS", "desc", "alice", self.prog.id)
        self.assertEqual(sub.status, Status.NEW)
        self.assertEqual(sub.researcher, "alice")

    def test_program_submission_count_increments(self):
        self.platform.submit("XSS", "desc", "alice", self.prog.id)
        self.assertEqual(self.prog.submission_count, 1)

    def test_triage_sets_cvss(self):
        sub = self.platform.submit("SQLi", "desc", "bob", self.prog.id)
        self.platform.triage(sub.id, cvss_string="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertEqual(sub.status, Status.TRIAGED)
        self.assertIsNotNone(sub.cvss_score)

    def test_reject_flow(self):
        sub = self.platform.submit("Dupe", "desc", "carol", self.prog.id)
        self.platform.reject(sub.id, "Duplicate report")
        self.assertEqual(sub.status, Status.REJECTED)

    def test_full_lifecycle(self):
        sub = self.platform.submit("RCE", "desc", "alice", self.prog.id)
        self.platform.triage(sub.id, cvss_string="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.platform.resolve(sub.id)
        self.platform.disclose(sub.id)
        self.assertEqual(sub.status, Status.DISCLOSED)
        self.assertIsNotNone(sub.disclosed_at)

    def test_resolve_pays_reward(self):
        sub = self.platform.submit("RCE", "desc", "alice", self.prog.id)
        self.platform.triage(sub.id, cvss_string="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.platform.resolve(sub.id)
        self.assertGreater(sub.reward, 0)

    def test_leaderboard_sorted_by_reward(self):
        for i in range(3):
            sub = self.platform.submit(f"Bug {i}", "desc", "alice", self.prog.id)
            self.platform.triage(sub.id, cvss_string="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
            self.platform.resolve(sub.id)
        sub2 = self.platform.submit("Bug", "desc", "bob", self.prog.id)
        self.platform.triage(sub2.id, cvss_string="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N")
        self.platform.resolve(sub2.id)
        lb = self.platform.leaderboard()
        self.assertEqual(lb[0]["researcher"], "alice")

    def test_request_and_provide_info(self):
        sub = self.platform.submit("SSRF", "desc", "dave", self.prog.id)
        self.platform.triage(sub.id)  # NEW → TRIAGING
        self.platform.request_info(sub.id)
        self.assertEqual(sub.status, Status.NEEDS_INFO)
        self.platform.provide_info(sub.id, "Added PoC", "dave")
        self.assertEqual(sub.status, Status.TRIAGING)

    def test_submissions_by_status(self):
        self.platform.submit("A", "d", "alice", self.prog.id)
        self.platform.submit("B", "d", "bob", self.prog.id)
        new_subs = self.platform.submissions_by_status(Status.NEW)
        self.assertEqual(len(new_subs), 2)

    def test_get_unknown_program_raises(self):
        with self.assertRaises(KeyError):
            self.platform.get_program("notexist")

    def test_list_programs_active_only(self):
        prog2 = self.platform.create_program("Old", "inactive")
        prog2.active = False
        active = self.platform.list_programs(active_only=True)
        self.assertIn(self.prog, active)
        self.assertNotIn(prog2, active)


if __name__ == "__main__":
    unittest.main()
