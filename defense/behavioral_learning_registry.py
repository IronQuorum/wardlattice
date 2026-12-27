"""Approval-gated local pointers to immutable behavioral snapshots."""
from copy import deepcopy
import os

from defense.engine import digest, timestamp
from defense.learning_registry import LearningRegistry, _approval, _governance, require
from scripts.behavioral_baseline_store import verify
from scripts.behavioral_engine import validate_detector
from scripts.evaluate_behavioral_candidates import _limits, _time, evaluate

REGISTRY_KIND = "behavioral-snapshot-registry-v1"


def pointer(artifact):
    return {"snapshot_id": artifact["snapshot_id"], "detector_digest": artifact["detector_digest"]}


def _governance_binding(governance, policy, scope):
    reviewers = _limits(policy, scope)
    _governance(governance, {"scope": scope, "source_ids": [policy["curator_id"], scope["source_binding_id"]],
                            "reviewer_ids": sorted(reviewers)})
    require(governance["builder_id"] not in reviewers, "behavioral_learning_builder_cannot_label")


class BehavioralLearningRegistry:
    def __init__(self, path):
        self.journal = LearningRegistry(path)

    def _state(self, conn, anchor=None):
        events = self.journal._read(conn, anchor)
        state = events[-1]["state"]
        require(state.get("registry_kind") == REGISTRY_KIND, "invalid_behavioral_registry")
        return events, state

    @staticmethod
    def _snapshot(store, snapshot_id, detector_digest, at):
        candidate = store.get(snapshot_id)
        verify(candidate, store.scope, store.key)
        require(candidate["detector_digest"] == detector_digest
                and _time(candidate["training_end"]) <= at, "behavioral_registry_snapshot_binding_mismatch")
        return candidate

    @classmethod
    def initialize(cls, path, store, detector, active_snapshot_id, policy, governance, at):
        now = timestamp(at)
        validate_detector(detector)
        _governance_binding(governance, policy, store.scope)
        active = cls._snapshot(store, active_snapshot_id, digest(detector), now)
        registry = cls(path)
        fd = os.open(registry.journal.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        try:
            with registry.journal._connect(True) as conn:
                conn.execute("CREATE TABLE journal(seq INTEGER PRIMARY KEY,event TEXT NOT NULL,hash TEXT NOT NULL)")
                state = {"registry_kind": REGISTRY_KIND, "generation": 0, "governance": deepcopy(governance),
                         "policy_digest": digest(policy), "active": pointer(active), "previous": None}
                registry.journal._append(conn, [], at, "initialized", state, {})
        except BaseException:
            registry.journal.path.unlink(missing_ok=True)
            raise
        return registry

    def inspect(self, anchor=None):
        with self.journal._connect() as conn:
            events, state = self._state(conn, anchor)
            return {"state": state, "anchor": events[-1]["hash"], "events": events, "live_authorization": False}

    def promote(self, store, detector, candidate_id, holdout, policy, evaluated_at, approval, at):
        now, evaluated = timestamp(at), timestamp(evaluated_at)
        with self.journal._connect(True) as conn:
            events, state = self._state(conn)
            require(state["policy_digest"] == digest(policy)
                    and state["governance"]["scope"] == store.scope, "behavioral_registry_policy_changed")
            _governance_binding(state["governance"], policy, store.scope)
            _approval(approval, "promote", state, events[-1]["hash"], at)
            require(evaluated <= timestamp(approval["issued_at"])
                    and 0 <= (now - evaluated).total_seconds() <= state["governance"]["max_review_age_seconds"],
                    "behavioral_registry_stale_evaluation")
            detector_digest = digest(detector)
            champion = self._snapshot(store, state["active"]["snapshot_id"], detector_digest, evaluated)
            require(pointer(champion) == state["active"], "behavioral_registry_active_changed")
            candidate = self._snapshot(store, candidate_id, detector_digest, evaluated)
            previous_ends = [_time(e["details"]["holdout_end"]) for e in events if e["kind"] == "promoted"]
            if previous_ends:
                require(_time(candidate["training_start"]) > max(previous_ends),
                        "behavioral_registry_holdout_reuse")
            report = evaluate(detector, champion, candidate, holdout, policy, store.scope, store.key, evaluated_at)
            require(report["status"] == "candidate_ready_for_review", "behavioral_registry_learning_gate_failed")
            target = pointer(candidate)
            require(approval["to_digest"] == digest(target) and approval["report_digest"] == digest(report),
                    "behavioral_registry_candidate_binding_mismatch")
            require(all(e["details"].get("approval_id") != approval["approval_id"] for e in events),
                    "registry_approval_reused")
            new_state = {**state, "active": target, "previous": state["active"],
                         "generation": state["generation"] + 1}
            self.journal._append(conn, events, at, "promoted", new_state,
                                 {"approval_id": approval["approval_id"], "approval_digest": digest(approval),
                                  "report_digest": digest(report), "holdout_end": report["holdout_end"]})
        return self.inspect()

    def rollback(self, store, approval, at):
        now = timestamp(at)
        with self.journal._connect(True) as conn:
            events, state = self._state(conn)
            require(state["governance"]["scope"] == store.scope, "behavioral_registry_scope_mismatch")
            _approval(approval, "rollback", state, events[-1]["hash"], at)
            previous = state["previous"]
            require(previous is not None and approval["to_digest"] == digest(previous),
                    "registry_rollback_target_mismatch")
            snapshot = self._snapshot(store, previous["snapshot_id"], previous["detector_digest"], now)
            require(previous == pointer(snapshot), "registry_rollback_target_mismatch")
            require(all(e["details"].get("approval_id") != approval["approval_id"] for e in events),
                    "registry_approval_reused")
            new_state = {**state, "active": previous, "previous": None,
                         "generation": state["generation"] + 1}
            self.journal._append(conn, events, at, "rolled_back", new_state,
                                 {"approval_id": approval["approval_id"], "approval_digest": digest(approval)})
        return self.inspect()
