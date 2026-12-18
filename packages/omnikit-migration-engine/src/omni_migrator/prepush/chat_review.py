"""Converter half of sigma-chat-review.v1, for an independently trusted embedding.

The authority owns the authenticated UI and durable ledger. No CLI, JSON provider
selection, implicit OS reviewer, automatic build, or target operation. The ledger
is authoritative even if this process exits before appending its local receipt.
"""
from __future__ import annotations

import re
import time
from copy import deepcopy

from .session import MODES, Session, digest, reject_secrets
from .source_protocol import capabilities

PROTOCOL = "sigma-chat-review.v1"
CHOICES = ["accept", "reject", "request_changes"]
REQUIRED = ["authenticated_reviewer", "display_exact_proposal", "current_converter_revision",
            "durable_single_use_receipt", "review_only"]
PINS = ("converter_sha256", "revision", "reviewer_ref", "proposal_sha256")


def _require(condition):
    if not condition:
        raise ValueError("Current authenticated Sigma review required")


def _ref(value):
    return (type(value) is str and 0 < len(value) <= 512 and value.isprintable()
            and value == value.strip())


def _hash(value):
    return type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None


def _policy(value, *, current=True):
    _require(type(value) is dict and set(value) == {"protocol", "scope", "nonce", "expires_at",
                                                   "choices", "require"})
    _require(value["protocol"] == PROTOCOL and value["choices"] == CHOICES and value["require"] == REQUIRED
             and _hash(value["nonce"]) and type(value["expires_at"]) is int)
    if current:
        _require(time.time() < value["expires_at"] <= time.time() + 600)
    scope = value["scope"]
    _require(type(scope) is dict and set(scope) == {"engagement_id", "route", "scope_sha256",
                                                  "source_sha256", "target_sha256"})
    _require(_ref(scope["engagement_id"]) and scope["route"] in MODES
             and all(_hash(scope[k]) for k in ("scope_sha256", "source_sha256", "target_sha256")))
    return scope


def _split(challenge):
    return {k: v for k, v in challenge.items() if k not in PINS}


def _receipt(challenge, answer):
    _require(type(answer) is dict and answer.get("decision") in CHOICES and _ref(answer.get("receipt_ref")))
    _require(answer == {"decision": answer["decision"], "receipt_ref": answer["receipt_ref"],
                        "reviewer_ref": challenge["reviewer_ref"], "nonce": challenge["nonce"],
                        "binding_sha256": digest(challenge), "displayed_sha256": challenge["proposal_sha256"]})


class ChatReviewHost:
    """Bind one private run to a trusted host. Only deployment code may construct this object.

    qualify(request) authenticates the reviewer and checks assigned run, scope and
    approved runtime pin. present(challenge, proposal) displays inert content and
    returns an authenticated event or None. consume(claim) must atomically verify
    the event and all bindings, expiry, revocation and uniqueness by revision,
    nonce and receipt. lookup(revision) returns the verified consumed claim,
    None for conclusively unused, or raises if uncertain. Never retry a consume.
    """

    def __init__(self, run_dir, authority, *, requirements, target_context):
        self._session = Session(run_dir)
        self._authority = authority
        self._displayed_claim = None
        self.requirements = requirements
        self.target_context = target_context

    def _snapshot(self, policy):
        """Read under the session lock. A route re-selection also changes revision."""
        scope = _policy(policy)
        state = self._session.state()
        _require(not state["revoked"] and not state["review"] and not state["package"])
        inputs = {k: state[k] for k in ("source_sha256", "target_sha256", "route")}
        _require(all(v == scope[k] for k, v in inputs.items()))
        rows = self._session.events()
        proposal = self._session.proposal()
        _require(proposal["schema_version"] == "sigma-prepush-build.v1"
                 and proposal["route"] == inputs["route"] and proposal["production_ready"] is False
                 and proposal["target_write_authority"] is False and type(proposal["files"]) is dict)
        reject_secrets(proposal)
        # No path or source data goes to the qualification service.
        head = state.get("chat_base_sha256", digest(rows[-1]))
        context = {"run_sha256": digest([str(self._session.root), digest(rows[0])]),
                   "head_sha256": head, "converter_sha256": capabilities()["implementation_sha256"],
                   "proposal_sha256": digest(proposal), "synthetic": state["synthetic"]}
        request = dict(context, policy=policy)
        auth = deepcopy(self._authority.qualify(deepcopy(request)))
        _require(type(auth) is dict and auth.get("qualified") is True and auth.get("revoked") is False
                 and _ref(auth.get("reviewer_ref")) and _ref(auth.get("run_ref"))
                 and auth.get("binding_sha256") == digest(request)
                 and auth.get("converter_sha256") == context["converter_sha256"])
        revision = digest([PROTOCOL, auth["run_ref"], context, scope])
        return {**inputs, "qualified": True, "revoked": False, "operation": PROTOCOL,
                "binding_sha256": digest(policy), "converter_sha256": context["converter_sha256"],
                "revision": revision, "reviewer_ref": auth["reviewer_ref"],
                "proposal": proposal, "proposal_sha256": context["proposal_sha256"]}, state

    def _available(self, policy):
        snap, state = self._snapshot(policy)
        _require(not state.get("chat_intent") and self._authority.lookup(snap["revision"]) is None)
        return snap

    def qualify_sigma_review(self, policy):
        with self._session.lock():
            return self._available(deepcopy(policy))

    def _check(self, challenge):
        policy = _split(challenge)
        snap = self._available(policy)
        _require(challenge == {**policy, **{k: snap[k] for k in PINS}})
        return snap

    def present_sigma_review(self, challenge, proposal):
        challenge, proposal = deepcopy(challenge), deepcopy(proposal)
        with self._session.lock():
            self._displayed_claim = None
            snap = self._check(challenge)
            _require(digest(proposal) == snap["proposal_sha256"])
        # Do not hold a run lock over a human interaction.
        _policy(_split(challenge))
        answer = deepcopy(self._authority.present(deepcopy(challenge), proposal))
        if answer is not None:
            _receipt(challenge, answer)
            with self._session.lock():
                self._displayed_claim = digest({"challenge": challenge, "receipt": answer})
        return answer

    def _record(self, claim, snap, state):
        _require(type(claim) is dict and set(claim) == {"challenge", "receipt"})
        _require(state.get("chat_intent") == {"revision": snap["revision"], "claim_sha256": digest(claim)})
        challenge, receipt = claim["challenge"], claim["receipt"]
        policy = _split(challenge)
        # Historical expiry was enforced by the ledger at consumption.
        _policy(policy, current=False)
        _require(challenge == {**policy, **{k: snap[k] for k in PINS}})
        _receipt(challenge, receipt)
        event = {"decision": receipt["decision"], "revision": snap["revision"],
                 "reviewer_sha256": digest(receipt["reviewer_ref"]), "receipt_sha256": digest(receipt),
                 "nonce_sha256": digest(receipt["nonce"]), "event_sha256": digest(receipt["receipt_ref"]),
                 "proposal_sha256": snap["proposal_sha256"], "scope_sha256": digest(policy["scope"]),
                 "claim_sha256": digest(claim), "synthetic": state["synthetic"],
                 "target_write_authority": False}
        if state.get("chat_review"):
            _require(state["chat_review"] == event)
        else:
            self._session.append("chat_review", event)
        return event

    def verify_and_consume_sigma_review(self, claim):
        claim = deepcopy(claim)
        _require(type(claim) is dict and set(claim) == {"challenge", "receipt"})
        challenge, receipt = claim["challenge"], claim["receipt"]
        _receipt(challenge, receipt)
        with self._session.lock():
            _require(self._displayed_claim == digest(claim))
            self._displayed_claim = None
            snap = self._check(challenge)
            for row in self._session.events():
                if row["operation"] == "chat_review":
                    _require(row["payload"]["nonce_sha256"] != digest(receipt["nonce"])
                             and row["payload"]["event_sha256"] != digest(receipt["receipt_ref"]))
            _policy(_split(challenge))
            # Write the exact commitment before contacting the service. Even a
            # valid-looking receipt for a different decision must fail recovery.
            self._session.append("chat_intent", {"revision": snap["revision"], "claim_sha256": digest(claim)})
            proof = deepcopy(self._authority.consume(deepcopy(claim)))
            expected = {"binding_sha256": digest(claim), "verified": True, "consumed": True, "revoked": False}
            _require(type(proof) is dict and digest(proof) == digest(expected))
            _require(digest(self._authority.lookup(snap["revision"])) == digest(claim))
            current, state = self._snapshot(_split(challenge))
            _require(digest(current) == digest(snap))
            self._record(claim, current, state)
            return expected

    def resume_sigma_review(self, policy):
        """Reconcile an interrupted commit from the authenticated ledger without resubmission."""
        policy = deepcopy(policy)
        with self._session.lock():
            snap, state = self._snapshot(policy)
            claim = deepcopy(self._authority.lookup(snap["revision"]))
            if claim is None:
                _require(not state.get("chat_intent"))
                return None
            _require(claim["challenge"]["scope"] == policy["scope"])
            event = self._record(claim, snap, state)
            return {"binding_sha256": digest(policy), "decision": event["decision"],
                    "receipt_sha256": event["receipt_sha256"], "proposal_sha256": event["proposal_sha256"]}

    def _package_context(self, request):
        snap, state = self._snapshot(request["policy"])
        _require(state.get("chat_review") and state["chat_review"]["decision"] == "accept")
        claim = deepcopy(self._authority.lookup(snap["revision"]))
        event = self._record(claim, snap, state)
        _require(event["receipt_sha256"] == request["receipt_sha256"]
                 and event["proposal_sha256"] == request["proposal_sha256"])
        proof = self._authority.authorize_package(deepcopy(request))
        _require(proof == {"binding_sha256": digest(request), "revision": snap["revision"],
                           "reviewer_ref": snap["reviewer_ref"]})
        _policy(request["policy"])
        review = {k: event[k] for k in ("revision", "proposal_sha256", "receipt_sha256", "reviewer_sha256",
                                        "decision", "scope_sha256")}
        review.update(protocol=PROTOCOL, route=snap["route"], source_sha256=snap["source_sha256"],
                      target_sha256=snap["target_sha256"], converter_sha256=snap["converter_sha256"])
        manifest, files = self._session._package_contents(state, snap["proposal"], review, "sigma-prepush-package.v2")
        return state.get("chat_package"), manifest, files

    def _package(self, request, operation):
        from .validate import validate

        request = deepcopy(request)
        _require(type(request) is dict and set(request) == {"operation", "policy", "proposal_sha256",
                                                           "receipt_sha256", "manifest_sha256"})
        _require(request["operation"] == operation)
        with self._session.lock():
            previous, manifest, files = self._package_context(request)
            expected = digest(manifest)
            if operation == "verify":
                _require(previous and request["manifest_sha256"] == expected)
            else:
                _require(request["manifest_sha256"] is None)
            if previous:
                _require(previous["manifest_sha256"] == expected
                         and re.fullmatch(r"package-[0-9]{6,}-[0-9a-f]{12}", previous["path"]))
                path = self._session.root / previous["path"]
            else:
                path = self._session._persist_package(manifest, files)

            def verify_current(manifest_hash):
                if manifest_hash != expected:
                    return False
                _, current, _ = self._package_context(request)
                return digest(current) == expected

            result = validate(path, verify_chat=verify_current)
            _require(result["security_status"] == "passed")
            _policy(request["policy"])
            if not previous:
                self._session.append("chat_package", {"path": path.name, "manifest_sha256": expected,
                                                       "status": result["status"]})
            return {"binding_sha256": digest(request), "package_id": path.name, "manifest_sha256": expected,
                    "synthetic": manifest["synthetic"], "validation": result["status"],
                    "target_write_authority": False, "migration_accepted": False}

    def prepare_sigma_package(self, request):
        """Separate host-authorized local action. Reopen a previous build on retry."""
        return self._package(request, "prepare")

    def verify_sigma_package(self, request):
        """Recheck the persisted inventory and the host's permission. Never create output."""
        return self._package(request, "verify")
