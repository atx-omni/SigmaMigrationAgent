"""Session-bound review authority for a trusted desktop host or broker.

The embedding supplies its authenticated UI, deployment pins, run assignment,
and a dedicated private SQLite connection outside the agent's workspace. Only
the host may open this ledger. No identity, module path, or permission comes
from tool arguments, project files, or the accelerator process environment.
"""
from __future__ import annotations

from copy import deepcopy
import json
import sqlite3

from .chat_review import (CHOICES, PINS, PROTOCOL, ChatReviewHost, _hash, _policy,
                          _receipt, _ref, _require, _split)
from .session import digest


class ReviewAuthority:
    """One binding per private run. The UI verifies each event independently."""

    def __init__(self, provider, ledger: sqlite3.Connection, *, run_ref, converter_sha256):
        _require(_ref(run_ref) and _hash(converter_sha256))
        _require(not ledger.in_transaction and ledger.execute("PRAGMA database_list").fetchone()[2])
        _require(ledger.execute("PRAGMA journal_mode").fetchone()[0] not in {"off", "memory"})
        ledger.execute("PRAGMA synchronous=FULL")
        ledger.execute("CREATE TABLE IF NOT EXISTS sigma_reviews ("
                       "revision TEXT PRIMARY KEY, nonce TEXT UNIQUE NOT NULL, "
                       "receipt TEXT UNIQUE NOT NULL, event TEXT NOT NULL)")
        self._ledger = ledger
        self._provider = provider
        self._run = run_ref
        self._pin = converter_sha256
        self._challenge = None

    def _authorize(self, action, binding):
        subject = self._provider.authorize_sigma(action, self._run, deepcopy(binding))
        _require(_ref(subject))
        return subject

    def qualify(self, request):
        self._challenge = None
        policy = request["policy"]
        scope = _policy(policy)
        context = {k: v for k, v in request.items() if k != "policy"}
        _require(context["converter_sha256"] == self._pin)
        subject = self._authorize("review", request)
        revision = digest([PROTOCOL, self._run, context, scope])
        self._challenge = deepcopy(dict(policy, revision=revision, reviewer_ref=subject,
                                        converter_sha256=self._pin, proposal_sha256=context["proposal_sha256"]))
        return {"qualified": True, "revoked": False, "binding_sha256": digest(request),
                "run_ref": self._run, "reviewer_ref": subject, "converter_sha256": self._pin}

    def _verify(self, claim):
        challenge, answer = claim["challenge"], claim["receipt"]
        _receipt(challenge, answer)
        active = self._challenge
        _require(active and all(challenge[k] == active[k] for k in (*PINS, "scope")))
        binding = {"challenge": challenge, "option_id": answer["decision"],
                   "displayed_sha256": answer["displayed_sha256"]}
        # Same verifier contract as the accelerators' strict host-choice gates.
        subject = self._provider.verify_choice(deepcopy(binding), answer["receipt_ref"])
        _require(subject == active["reviewer_ref"] and _ref(subject))

    def present(self, challenge, proposal):
        _require(challenge == self._challenge and digest(proposal) == challenge["proposal_sha256"])
        _policy(_split(challenge))
        answer = self._provider.present_sigma_choice(deepcopy(challenge), deepcopy(proposal))
        if answer is None:
            return None
        _require(type(answer) is dict and set(answer) == {"option_id", "receipt_ref"}
                 and answer["option_id"] in CHOICES and _ref(answer["receipt_ref"]))
        receipt = {"decision": answer["option_id"], "receipt_ref": answer["receipt_ref"],
                   "nonce": challenge["nonce"], "binding_sha256": digest(challenge),
                   "reviewer_ref": challenge["reviewer_ref"], "displayed_sha256": digest(proposal)}
        self._verify({"challenge": challenge, "receipt": receipt})
        return receipt

    def consume(self, claim):
        challenge, receipt = claim["challenge"], claim["receipt"]
        _require(challenge == self._challenge)
        _policy(_split(challenge))
        _require(not self._ledger.in_transaction)
        with self._ledger:
            self._ledger.execute("BEGIN IMMEDIATE")
            self._verify(claim)
            _policy(_split(challenge))
            self._ledger.execute("INSERT INTO sigma_reviews VALUES (?, ?, ?, ?)",
                                 (challenge["revision"], challenge["nonce"], digest(receipt["receipt_ref"]),
                                  json.dumps(claim, ensure_ascii=False, allow_nan=False)))
        return {"binding_sha256": digest(claim), "verified": True, "consumed": True, "revoked": False}

    def lookup(self, revision):
        _require(self._challenge and revision == self._challenge["revision"])
        row = self._ledger.execute("SELECT event FROM sigma_reviews WHERE revision=?", (revision,)).fetchone()
        if row is None:
            return None
        claim = json.loads(row[0])
        self._verify(claim)
        return claim

    def authorize_package(self, request):
        active = self._challenge
        _require(active and request["policy"] == _split(active))
        claim = self.lookup(active["revision"])
        _require(claim and claim["receipt"]["decision"] == "accept"
                 and digest(claim["receipt"]) == request["receipt_sha256"]
                 and active["proposal_sha256"] == request["proposal_sha256"])
        _require(request["operation"] in {"prepare", "verify"})
        binding = {"request": request, "revision": active["revision"], "converter_sha256": self._pin}
        _require(self._authorize(request["operation"], binding) == active["reviewer_ref"])
        _policy(request["policy"])
        return {"binding_sha256": digest(request), "revision": active["revision"], "reviewer_ref": active["reviewer_ref"]}


def bind_review_host(run_dir, *, provider, ledger, run_ref, converter_sha256, requirements, target_context):
    """Host startup only. Do not expose this factory as an agent tool."""
    authority = ReviewAuthority(provider, ledger, run_ref=run_ref, converter_sha256=converter_sha256)
    host = ChatReviewHost(run_dir, authority, requirements=requirements, target_context=target_context)
    host.stage_provider = provider
    return host
