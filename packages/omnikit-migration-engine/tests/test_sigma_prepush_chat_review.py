"""Synthetic UI and ledger with actual converter outputs and reopened sessions."""
from copy import deepcopy
from pathlib import Path
import socket
import time

import pytest

from omni_migrator.prepush.chat_review import CHOICES, PINS, PROTOCOL, REQUIRED, ChatReviewHost
from omni_migrator.prepush.cli import main
from omni_migrator.prepush.report import report_run
from omni_migrator.prepush.session import MODES, Session, digest
from omni_migrator.prepush.source_protocol import capabilities


class TestAuthority:
    reviewer = "fixture-signed-in-reviewer"
    choice = "accept"
    event = None
    consumed = 0
    revoked = False

    def qualify(self, request):
        return {"binding_sha256": digest(request), "qualified": True, "revoked": self.revoked,
                "reviewer_ref": self.reviewer, "run_ref": "fixture-run",
                "converter_sha256": capabilities()["implementation_sha256"]}

    def present(self, challenge, proposal):
        assert digest(proposal) == challenge["proposal_sha256"]
        self.event = {"binding_sha256": digest(challenge), "displayed_sha256": digest(proposal),
                      "reviewer_ref": self.reviewer, "nonce": challenge["nonce"],
                      "receipt_ref": "fixture-event", "decision": self.choice}
        return self.event

    def consume(self, claim):
        assert not self.revoked and claim["receipt"] == self.event
        assert self.lookup(claim["challenge"]["revision"]) is None
        self.consumed += 1
        self.ledger[claim["challenge"]["revision"]] = deepcopy(claim)
        return {"binding_sha256": digest(claim), "verified": True, "consumed": True, "revoked": False}

    def lookup(self, revision):
        return self.ledger.get(revision)


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("No terminal or network during chat review")
    monkeypatch.setattr(socket.socket, "connect", fail)
    monkeypatch.setattr("builtins.input", fail)


def setup_run(tmp_path, route=MODES[0]):
    examples = Path(__file__).resolve().parents[3] / "examples"
    source, target = tmp_path / "source.json", tmp_path / "target.json"
    source.write_bytes((examples / "retail-supported.json").read_bytes())
    target.write_bytes((examples / "target.json").read_bytes())
    session = Session.initialize(tmp_path / "run", source, target, synthetic=True)
    session.choose(route)
    state = session.state()
    scope = {k: state[k] for k in ("route", "source_sha256", "target_sha256")}
    scope.update(engagement_id="fixture", scope_sha256="b" * 64)
    policy = {"protocol": PROTOCOL, "scope": scope, "nonce": "a" * 64,
              "expires_at": int(time.time()) + 600, "choices": CHOICES.copy(), "require": REQUIRED.copy()}
    auth = TestAuthority()
    auth.ledger = {}
    return session, auth, policy


def bind(session, auth):
    return ChatReviewHost(session.root, auth, requirements="contracts/visual.json", target_context="inputs/target.json")


def proposal_claim(host, policy):
    snap = host.qualify_sigma_review(policy)
    challenge = {**policy, **{k: snap[k] for k in PINS}}
    receipt = host.present_sigma_review(challenge, snap["proposal"])
    return {"challenge": challenge, "receipt": receipt}


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("decision", CHOICES)
def test_recorded_once_without_local_approval_or_package(tmp_path, mode, decision):
    session, auth, policy = setup_run(tmp_path, mode)
    auth.choice = decision
    host = bind(session, auth)
    claim = proposal_claim(host, policy)
    assert claim["receipt"]["displayed_sha256"] == digest(session.proposal())
    assert host.verify_and_consume_sigma_review(claim)["binding_sha256"] == digest(claim)
    reopened = Session(session.root)
    event = reopened.state()["chat_review"]
    assert event["synthetic"] and event["decision"] == decision
    assert not event["target_write_authority"] and event["reviewer_sha256"] == digest(auth.reviewer)
    assert auth.reviewer not in str(event) and "fixture-event" not in str(event)
    assert reopened.status()["review"] == "host_review_recorded" and reopened.status()["chat_review"] == decision
    assert report_run(session.root)["resume"]["operation"] == "host_review_recorded"
    assert main(["review", "--run-dir", str(session.root)]) == 2  # no second terminal prompt
    assert not list(session.root.glob("package-*"))
    with pytest.raises(ValueError):
        reopened.build_package()
    with pytest.raises(ValueError):
        bind(reopened, auth).verify_and_consume_sigma_review(claim)
    assert auth.consumed == 1


@pytest.mark.parametrize("change", ["route", "reselect", "source", "target", "withdraw", "swap_identity",
                                    "revoke", "expiry", "forged", "other_run", "pin", "policy"])
def test_invalidated_before_consume(tmp_path, change, monkeypatch):
    session, auth, policy = setup_run(tmp_path)
    host = bind(session, auth)
    claim = proposal_claim(host, policy)
    if change in ("route", "reselect"):
        session.choose(MODES[int(change == "route")])
    elif change in ("source", "target"):
        (tmp_path / (change + ".json")).write_text("{}")
    elif change == "withdraw":
        session.revoke("approval_withdrawn")
    elif change == "swap_identity":
        auth.reviewer = "different-user"
    elif change == "revoke":
        auth.revoked = True
    elif change == "expiry":
        monkeypatch.setattr(time, "time", lambda: policy["expires_at"])
    elif change == "forged":
        claim["receipt"]["decision"] = "reject"
    elif change == "other_run":
        import shutil
        other = shutil.copytree(session.root, tmp_path / "other")
        other_host = bind(Session(other), auth)
        assert other_host.qualify_sigma_review(policy)["revision"] != claim["challenge"]["revision"]
        host = other_host
    elif change == "pin":
        monkeypatch.setattr("omni_migrator.prepush.chat_review.capabilities",
                            lambda: {"implementation_sha256": "e" * 64})
    elif change == "policy":
        claim["challenge"]["require"] = []
    with pytest.raises(ValueError):
        host.verify_and_consume_sigma_review(claim)
    assert auth.consumed == 0 and not session.state(current=False).get("chat_review")


def test_interrupted_ledger_commit_recovers_once_after_restart(tmp_path, monkeypatch):
    session, auth, policy = setup_run(tmp_path)
    host = bind(session, auth)
    assert host.resume_sigma_review(policy) is None
    claim = proposal_claim(host, policy)
    consume = auth.consume

    def interrupted(value):
        consume(value)
        raise TimeoutError()

    monkeypatch.setattr(auth, "consume", interrupted)
    with pytest.raises(TimeoutError):
        host.verify_and_consume_sigma_review(claim)
    assert not session.state().get("chat_review")
    host = bind(session, auth)
    fresh = dict(policy, nonce="d" * 64)
    with pytest.raises(ValueError):
        host.qualify_sigma_review(fresh)
    result = host.resume_sigma_review(fresh)
    assert result["receipt_sha256"] == digest(claim["receipt"])
    assert host.resume_sigma_review(fresh) == result
    assert len([r for r in session.events() if r["operation"] == "chat_review"]) == 1
    assert auth.consumed == 1
    auth.reviewer = "different-user"
    with pytest.raises(ValueError):
        host.resume_sigma_review(fresh)
    session.choose(MODES[0])
    assert "chat_review" not in session.state() and host.resume_sigma_review(fresh) is None


def test_rejects_substituted_display_and_incomplete_policy(tmp_path):
    session, auth, policy = setup_run(tmp_path)
    host = bind(session, auth)
    with pytest.raises(ValueError):
        host.qualify_sigma_review(dict(policy, require=[]))
    snap = host.qualify_sigma_review(policy)
    challenge = {**policy, **{k: snap[k] for k in PINS}}
    with pytest.raises(ValueError):
        host.present_sigma_review(challenge, dict(snap["proposal"], files={}))
    assert auth.event is None


def test_uncertain_or_substituted_lookup_never_grants_review(tmp_path, monkeypatch):
    session, auth, policy = setup_run(tmp_path)
    host = bind(session, auth)
    claim = proposal_claim(host, policy)
    consume = auth.consume

    def inconsistent(value):
        proof = consume(value)
        auth.ledger[value["challenge"]["revision"]]["receipt"]["decision"] = "reject"
        return proof

    monkeypatch.setattr(auth, "consume", inconsistent)
    with pytest.raises(ValueError):
        host.verify_and_consume_sigma_review(claim)
    assert not session.state().get("chat_review")
    assert Session(session.root).status()["chat_review"] == "pending"
    assert Session(session.root).status()["review"] == "reconcile_host_review"
    assert report_run(session.root)["resume"]["operation"] == "reconcile_host_review"
    with pytest.raises(ValueError):
        bind(session, auth).resume_sigma_review(dict(policy, nonce="d" * 64))
    assert auth.consumed == 1 and not session.state().get("chat_review")


def test_same_receipt_identifier_cannot_cross_revisions(tmp_path):
    session, auth, policy = setup_run(tmp_path)
    host = bind(session, auth)
    host.verify_and_consume_sigma_review(proposal_claim(host, policy))
    session.choose(MODES[0])
    next_claim = proposal_claim(host, dict(policy, nonce="c" * 64))
    with pytest.raises(ValueError):
        host.verify_and_consume_sigma_review(next_claim)
    assert auth.consumed == 1 and not session.state().get("chat_review")


class SyntheticDesktop:
    """Only test fixtures have a scripted choice. Actual UI events are verified separately."""
    subject = "synthetic-employee"
    decision = "accept"
    blocked = None

    def __init__(self):
        self.events = {}

    def authorize_sigma(self, action, run, binding):
        if run == "assigned-run" and action != self.blocked:
            return self.subject

    def present_sigma_choice(self, challenge, proposal):
        ref = "host-only-reference-" + str(len(self.events))
        binding = dict(challenge=challenge, option_id=self.decision, displayed_sha256=digest(proposal))
        self.events[ref] = (deepcopy(binding), self.subject)
        return {"option_id": self.decision, "receipt_ref": ref}

    def verify_choice(self, binding, ref):
        if self.events.get(ref) == (binding, self.subject):
            return self.subject


def desktop_host(session, provider, db):
    from omni_migrator.prepush.review_authority import bind_review_host

    return bind_review_host(session.root, provider=provider, ledger=db, run_ref="assigned-run",
                            converter_sha256=capabilities()["implementation_sha256"],
                            requirements="contracts/visual.json", target_context="inputs/target.json")


@pytest.fixture
def ledger(tmp_path):
    import sqlite3

    db = sqlite3.connect(tmp_path / "host.sqlite")
    yield db
    db.close()


def reviewed(tmp_path, ledger, mode=MODES[0], decision="accept"):
    session, _, policy = setup_run(tmp_path, mode)
    ui = SyntheticDesktop()
    ui.decision = decision
    host = desktop_host(session, ui, ledger)
    claim = proposal_claim(host, policy)
    host.verify_and_consume_sigma_review(claim)
    request = {"operation": "prepare", "policy": dict(policy, nonce="d" * 64), "manifest_sha256": None,
               "proposal_sha256": claim["challenge"]["proposal_sha256"], "receipt_sha256": digest(claim["receipt"])}
    return session, ui, host, request


@pytest.mark.parametrize("mode", MODES)
def test_qualified_desktop_reopen_and_prepare_both_routes(tmp_path, ledger, mode):
    import sqlite3
    from contextlib import closing
    from omni_migrator.prepush.validate import validate
    from omni_migrator.prepush.session import read_json

    session, ui, host, request = reviewed(tmp_path, ledger, mode)
    assert not list(session.root.glob("package-*"))
    assert session.state()["package"] is None
    prepared = host.prepare_sigma_package(request)
    assert prepared["synthetic"] and not prepared["target_write_authority"]
    assert prepared["validation"] == "offline_preflight_passed"
    path = session.root / prepared["package_id"]
    manifest = read_json(path / "manifest.json")
    assert manifest["schema_version"] == "sigma-prepush-package.v2"
    assert "actor" not in manifest["review"] and ui.subject not in str(manifest)
    assert "host-only-reference" not in str(manifest)
    assert any(name.startswith("dbt/") for name in manifest["files"]) == (mode == MODES[1])
    assert validate(path)["security_status"] == "blocked"
    with pytest.raises(ValueError):
        session.export(tmp_path / "unverified.zip")
    with closing(sqlite3.connect(tmp_path / "host.sqlite")) as other:
        reopened = desktop_host(session, ui, other)
        assert reopened.prepare_sigma_package(request) == prepared
        verification = dict(request, operation="verify", manifest_sha256=digest(manifest))
        assert reopened.verify_sigma_package(verification)["manifest_sha256"] == digest(manifest)
        assert len(ui.events) == len(list(session.root.glob("package-*"))) == 1
        assert report_run(session.root)["resume"]["operation"] == "verify_host_package"
        ui.blocked = "verify"
        with pytest.raises(ValueError):
            reopened.verify_sigma_package(verification)
        ui.blocked = None
        (path / "source.json").write_text("{}")
        with pytest.raises(ValueError):
            reopened.verify_sigma_package(verification)
        with pytest.raises(ValueError):
            reopened.prepare_sigma_package(request)


@pytest.mark.parametrize("reason", ["reviewer", "withdrawn", "unassigned", "permission", "stale", "different_claim",
                                    "different_proposal", "different_scope", "reject", "request_changes", "verify_first"])
def test_no_implicit_package_creation(tmp_path, ledger, reason):
    session, ui, host, request = reviewed(tmp_path, ledger, decision=reason if reason in CHOICES else "accept")
    if reason == "reviewer":
        ui.subject = "changed-subject"
    elif reason == "withdrawn":
        ui.events.clear()
    elif reason == "unassigned":
        ui.blocked = "review"
    elif reason == "permission":
        ui.blocked = "prepare"
    elif reason == "stale":
        session.choose(MODES[0])
    elif reason == "different_claim":
        request["receipt_sha256"] = "9" * 64
    elif reason == "different_proposal":
        request["proposal_sha256"] = "9" * 64
    elif reason == "different_scope":
        request["policy"]["scope"]["engagement_id"] = "changed"
    with pytest.raises(ValueError):
        if reason == "verify_first":
            host.verify_sigma_package(dict(request, operation="verify", manifest_sha256="a" * 64))
        else:
            host.prepare_sigma_package(request)
    assert not list(session.root.glob("package-*"))


def test_receipt_requires_durable_unique_ledger_and_verified_choice(tmp_path, ledger):
    import sqlite3
    from contextlib import closing

    session, _, policy = setup_run(tmp_path)
    ui = SyntheticDesktop()
    with closing(sqlite3.connect(":memory:")) as memory, pytest.raises(ValueError):
        desktop_host(session, ui, memory)
    first, second = (desktop_host(session, ui, ledger) for _ in range(2))
    a = proposal_claim(first, policy)
    b = proposal_claim(second, dict(policy, nonce="c" * 64))
    first.verify_and_consume_sigma_review(a)
    with pytest.raises(ValueError):
        second.verify_and_consume_sigma_review(b)
    assert ledger.execute("SELECT count(*) FROM sigma_reviews").fetchone() == (1,)


def test_real_ledger_recovers_interrupted_review_before_preparation(tmp_path, ledger, monkeypatch):
    from contextlib import closing
    import sqlite3

    session, _, policy = setup_run(tmp_path)
    ui = SyntheticDesktop()
    host = desktop_host(session, ui, ledger)
    claim = proposal_claim(host, policy)
    original = Session.append

    def interrupt_local_record(self, operation, payload):
        if operation == "chat_review":
            raise OSError("synthetic disconnect")
        return original(self, operation, payload)

    with monkeypatch.context() as scoped:
        scoped.setattr(Session, "append", interrupt_local_record)
        with pytest.raises(OSError):
            host.verify_and_consume_sigma_review(claim)
    assert session.status()["review"] == "reconcile_host_review"
    with closing(sqlite3.connect(tmp_path / "host.sqlite")) as restored:
        reopened = desktop_host(session, ui, restored)
        policy = dict(policy, nonce="8" * 64)
        verified = reopened.resume_sigma_review(policy)
        request = {"operation": "prepare", "policy": policy, "manifest_sha256": None,
                   "proposal_sha256": verified["proposal_sha256"], "receipt_sha256": verified["receipt_sha256"]}
        assert reopened.prepare_sigma_package(request)["validation"] == "offline_preflight_passed"
        assert len(ui.events) == 1
        assert restored.execute("SELECT count(*) FROM sigma_reviews").fetchone() == (1,)
