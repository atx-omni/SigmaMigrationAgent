"""Offline private-form protocol tests. No client, account or network is used."""
from contextlib import closing
from dataclasses import replace
import json
import sqlite3
import time

import pytest

from omni_migrator.prepush.mcp_review import ReviewGrant, bind_mcp_review_host
from omni_migrator.prepush.session import MODES, digest
from omni_migrator.prepush.source_protocol import capabilities
from tests.test_sigma_prepush_chat_review import offline, proposal_claim, setup_run  # noqa: F401


@pytest.fixture
def host_ledger(tmp_path):
    with closing(sqlite3.connect(tmp_path / "host.sqlite")) as connection:
        yield connection


class Chat:
    def __init__(self, session, policy):
        self.session = session
        self.pin = capabilities()["implementation_sha256"]
        self.messages = []
        self.reply = {"action": "accept", "content": {"decision": "Accept proposal"}}
        self.grant = ReviewGrant(
            "test-human", "session-1", "assignment", "test-run",
            digest([str(session.root), digest(session.events()[0])]), self.pin, digest(policy["scope"]),
            True, frozenset({"review", "prepare", "verify"}), int(time.time()) + 1800,
            "Sales by region", "Test workspace", "2025-11-25", {"elicitation": {"form": {}}}, 512 * 1024)

    def exchange(self, session_ref, request, deadline):
        assert session_ref == self.grant.session_ref
        assert time.time() < deadline <= self.grant.expires_at
        self.messages.append(request)
        return dict(id=request["id"], jsonrpc="2.0", result=self.reply)

    def connect(self, db):
        return bind_mcp_review_host(self.session.root, active_session=lambda: self.grant,
                                    exchange=self.exchange, ledger=db, run_ref="test-run",
                                    converter_sha256=self.pin, requirements="contracts/visual.json",
                                    target_context="inputs/target.json")


@pytest.mark.parametrize("route", MODES)
@pytest.mark.parametrize("selection,expected", [
    ("Accept proposal", "accept"), ("Request changes", "request_changes"), ("Reject proposal", "reject")])
def test_private_form_and_authenticated_reopen(tmp_path, host_ledger, route, selection, expected):
    session, _, policy = setup_run(tmp_path, route)
    chat = Chat(session, policy)
    chat.reply["content"]["decision"] = selection
    host = chat.connect(host_ledger)
    assert host.inspect_sigma_review(policy) == {"state": "ready_to_review", "binding_sha256": digest(policy)}
    assert not chat.messages and not session.state().get("chat_review")
    claim = proposal_claim(host, policy)
    form, = chat.messages
    assert form["method"] == "elicitation/create"
    params = form["params"]
    assert set(params) == {"message", "requestedSchema"}
    assert "default" not in params["requestedSchema"]["properties"]["decision"]
    assert "Practice review" in params["message"]
    assert chat.grant.subject not in params["message"] and policy["nonce"] not in params["message"]
    display = json.loads(params["message"].split("inside it.\n", 1)[1])
    assert display == dict(proposal=session.proposal(), scope=policy["scope"], revision=claim["challenge"]["revision"])
    assert host.verify_and_consume_sigma_review(claim)["verified"] is True
    assert not list(session.root.glob("package-*"))
    fresh = dict(policy, nonce="2" * 64)
    with closing(sqlite3.connect(tmp_path / "host.sqlite")) as reopened:
        chat.grant = replace(chat.grant, session_ref="session-2", private_form_bytes=0)
        other = chat.connect(reopened)
        assert other.inspect_sigma_review(fresh)["state"] == "review_recorded"
        event = other.resume_sigma_review(fresh)
        assert event["decision"] == expected
        request = dict(operation="prepare", policy=fresh, manifest_sha256=None,
                       proposal_sha256=event["proposal_sha256"], receipt_sha256=event["receipt_sha256"])
        if expected == "accept":
            package = other.prepare_sigma_package(request)
            assert package["synthetic"] and not package["target_write_authority"]
            verify = dict(request, operation="verify", manifest_sha256=package["manifest_sha256"])
            assert other.verify_sigma_package(verify)["package_id"] == package["package_id"]
            chat.grant = replace(chat.grant, actions=frozenset({"review"}))
            with pytest.raises(ValueError):
                other.prepare_sigma_package(request)
        else:
            with pytest.raises(ValueError):
                other.prepare_sigma_package(request)
        assert len(chat.messages) == 1


@pytest.mark.parametrize("update,reason", [
    (None, "sign_in_required"), ({"expires_at": 1}, "sign_in_required"),
    ({"actions": frozenset({"prepare"})}, "assignment_required"),
    ({"scope_sha256": "a" * 64}, "assignment_required"),
    ({"converter_sha256": "d" * 64}, "assignment_required"),
    ({"synthetic": False}, "assignment_required"), ({"run_ref": "another"}, "assignment_required"),
    ({"run_sha256": "0" * 64}, "assignment_required"),
    ({"client_capabilities": {}}, "private_form_unavailable"),
    ({"client_capabilities": {"elicitation": {"url": {}}}}, "private_form_unavailable"),
    ({"protocol_version": "2025-03-26"}, "private_form_unavailable"),
    ({"private_form_bytes": 0}, "private_form_unavailable"), ({"private_form_bytes": 34}, "proposal_too_large"),
])
def test_preflight_never_sends_data_to_unqualified_client(tmp_path, host_ledger, update, reason):
    session, _, policy = setup_run(tmp_path)
    chat = Chat(session, policy)
    host = chat.connect(host_ledger)
    chat.grant = replace(chat.grant, **update) if update else None
    assert host.inspect_sigma_review(policy)["state"] == reason
    with pytest.raises(ValueError):
        proposal_claim(host, policy)
    assert not chat.messages and not session.state().get("chat_review")


@pytest.mark.parametrize("action", ["cancel", "decline"])
def test_dismissal_defers_and_allows_user_initiated_retry(tmp_path, host_ledger, action):
    session, _, policy = setup_run(tmp_path)
    chat = Chat(session, policy)
    chat.grant = replace(chat.grant, protocol_version="2025-06-18", client_capabilities={"elicitation": {}})
    host = chat.connect(host_ledger)
    chat.reply = {"action": action}
    assert proposal_claim(host, policy)["receipt"] is None
    assert host.inspect_sigma_review(policy)["state"] == "ready_to_review"
    assert host.resume_sigma_review(policy) is None
    assert host_ledger.execute("SELECT count(*) FROM sigma_forms").fetchone() == (0,)


@pytest.mark.parametrize("failure", ["no_decision", "extra", "replay", "changed_account", "changed_session",
                                     "expired", "revoked", "uncertain"])
def test_untrusted_response_never_records_approval(tmp_path, host_ledger, failure):
    session, _, policy = setup_run(tmp_path)
    chat = Chat(session, policy)
    original = chat.exchange

    def changed(*args):
        result = original(*args)
        if failure == "no_decision":
            result["result"] = {"action": "accept"}
        elif failure == "extra":
            result["result"]["content"]["approver"] = "agent"
        elif failure == "replay":
            result["id"] = "previous"
        elif failure == "changed_account":
            chat.grant = replace(chat.grant, subject="someone-else")
        elif failure == "changed_session":
            chat.grant = replace(chat.grant, session_ref="session-3")
        elif failure == "expired":
            chat.grant = replace(chat.grant, expires_at=1)
        elif failure == "revoked":
            chat.grant = None
        else:
            raise TimeoutError()
        return result

    chat.exchange = changed
    host = chat.connect(host_ledger)
    with pytest.raises((ValueError, TimeoutError)):
        proposal_claim(host, policy)
    assert host_ledger.execute("SELECT count(*) FROM sigma_reviews").fetchone() == (0,)
    assert not session.state().get("chat_review") and not list(session.root.glob("package-*"))


def test_duplicate_display_or_lost_event_is_not_a_new_decision(tmp_path, host_ledger):
    session, _, policy = setup_run(tmp_path)
    chat = Chat(session, policy)
    first = chat.connect(host_ledger)
    other = chat.connect(host_ledger)
    claim = proposal_claim(first, policy)
    assert other.inspect_sigma_review(policy)["state"] == "review_in_progress"
    with pytest.raises(ValueError):
        proposal_claim(other, dict(policy, nonce="0" * 64))
    assert len(chat.messages) == 1
    first.verify_and_consume_sigma_review(claim)
    chat.grant = replace(chat.grant, assignment_ref="new-assignment")
    with pytest.raises(ValueError):
        other.resume_sigma_review(policy)
    chat.grant = replace(chat.grant, assignment_ref="assignment")
    with host_ledger:
        host_ledger.execute("UPDATE sigma_forms SET binding='tampered'")
    with pytest.raises(ValueError):
        other.resume_sigma_review(policy)


@pytest.mark.parametrize("responded", [False, True])
def test_interrupted_display_expires_without_replaying_a_recorded_choice(tmp_path, host_ledger, monkeypatch, responded):
    session, _, policy = setup_run(tmp_path)
    chat = Chat(session, policy)
    host = chat.connect(host_ledger)
    if responded:
        proposal_claim(host, policy)  # The host received a choice but lost the connection before consumption.
    else:
        chat.exchange = lambda *_: (_ for _ in ()).throw(TimeoutError())
        with pytest.raises(TimeoutError):
            proposal_claim(chat.connect(host_ledger), policy)
    fresh = dict(policy, nonce="3" * 64, expires_at=policy["expires_at"] + 300)
    monkeypatch.setattr(time, "time", lambda: policy["expires_at"] + 1)
    reopened = chat.connect(host_ledger)
    expected = "review_verification_required" if responded else "ready_to_review"
    assert reopened.inspect_sigma_review(fresh)["state"] == expected
    assert not session.state().get("chat_review")
    assert host_ledger.execute("SELECT count(*) FROM sigma_reviews").fetchone() == (0,)
