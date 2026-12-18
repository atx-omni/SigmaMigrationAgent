# Reviewing Sigma proposals in an accelerator

In a connected accelerator, select the migration route and review the exact proposed
files, mappings and blockers in the authenticated control. Choose **Accept**,
**Reject**, **Request changes** or leave the review pending. Return to the same
project in either accelerator to see the recorded decision. A revised proposal
requires a fresh decision. If the control is unavailable, keep the saved run.
No terminal entry or new API key will enable it.

## Prepare a private package

After accepting, ask the assistant to prepare the local package. This is a
separate action. It rechecks the saved event and current permission. Opening
the same proposal from the other accelerator reuses that package. A rejection,
request for changes, expired session or changed source prevents preparation.
No operation exports, publishes or changes a target. Keep a blocked validation
with its run for remediation. Synthetic runs remain synthetic.

## Host integration

The embedding calls `omni_migrator.prepush.review_authority.bind_review_host`
at startup. It supplies the private run directory, assigned `run_ref`, approved
`converter_sha256`, the engagement-relative `requirements` and `target_context`,
a provider backed by its active signed-in user, and a dedicated SQLite connection.
Use a durable database in host-controlled private storage unavailable to the
agent, separate from the run and source checkout. Keep the same database and
run reference across restarts and accelerators. The host owns the connection,
transaction isolation and closure. An in-memory database is rejected.

The returned host implements the existing `sigma-chat-review.v1` interface and
the separate preparation and verification operations. Inject it into OAA as
`sigma_review_host`, or bind it to DMA's coordinator for the same saved scope.
In joint artifact work retain OAA’s design and build gates. The converter uses
POSIX session storage. Windows clients require an approved connection to a
compatible converter host. This code ships no account, desktop sign-in service
or prequalified broker. No application or service endpoint is selected from
project content.

## Review in a signed-in MCP session

Use `omni_migrator.prepush.mcp_review.bind_mcp_review_host` if the deployment
already has an authenticated session and a private, human-only channel for
[MCP forms](https://modelcontextprotocol.io/specification/2025-11-25/client/elicitation).
It supplies the provider and durable form receipts for the host above. Keep
`run_dir`, `run_ref`, `converter_sha256`, `requirements`, `target_context`
and the private `ledger` unchanged. Pass OAA's independent `stage_provider`
for strict design checks. Supply two host functions.

1. `active_session()` returns a fresh `ReviewGrant` from the host's authenticated
   session and independently approved assignment, or `None` on sign-out.
   Use opaque subject, session, assignment and run references. An assignment
   binds the approved converter, synthetic flag, source and target labels,
   `digest([absolute_run_path, digest(first_run_event)])` and the digest of the
   **whole** assigned coordinator scope. The latter includes the engagement,
   route, selection hash, source hash and target hash. Never derive permissions
   or approved pins from the call being checked. Use an absolute expiry in Unix
   seconds and a frozen set of permitted actions (`review`, `prepare`, `verify`).
   Reevaluate membership and revocation on every read. Keep assignment IDs
   stable on restart and retire them on revocation. Rotate the session reference
   on sign-in or connection replacement. Keep a grant stable during a form.
2. `exchange(session_ref, request, deadline)` sends one nested JSON-RPC
   `elicitation/create` request while servicing the original user's active
   tool call. Route it only to that same authenticated client session. Enforce
   the absolute deadline and return the matching human response privately.
   Do not use an agent-accessible input stream, an automatic responder or a
   raw tool argument. Do not log requests or responses. A client advertising
   elicitation alone supplies no identity or assurance of a private display.

Use the negotiated MCP version and capabilities for the current channel. The
adapter accepts form support with versions 2025-06-18 and 2025-11-25.
Leave `private_form_bytes` at zero until an operator has verified the client
shows the full message as inert text, permits an explicit choice without a
default, and keeps the source out of model context and logs. Set it to the
verified byte limit for that channel. The provider caps requests at 512 KiB.
It holds oversize proposals intact. The form never asks for credentials.

The preflight method `inspect_sigma_review` checks the saved run without
presenting a form or consuming a decision. A private request reserves its
revision across both accelerators. Cancel and decline release the reservation
without recording a decision. Reject and request changes are explicit choices.
A lost response holds the revision until the display deadline. A recorded
event without a matching committed review needs host reconciliation. Preserve
the ledger and original run. Never fabricate a response or clear the ledger.
Recovery after a committed review rechecks the authenticated assignment and
original event, even if a new client cannot display forms.

This adapter has no sign-in endpoint. The host retains identity, client
qualification and distribution responsibilities. A plain stdio process or
local API profile cannot supply those assurances. Test with a sample first.

### Signed-in provider methods

- `authorize_sigma(action, run_ref, binding)` returns an opaque authenticated
  subject only for the assigned run and active, authorized session. Verify
  converter pin, scope and local workflow permissions independently. Support
  `review`, `prepare` and `verify` as distinct actions. Never infer permission to
  prepare from a prior acceptance. On denial return no subject.
- `present_sigma_choice(challenge, proposal)` displays the complete inert
  proposal and its source, target, route and revision. Return the user's
  `option_id` and opaque `receipt_ref`, or defer with no result. Preserve the
  actual authenticated event in the host.
- `verify_choice(binding, receipt_ref)` rechecks the exact challenge, selected
  option, displayed proposal hash and authenticated subject. Verify original
  event time and revocation even on recovery. Keep ordinary design-gate
  bindings separate from Sigma bindings. Deny any unrecognized binding.

### Package and receipt checks

A new `sigma-prepush-package.v2` contains a minimal host-review binding.
The converter reconstructs the approved inventory from the current proposal,
checks the persisted bytes and looks up the original event again before
reporting success. A host must reverify the original run and manifest before
handoff. No offline file, claimed subject or boolean can grant that permission.
The standalone CLI retains its OS-reviewed v1 packages and cannot export v2.

### Converter and ledger contract

The authority must be independent of agent-editable files and processes. Only
the embedding supplies it. Verify the deployed runtime and dependency closure
against trusted release pins before loading code. The runtime fingerprint in
the request is a comparison value. It cannot establish trust by itself.

| Method | Required behavior |
| --- | --- |
| `qualify(request)` | Authenticate the active reviewer and check their assignment to the run, scope, source and target. Verify the approved converter fingerprint, revocation and expiry. Bind the exact request digest to the stable run and reviewer references. |
| `present(challenge, proposal)` | Show all proposal content as inert data in the authenticated session with the selected scope, route and revision. Return only a human event bound to the displayed proposal, choice, reviewer, nonce and challenge, or defer. |
| `consume(claim)` | Independently verify the authenticated event, current authorization, full claim, expiry and revision. Atomically enforce a single committed decision per revision and unique nonce and receipt across restarts. Return a proof over the whole claim only after durable storage. |
| `lookup(revision)` | Verify authorization and return the exact committed claim, including its original receipt. Return `None` only for a conclusively unused revision. Raise on ambiguity, service outage, revocation or in-flight consumption. |

Use canonical, sorted compact JSON encoded as UTF-8 with Unicode preserved.
The converter holds the run lock for short checks and ledger operations. Only
`present` may wait for human input. Bound service calls and never reenter a
session lock from a callback. The converter stores a hash of the exact claim
before redemption. If a connection fails during redemption,
`resume_sigma_review` reconciles the authoritative ledger before another prompt.
A missing, inconsistent or unverified ledger leaves the review pending.
The private local event records decision and hashes for correlation. Keep the
original receipt and identifying information in the authenticated service.
