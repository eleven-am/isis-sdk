# Action Approval Guard

Use the application's existing confidential resource API client to create its
approval client. Keep one persistent DPoP signing key available to every worker
that can process the application's approvals. The issuer must advertise CIBA
Poll and the protected resource must opt in to each action type.

Go uses `ServiceClient.Approvals` and `approvals.NewGuard`. TypeScript uses
`ServiceClient.approvals` and `ApprovalGuard`. Rust uses
`ServiceClient::approvals` and `approvals::Guard`. Python uses
`AsyncIssuer.approvals` and `ApprovalGuard`. The app supplies a stable action
type and version, an intent store, and the function that performs the action.

## Decision assurance

By default the client accepts any supported verified decision: `passkey`
with `acr: "phr"` and exactly `amr: ["pop", "mfa"]`, or `totp` or `email_code` with `acr: "0"` and exactly
`amr: ["otp"]` in the same signed ID token.

To require a passkey for an action, configure the approval client used by its
guard:

- Go passes `isis.ApprovalClientOptions{RequirePasskey: true}` to `service.Approvals`.
- TypeScript passes `{ requirePasskey: true }` to `service.approvals`.
- Rust passes `isis_sdk::ApprovalClientOptions { require_passkey: true }` to `service.approvals`.
- Python sets `require_passkey=True` on `issuer.approvals(...)`.

A passkey-required client sends `minimum_method: "passkey"` in the action's
`authorization_details` and refuses a code decision before returning a
consume token. The default request omits `minimum_method`. Use the same
option on workers processing the guard. Missing, unknown or inconsistent
signed methods are refused. Successful polls expose the verified method
alongside the backend consume token. The agent's collect result remains
unchanged.

[Decision method vectors](vectors/v1/approval_decision_methods.json) exercise
the default and opt-in policy across all four SDKs.

## Tool and worker responsibilities

1. Verify the initiating request with the Isis Gate. Extract the original
   grant and its evidence through the approval client. The identities come
   from the signed evidence. A service acting without a person gets
   `owner_required` from the tool and creates no approval. The application
   owns admission and eligibility for its tool.
2. Normalize the arguments with an application-owned encoder and freeze the
   exact encoded bytes. Supply a canonical operation UUID, the application's
   WHAT, the agent's WHY, and an optional link to the app's same-origin
   preview of that revision. Reuse an operation UUID only for retries of that
   same request. The stored intent and the approval request remain the same
   across retries. A different operation UUID needs a separate approval,
   including when its arguments are identical.
3. Return a normal MCP tool result with structured `status: "pending"`, the
   opaque app `request_id`, `expires_at` and `retry_after_seconds`, plus
   short fallback text. Never include the CIBA handle or OAuth artifacts.
   The collect tool verifies a new gated request, passes the same original
   grant binding to `Outcome`, and returns the status or safe result.
   Pass only the binding returned for the current gate-verified request. Never
   read a binding from tool arguments. Missing or foreign requests are
   unavailable. A signed gate diagnostic or a CIBA refusal can report
   `approval_action_not_enabled`, which the SDK classifies separately from
   `owner_required`. A pending outcome includes a retry interval and a phase.
   `awaiting_decision` covers the time before the app claims the effect, including
   the handoff from approval to its start. It includes the exclusive start
   deadline. `executing` means the app has claimed the effect and may be running
   it. It has no expiry. Terminal outcomes omit the phase and retry fields.
4. Schedule the worker independently of agent traffic. Call `Step` promptly
   at the saved CIBA poll time, and again for issued and ready rows. Honor the
   recorded interval and `slow_down`. A 503 `temporarily_unavailable` keeps
   the approval pending. Honor the longer of Retry-After and the base interval.
   The worker consumes with the same
   operation UUID on a retry and persists the resulting execution ID and
   issuer deadline. A lost successful poll has no second token response,
   so recover it as unknown. A consume retry can recover the same execution
   ID before the deadline. Definitive consume refusals settle the intent.
   Transport and 5xx failures can retry with the original operation nonce.
   The worker checks the exclusive start deadline before and after the
   durable start claim. If it has passed at either check, the outcome is
   `expired` and the callback is skipped. Synchronize worker clocks to the
   issuer. The deadline never limits completion of an admitted effect. Go
   passes the worker context unchanged, TypeScript forwards the optional
   worker AbortSignal, and Rust and Python await the effect in the worker
   future or task. The app still rechecks its own eligibility before the
   effect and can report `failed_before_side_effect` when no write occurred.
5. The store must uniquely insert by operation key, return isolated
   snapshots, and durably compare-and-swap a revision. Check the store with
   Go `approvals/storetest.Run`, TypeScript `runApprovalStoreTests` from
   `/testing`, Rust `testing::run_approval_store_tests` with the `testing`
   feature, or Python `isis_sdk.testing.run_approval_store_tests`. The worker commits
   its start claim before calling the function and passes the execution ID as
   its fence. A worker lost during an ambiguous poll or effect may be
   recovered using `RecoverLost` with that exact revision only after the
   original worker is stopped or fenced. This finishes as `unknown`.
   Report worker errors through the application’s protected diagnostics.
   An app-local transaction or downstream idempotency is needed to recover an
   effect by ID. The SDK provides at-most-once callback admission.

Keep frozen arguments, CIBA handles, consume tokens, and any sensitive app
results in protected backend storage. Retain the proof key securely across
restarts. Collect results are `pending`, `refused`, `expired`,
`completed`, `failed_before_side_effect`, or `unknown`. Only safe result
data should go to the agent. Store secret-bearing results separately.

## Digest and time vectors

Compute the digest over the literal ASCII prefix `isis.approval.action.v1`
followed by a zero byte, then three fields. Each field is prefixed by its
unsigned four-byte big-endian byte length. The fields are action type, action
version, and the exact application-encoded argument bytes. The digest is
SHA-256, encoded as unpadded base64url. Bump the action version when
normalization or effect semantics change.

[Approval Guard vectors](vectors/v1/approval_guard.json) cover byte framing,
the exclusive deadline, CIBA status and backoff mappings, and consume dispositions. The approximate
expiry from the initiation response is for poll scheduling. The absolute
`expires_at` from consume governs execution admission without grace.
