"""Conformance checks for application-owned approval stores."""

from collections.abc import Callable
from copy import deepcopy
from dataclasses import replace

from isis_sdk.approval_model import ApprovalBinding, ApprovalIntent, ApprovalRecord, ApprovalStore
from isis_sdk.approvals import action_approval_digest


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(f"approval store conformance: {message}")


async def run_approval_store_tests(new_store: Callable[[], ApprovalStore]) -> None:
    """Check a fresh approval store inside the app's preferred async test runner."""
    store = new_store()
    intent = ApprovalIntent(
        ApprovalBinding("https://issuer.example.test", "client", "owner", "assistant", "grant"),
        "60eeeeb1-d8e4-42c0-9204-dd06ccb45b85",
        b"fixture",
        "Open profile",
        "Read a receipt",
    )
    draft = ApprovalRecord(
        request_id="8a49ddeb-732f-4ecf-878d-c7e1d8185f86",
        operation_key="fixture-operation",
        action_type="profile.open",
        action_version="1",
        digest=action_approval_digest("profile.open", "1", intent.arguments),
        intent=intent,
        proof_key_id="fixture-key",
        approval_expiry_ms=1_800_000_300_000,
    )
    create_input = deepcopy(draft)
    inserted = await store.create(create_input)
    _require(inserted == draft, "Create did not return the inserted draft")
    object.__setattr__(create_input.intent, "arguments", b"changed")
    _require(await store.read(draft.request_id) == draft, "Create retained its input")
    object.__setattr__(inserted.intent, "arguments", b"changed")
    _require(await store.read(draft.request_id) == draft, "Create exposed a stored snapshot")

    current = replace(
        draft,
        stage="waiting",
        revision=1,
        auth_request_id="475dd844-a8ca-4072-a407-e92b364fd6c1",
        poll_after_ms=1_800_000_240_000,
    )
    cas_input = deepcopy(current)
    _require(await store.compare_and_swap(0, cas_input), "matching revision did not commit")
    object.__setattr__(cas_input.intent, "arguments", b"changed")
    _require(await store.read(draft.request_id) == current, "CAS retained its input")
    duplicate = replace(draft, request_id="fbbae1db-b9cb-4144-8ab3-53f79ac80bad")
    existing = await store.create(duplicate)
    _require(existing == current, "Create did not return the already-committed same-key row")
    object.__setattr__(existing.intent, "arguments", b"changed")
    stored = await store.read(draft.request_id)
    _require(stored == current, "deduplicated Create exposed a stored snapshot")
    if stored is None:
        raise AssertionError("approval store conformance: committed row missing")
    object.__setattr__(stored.intent, "arguments", b"changed")
    _require(await store.read(draft.request_id) == current, "Read exposed stored state")

    stale = replace(current, revision=2, poll_after_ms=current.poll_after_ms + 1)
    _require(not await store.compare_and_swap(0, stale), "stale revision was accepted")
    _require(await store.read(draft.request_id) == current, "Read aliased state or stale CAS wrote")
    _require(await store.read(duplicate.request_id) is None, "missing request was returned")
