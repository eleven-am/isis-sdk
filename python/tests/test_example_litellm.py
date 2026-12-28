"""The LiteLLM example, run against the fake issuer with a stand-in for litellm's types."""

from __future__ import annotations

import asyncio
import importlib.util
import sys
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from isis_sdk import Caller, Credential, DiscoveryError, Person, Service, SubjectKind
from isis_sdk.aio import AsyncIssuer
from isis_sdk.testing import FakeIssuer

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "litellm_auth.py"
AUDIENCE = "https://ai.example.test"
BUDGET_SCOPE = "ai:budget:25"


class StandInUserAPIKeyAuth:
    """Keeps the keyword arguments the example passes, as litellm's pydantic model would."""

    def __init__(self, **fields: Any) -> None:
        self.fields = fields


class StandInProxyException(Exception):
    """Takes litellm 1.115.1's ``ProxyException`` constructor arguments."""

    def __init__(
        self, message: str, type: str, param: str | None, code: int | str | None = None
    ) -> None:
        super().__init__(message)
        self.message, self.type, self.param, self.code = message, type, param, str(code)


@pytest.fixture
def example() -> Iterator[ModuleType]:
    """Load the example module and install stand-ins for litellm's types."""
    spec = importlib.util.spec_from_file_location("litellm_auth_example", EXAMPLE)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    types_module = ModuleType("litellm.proxy._types")
    types_module.UserAPIKeyAuth = StandInUserAPIKeyAuth  # type: ignore[attr-defined]
    types_module.ProxyException = StandInProxyException  # type: ignore[attr-defined]
    saved = {
        name: sys.modules.get(name) for name in ("litellm", "litellm.proxy", types_module.__name__)
    }
    sys.modules.update(
        {
            "litellm": ModuleType("litellm"),
            "litellm.proxy": ModuleType("litellm.proxy"),
            types_module.__name__: types_module,
        }
    )
    yield module
    module.configure(None)
    module.set_user_auth_builder(None)
    for name, previous in saved.items():
        if previous is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = previous


@pytest.fixture
def runner() -> Iterator[asyncio.Runner]:
    """One event loop for a whole test, so the gate's lock stays on the loop that uses it."""
    with asyncio.Runner() as loop_runner:
        yield loop_runner


def configured(example: ModuleType, fake: FakeIssuer, runner: asyncio.Runner) -> None:
    """Point the example at a gate on ``fake``."""
    issuer = runner.run(AsyncIssuer.discover(fake.url, fake.options()))
    example.configure(issuer.gate(AUDIENCE))


def litellm_request(token: str | None, path: str = "/chat/completions") -> SimpleNamespace:
    """Build the parts of a Starlette request the example reads."""
    headers = {"x-isis-assertion": token} if token is not None else {}
    return SimpleNamespace(
        method="POST",
        scope={"raw_path": path.encode()},
        url=SimpleNamespace(path=path),
        headers=SimpleNamespace(items=lambda: list(headers.items())),
    )


def service_caller() -> Caller:
    """A service account holding a budget scope."""
    return Caller(
        subject="svc-1",
        kind=SubjectKind.SERVICE,
        credential=Credential.OAUTH,
        scopes=(BUDGET_SCOPE, "ai:chat"),
        groups=("agents",),
        service=Service(name="Agent", slug="agent", owner_id="user-9"),
    )


def test_hook_returns_the_caller_as_user_auth(example: ModuleType, runner: asyncio.Runner) -> None:
    fake = FakeIssuer()
    configured(example, fake, runner)
    token = fake.assertion_bound_to(
        AUDIENCE, service_caller(), "POST", AUDIENCE + "/chat/completions"
    )

    auth = runner.run(example.user_api_key_auth(litellm_request(token), "sk-unused"))

    assert auth.fields == {
        "user_id": "svc-1",
        "metadata": {
            "scopes": [BUDGET_SCOPE, "ai:chat"],
            "groups": ["agents"],
            "kind": "service",
            "credential": "oauth",
            "owner_id": "user-9",
        },
    }


def test_hook_gives_a_person_an_empty_owner(example: ModuleType, runner: asyncio.Runner) -> None:
    fake = FakeIssuer()
    configured(example, fake, runner)
    person = Caller(
        subject="user-1",
        kind=SubjectKind.USER,
        credential=Credential.SESSION,
        person=Person(email="ada@example.test"),
    )
    token = fake.assertion_bound_to(AUDIENCE, person, "POST", AUDIENCE + "/chat/completions")

    auth = runner.run(example.user_api_key_auth(litellm_request(token), ""))

    assert auth.fields["metadata"]["owner_id"] == ""


def test_hook_uses_a_replacement_builder(example: ModuleType, runner: asyncio.Runner) -> None:
    fake = FakeIssuer()
    configured(example, fake, runner)
    seen: list[Caller] = []

    def build(caller: Caller) -> str:
        seen.append(caller)
        return "built"

    example.set_user_auth_builder(build)
    token = fake.assertion_bound_to(
        AUDIENCE, service_caller(), "POST", AUDIENCE + "/chat/completions"
    )

    built = runner.run(example.user_api_key_auth(litellm_request(token), ""))

    assert built == "built"
    assert [caller.subject for caller in seen] == ["svc-1"]


def test_hook_refuses_a_request_without_an_assertion(
    example: ModuleType, runner: asyncio.Runner
) -> None:
    configured(example, FakeIssuer(), runner)

    with pytest.raises(StandInProxyException) as refusal:
        runner.run(example.user_api_key_auth(litellm_request(None), ""))

    assert (refusal.value.code, refusal.value.type) == ("401", "auth_error")


def test_hook_answers_503_when_keys_are_unavailable(
    example: ModuleType, runner: asyncio.Runner
) -> None:
    fake = FakeIssuer()
    configured(example, fake, runner)
    token = fake.assertion_bound_to(
        AUDIENCE, service_caller(), "POST", AUDIENCE + "/chat/completions"
    )
    fake.fail_jwks(500)

    with pytest.raises(StandInProxyException) as refusal:
        runner.run(example.user_api_key_auth(litellm_request(token), ""))

    assert refusal.value.code == "503"


def test_hook_binds_the_assertion_to_the_request_path(
    example: ModuleType, runner: asyncio.Runner
) -> None:
    fake = FakeIssuer()
    configured(example, fake, runner)
    token = fake.assertion_bound_to(AUDIENCE, service_caller(), "POST", AUDIENCE + "/other")

    with pytest.raises(StandInProxyException) as refusal:
        runner.run(example.user_api_key_auth(litellm_request(token), ""))

    assert refusal.value.code == "401"


class CountingDiscovery:
    """Stands in for ``AsyncIssuer``: counts discoveries and fails the first ``failures``."""

    def __init__(self, fake: FakeIssuer, failures: int = 0) -> None:
        self.fake, self.failures = fake, failures
        self.calls = 0
        self.running = 0
        self.most_running = 0

    async def discover(self, issuer_url: str) -> AsyncIssuer:
        """Discover the fake issuer after yielding, so concurrent callers overlap."""
        self.calls += 1
        self.running += 1
        self.most_running = max(self.most_running, self.running)
        try:
            await asyncio.sleep(0.01)
            if self.calls <= self.failures:
                raise DiscoveryError("the discovery request failed")
            return await AsyncIssuer.discover(issuer_url, self.fake.options())
        finally:
            self.running -= 1


@pytest.fixture
def environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Set the two variables the example reads."""
    monkeypatch.setenv("ISIS_ISSUER", "https://isis.test")
    monkeypatch.setenv("ISIS_PUBLIC_ORIGIN", AUDIENCE)


def request_for(fake: FakeIssuer) -> SimpleNamespace:
    """A request carrying a valid assertion from ``fake``."""
    token = fake.assertion_bound_to(
        AUDIENCE, service_caller(), "POST", AUDIENCE + "/chat/completions"
    )
    return litellm_request(token)


@pytest.mark.usefixtures("environment")
def test_failed_discovery_answers_503_and_the_next_request_retries(
    example: ModuleType, runner: asyncio.Runner, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = FakeIssuer()
    discovery = CountingDiscovery(fake, failures=1)
    monkeypatch.setattr(example, "AsyncIssuer", discovery)

    with pytest.raises(StandInProxyException) as outage:
        runner.run(example.user_api_key_auth(request_for(fake), ""))
    auth = runner.run(example.user_api_key_auth(request_for(fake), ""))

    assert (outage.value.code, outage.value.message) == ("503", "isis is unavailable: discovery")
    assert auth.fields["user_id"] == "svc-1"
    assert discovery.calls == 2


@pytest.mark.parametrize("missing", ["ISIS_ISSUER", "ISIS_PUBLIC_ORIGIN"])
@pytest.mark.usefixtures("environment")
def test_a_missing_variable_answers_503_naming_it(
    example: ModuleType, runner: asyncio.Runner, monkeypatch: pytest.MonkeyPatch, missing: str
) -> None:
    monkeypatch.delenv(missing)

    with pytest.raises(StandInProxyException) as outage:
        runner.run(example.user_api_key_auth(request_for(FakeIssuer()), ""))

    assert (outage.value.code, outage.value.message) == (
        "503",
        f"isis is not configured: {missing} is not set",
    )


@pytest.mark.parametrize("failures", [0, 3])
@pytest.mark.usefixtures("environment")
def test_concurrent_first_requests_discover_one_at_a_time(
    example: ModuleType, runner: asyncio.Runner, monkeypatch: pytest.MonkeyPatch, failures: int
) -> None:
    fake = FakeIssuer()
    discovery = CountingDiscovery(fake, failures=failures)
    monkeypatch.setattr(example, "AsyncIssuer", discovery)

    async def burst() -> list[object]:
        calls = [example.user_api_key_auth(request_for(fake), "") for _ in range(5)]
        outcomes: list[object] = await asyncio.gather(*calls, return_exceptions=True)
        return outcomes

    outcomes = runner.run(burst())

    assert discovery.most_running == 1, "two discoveries ran at once"
    refused = [outcome for outcome in outcomes if isinstance(outcome, StandInProxyException)]
    assert len(refused) == failures
    assert discovery.calls == (failures + 1 if failures else 1)
