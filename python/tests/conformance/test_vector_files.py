"""Every shared vector file is either exercised by the Python suite or marked out of scope."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

IN_SCOPE = {
    "vectors/v1": {
        "access_token_positive.json",
        "anonymous.json",
        "application_origin_lookup.json",
        "approval_guard.json",
        "approval_decision_methods.json",
        "assertion_binding.json",
        "assertion_positive.json",
        "callers.json",
        "gate_confirmation.json",
        "gate_confirmation_origins.json",
        "jwks.json",
        "negative.json",
        "streams_ids.json",
    },
}

OUT_OF_SCOPE = {
    "vectors/v1": {"account_deletions.json", "logout_token_positive.json", "streams_tickets.json"},
    "dpop/v1": {"proofs.json"},
    "profiles/v1": {
        "README.md",
        "authorization.json",
        "challenges.json",
        "client-auth.json",
        "configuration.json",
        "discovery.json",
        "groups.json",
        "jwks.json",
        "logout.json",
        "negative.json",
        "positive.json",
        "profiles.json",
        "refresh.json",
        "token-request.json",
        "token-response.json",
        "userinfo.json",
    },
}

DIRECTORIES = sorted(set(IN_SCOPE) | set(OUT_OF_SCOPE))


def files_below(root: Path) -> set[str]:
    """Return the paths of every file under ``root``, nested directories included."""
    return {path.relative_to(root).as_posix() for path in root.rglob("*") if path.is_file()}


def test_a_file_in_a_nested_directory_is_seen(tmp_path: Path) -> None:
    (tmp_path / "extra").mkdir()
    (tmp_path / "extra" / "new.json").write_text("{}")
    (tmp_path / "known.json").write_text("{}")

    assert files_below(tmp_path) == {"extra/new.json", "known.json"}


@pytest.mark.parametrize("directory", DIRECTORIES)
def test_every_vector_file_is_classified(spec_dir: Path, directory: str) -> None:
    present = files_below(spec_dir / directory)
    classified = IN_SCOPE.get(directory, set()) | OUT_OF_SCOPE.get(directory, set())

    assert present == classified, (
        f"{directory}: unclassified {sorted(present - classified)}, "
        f"missing {sorted(classified - present)}"
    )


def test_no_file_is_both_in_scope_and_out_of_scope() -> None:
    for directory in DIRECTORIES:
        both = IN_SCOPE.get(directory, set()) & OUT_OF_SCOPE.get(directory, set())
        assert not both, f"{directory}: {sorted(both)} are classified both ways"


def test_the_spec_has_no_versioned_directory_the_suite_does_not_know(spec_dir: Path) -> None:
    present = {
        f"{parent.name}/{version.name}"
        for parent in spec_dir.iterdir()
        if parent.is_dir()
        for version in parent.iterdir()
        if version.is_dir() and re.fullmatch(r"v\d+", version.name)
    }

    assert present == set(DIRECTORIES), (
        f"unclassified spec directories: {sorted(present - set(DIRECTORIES))}"
    )
