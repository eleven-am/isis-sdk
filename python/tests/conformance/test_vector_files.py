"""Every shared vector file is either exercised by the Python suite or marked out of scope."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

IN_SCOPE = {
    "vectors/v1": {
        "access_token_positive.json",
        "anonymous.json",
        "assertion_binding.json",
        "assertion_positive.json",
        "callers.json",
        "jwks.json",
        "negative.json",
    },
}

OUT_OF_SCOPE = {
    "vectors/v1": {"account_deletions.json", "logout_token_positive.json"},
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


@pytest.mark.parametrize("directory", DIRECTORIES)
def test_every_vector_file_is_classified(spec_dir: Path, directory: str) -> None:
    present = {path.name for path in (spec_dir / directory).iterdir() if path.is_file()}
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
