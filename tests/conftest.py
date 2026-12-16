"""Shared pytest fixtures for the sandboxctl test suite."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _default_cli_backend(monkeypatch: pytest.MonkeyPatch) -> None:
    """Force the CLI backend for every test by default (004).

    The legacy suite asserts CLI invocation behavior; without this default a
    developer running tests with the `sdk` extra installed (and a live
    gateway) would flip routed operations onto the SDK path and break them
    non-deterministically. SDK-path tests opt in explicitly by setting
    ``SANDBOXCTL_OPENSHELL_BACKEND=auto`` (and injecting a fake client) via
    ``monkeypatch`` — which overrides this fixture's value.
    """
    monkeypatch.setenv("SANDBOXCTL_OPENSHELL_BACKEND", "cli")
    # Running the suite from inside a herdr pane must not change behavior:
    # the in-pane flow is opt-in via HERDR_ENV, and its HERDR_PANE_ID must
    # not leak into pane_split(current=True) tests (#360 review).
    monkeypatch.delenv("HERDR_ENV", raising=False)
    monkeypatch.delenv("HERDR_PANE_ID", raising=False)
    # TERM_PROGRAM=herdr is the second in-pane signal (#387): scrub it so a
    # developer running the suite inside herdr does not flip every open test
    # into the in-pane flow. Tests that need it set it explicitly.
    monkeypatch.delenv("TERM_PROGRAM", raising=False)
