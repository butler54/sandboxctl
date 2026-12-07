"""Tests for container health checks and recovery."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from sandboxctl.health import (
    _CONTAINER_PREFIX,
    ComputeState,
    ContainerState,
    GatewayApiState,
    GatewayState,
    HealthReport,
    _target_gateway_env,
    check_compute_state,
    check_container_state,
    check_disk_usage,
    check_gateway_api_state,
    check_gateway_state,
    check_ssh_connectivity,
    check_storage_breakdown,
    diagnose,
    recover_container,
    recover_gateway,
    resolve_container_name,
    resolve_ssh_host,
    resolve_wedge_containers,
)
from sandboxctl.openshell import SandboxError, SshAliasAmbiguityError


class TestGatewayState:
    def test_running_on_darwin(self) -> None:
        with (
            patch("sandboxctl.health.sys") as mock_sys,
            patch("sandboxctl.health._run") as mock_run,
        ):
            mock_sys.platform = "darwin"
            mock_run.return_value = MagicMock(returncode=0)
            assert check_compute_state() == ComputeState.RUNNING

    def test_stopped_on_darwin(self) -> None:
        with (
            patch("sandboxctl.health.sys") as mock_sys,
            patch("sandboxctl.health._run") as mock_run,
        ):
            mock_sys.platform = "darwin"
            mock_run.return_value = MagicMock(returncode=1)
            assert check_compute_state() == ComputeState.STOPPED

    def test_running_on_linux(self) -> None:
        with patch("sandboxctl.health.sys") as mock_sys, patch("sandboxctl.health._run") as mock_run:
            mock_sys.platform = "linux"
            mock_run.return_value = MagicMock(returncode=0)
            assert check_compute_state() == ComputeState.RUNNING

    def test_missing(self) -> None:
        with (
            patch("sandboxctl.health.sys") as mock_sys,
            patch("sandboxctl.health._run", side_effect=FileNotFoundError),
        ):
            mock_sys.platform = "darwin"
            assert check_compute_state() == ComputeState.MISSING

    def test_timeout(self) -> None:
        with (
            patch("sandboxctl.health.sys") as mock_sys,
            patch("sandboxctl.health._run", side_effect=subprocess.TimeoutExpired("cmd", 10)),
        ):
            mock_sys.platform = "darwin"
            assert check_compute_state() == ComputeState.UNKNOWN

    def test_service_running_on_linux(self) -> None:
        with patch("sandboxctl.health.sys") as mock_sys, patch("sandboxctl.health._run") as mock_run:
            mock_sys.platform = "linux"
            mock_run.return_value = MagicMock(returncode=0, stdout="LoadState=loaded\nActiveState=active\n")
            assert check_gateway_state() == GatewayState.RUNNING

    def test_service_missing_on_linux(self) -> None:
        with patch("sandboxctl.health.sys") as mock_sys, patch("sandboxctl.health._run") as mock_run:
            mock_sys.platform = "linux"
            mock_run.return_value = MagicMock(returncode=0, stdout="LoadState=not-found\nActiveState=inactive\n")
            assert check_gateway_state() == GatewayState.MISSING

    def test_brew_service_takes_precedence_on_darwin(self) -> None:
        brew_list = MagicMock(returncode=0)
        brew_services = MagicMock(returncode=0, stdout="Name      Status User File\nopenshell started\n")

        def fake_run(cmd: list[str], **_kwargs: object) -> MagicMock:
            if cmd[:2] == ["brew", "list"]:
                return brew_list
            assert cmd[:2] == ["brew", "services"], f"unexpected command: {cmd}"
            return brew_services

        with (
            patch("sandboxctl.health.sys") as mock_sys,
            patch("sandboxctl.health._run", side_effect=fake_run),
        ):
            mock_sys.platform = "darwin"
            assert check_gateway_state() == GatewayState.RUNNING

    def test_launchagent_running_on_darwin(self) -> None:
        """OpenShell >= 0.1.7: the formula ships no brew service; the gateway
        runs as a user LaunchAgent under the historical brew label."""
        brew_list = MagicMock(returncode=0)
        brew_services = MagicMock(returncode=0, stdout="Name      Status User File\nblack     none\n")
        launchctl = MagicMock(returncode=0, stdout="-\t0\tcom.apple.foo\n20426\t0\tsh.brew.openshell@0.1.7\n")

        def fake_run(cmd: list[str], **_kwargs: object) -> MagicMock:
            if cmd[:2] == ["brew", "list"]:
                return brew_list
            if cmd[:2] == ["brew", "services"]:
                return brew_services
            assert cmd[0] == "launchctl", f"unexpected command: {cmd}"
            return launchctl

        with (
            patch("sandboxctl.health.sys") as mock_sys,
            patch("sandboxctl.health._run", side_effect=fake_run),
        ):
            mock_sys.platform = "darwin"
            assert check_gateway_state() == GatewayState.RUNNING

    def test_launchagent_stopped_on_darwin(self) -> None:
        brew_list = MagicMock(returncode=0)
        brew_services = MagicMock(returncode=0, stdout="Name      Status User File\n")
        launchctl = MagicMock(returncode=0, stdout="-\t78\tsh.brew.openshell\n")

        def fake_run(cmd: list[str], **_kwargs: object) -> MagicMock:
            if cmd[:2] == ["brew", "list"]:
                return brew_list
            if cmd[:2] == ["brew", "services"]:
                return brew_services
            assert cmd[0] == "launchctl", f"unexpected command: {cmd}"
            return launchctl

        with (
            patch("sandboxctl.health.sys") as mock_sys,
            patch("sandboxctl.health._run", side_effect=fake_run),
        ):
            mock_sys.platform = "darwin"
            assert check_gateway_state() == GatewayState.STOPPED

    def test_launchagent_absent_reports_stopped_on_darwin(self) -> None:
        brew_list = MagicMock(returncode=0)
        brew_services = MagicMock(returncode=0, stdout="Name      Status User File\n")
        launchctl = MagicMock(returncode=0, stdout="-\t0\tcom.apple.foo\n")

        def fake_run(cmd: list[str], **_kwargs: object) -> MagicMock:
            if cmd[:2] == ["brew", "list"]:
                return brew_list
            if cmd[:2] == ["brew", "services"]:
                return brew_services
            assert cmd[0] == "launchctl", f"unexpected command: {cmd}"
            return launchctl

        with (
            patch("sandboxctl.health.sys") as mock_sys,
            patch("sandboxctl.health._run", side_effect=fake_run),
        ):
            mock_sys.platform = "darwin"
            assert check_gateway_state() == GatewayState.STOPPED

    def test_recover_gateway_falls_back_to_launchagent_on_darwin(self) -> None:
        brew_restart = MagicMock(returncode=1)  # formula >= 0.1.7 has no service
        launchctl_list = MagicMock(returncode=0, stdout="20426\t0\tsh.brew.openshell@0.1.7\n")
        kickstart = MagicMock(returncode=0)

        def fake_run(cmd: list[str], **_kwargs: object) -> MagicMock:
            if cmd[:3] == ["brew", "services", "restart"]:
                return brew_restart
            if cmd == ["launchctl", "list"]:
                return launchctl_list
            assert cmd[:2] == ["launchctl", "kickstart"], f"unexpected command: {cmd}"
            return kickstart

        with (
            patch("sandboxctl.health.sys") as mock_sys,
            patch("sandboxctl.health._run", side_effect=fake_run) as mock_run,
        ):
            mock_sys.platform = "darwin"
            assert recover_gateway() is True
            kickstart_cmd = mock_run.call_args_list[-1][0][0]
            assert kickstart_cmd[-1] == f"gui/{os.getuid()}/sh.brew.openshell@0.1.7"

    def test_api_unreachable(self) -> None:
        with patch("sandboxctl.openshell.gateway_status", side_effect=SandboxError):
            assert check_gateway_api_state() == GatewayApiState.UNREACHABLE

    def test_api_disconnected(self) -> None:
        with patch("sandboxctl.openshell.gateway_status", return_value={"status": "Disconnected"}):
            assert check_gateway_api_state() == GatewayApiState.UNREACHABLE

    def test_api_connected(self) -> None:
        with patch("sandboxctl.openshell.gateway_status", return_value={"status": "Connected"}):
            assert check_gateway_api_state() == GatewayApiState.RUNNING


class TestDiskUsage:
    def test_warn_threshold(self) -> None:
        with patch(
            "sandboxctl.health._run",
            return_value=MagicMock(
                returncode=0,
                stdout="Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/vda 100 80 20 80% /\n",
            ),
        ):
            result = check_disk_usage()
        assert result is not None
        assert result.severity == "warn"

    def test_fail_threshold(self) -> None:
        with patch(
            "sandboxctl.health._run",
            return_value=MagicMock(
                returncode=0,
                stdout="Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/vda 100 90 10 90% /\n",
            ),
        ):
            result = check_disk_usage()
        assert result is not None
        assert result.severity == "fail"


class TestStorageBreakdown:
    def test_reports_owned_and_shared_volumes(self) -> None:
        responses = [
            MagicMock(returncode=0, stdout='[{"Type":"Images","RawSize":100,"RawReclaimable":5}]'),
            MagicMock(
                returncode=0,
                stdout="openshell-sandbox-one\nopenshell-work-space--two-12345678-1234-1234-1234-123456789abc\n",
            ),
            MagicMock(
                returncode=0,
                stdout='[{"Name":"/openshell-sandbox-one","Mounts":[{"Type":"volume","Name":"owned"},{"Type":"volume","Name":"shared"}]},{"Name":"/openshell-work-space--two-12345678-1234-1234-1234-123456789abc","Mounts":[{"Type":"volume","Name":"shared"}]}]',
            ),
            MagicMock(
                returncode=0,
                stdout='[{"Name":"owned","Mountpoint":"/vol/owned"},{"Name":"shared","Mountpoint":"/vol/shared"}]',
            ),
            MagicMock(returncode=0, stdout="4 /vol/owned\n8 /vol/shared\n"),
        ]
        with patch("sandboxctl.health._run", side_effect=responses):
            result = check_storage_breakdown()
        assert result is not None
        assert result.shared_volumes == ("shared",)
        assert result.sandboxes[0].sandbox_name == "one"
        assert result.sandboxes[0].size_bytes == 4096
        assert result.sandboxes[1].sandbox_name == "work-space/two"
        assert result.sandboxes[1].size_bytes == 0

    def test_rejects_ambiguous_scoped_name(self) -> None:
        responses = [
            MagicMock(returncode=0, stdout="[]"),
            MagicMock(
                returncode=0,
                stdout="openshell-one--dev-12345678-1234-1234-1234-123456789abc\nopenshell-two--dev-12345678-1234-1234-1234-123456789abc\n",
            ),
        ]
        with patch("sandboxctl.health._run", side_effect=responses):
            result = check_storage_breakdown("dev")
        assert result is not None
        assert result.errors == ("Sandbox 'dev' is ambiguous; use workspace/name",)


class TestResolveContainerName:
    def test_matches_legacy_name(self) -> None:
        with patch("sandboxctl.health._run") as mock:
            mock.return_value = MagicMock(returncode=0, stdout=f"{_CONTAINER_PREFIX}mybox\n")
            assert resolve_container_name("mybox") == f"{_CONTAINER_PREFIX}mybox"

    def test_matches_workspace_scoped_name(self) -> None:
        with patch("sandboxctl.health._run") as mock:
            mock.return_value = MagicMock(
                returncode=0,
                stdout="openshell-default--mybox-8b9c3917-fcf7-4b3a-bb20-273c0b9ef1d3\n",
            )
            assert resolve_container_name("mybox") == "openshell-default--mybox-8b9c3917-fcf7-4b3a-bb20-273c0b9ef1d3"

    def test_no_match_returns_none(self) -> None:
        with patch("sandboxctl.health._run") as mock:
            mock.return_value = MagicMock(returncode=0, stdout="some-unrelated-container\n")
            assert resolve_container_name("mybox") is None

    def test_podman_failure_returns_none(self) -> None:
        with patch("sandboxctl.health._run") as mock:
            mock.return_value = MagicMock(returncode=1, stdout="")
            assert resolve_container_name("mybox") is None

    def test_not_found_returns_none(self) -> None:
        with patch("sandboxctl.health._run", side_effect=FileNotFoundError):
            assert resolve_container_name("mybox") is None


class TestContainerState:
    def test_running(self) -> None:
        with (
            patch("sandboxctl.health.resolve_container_name", return_value=f"{_CONTAINER_PREFIX}test"),
            patch("sandboxctl.health._run") as mock,
        ):
            mock.return_value = MagicMock(returncode=0, stdout="Up 2 hours")
            assert check_container_state("test") == ContainerState.RUNNING

    def test_uses_resolved_name(self) -> None:
        with (
            patch("sandboxctl.health.resolve_container_name", return_value=f"{_CONTAINER_PREFIX}mybox"),
            patch("sandboxctl.health._run") as mock,
        ):
            mock.return_value = MagicMock(returncode=0, stdout="Up 2 hours")
            check_container_state("mybox")
            cmd = mock.call_args[0][0]
            assert f"name=^{_CONTAINER_PREFIX}mybox$" in " ".join(cmd)

    def test_stopped(self) -> None:
        with (
            patch("sandboxctl.health.resolve_container_name", return_value=f"{_CONTAINER_PREFIX}test"),
            patch("sandboxctl.health._run") as mock,
        ):
            mock.return_value = MagicMock(returncode=0, stdout="Exited (0) 5 minutes ago")
            assert check_container_state("test") == ContainerState.STOPPED

    def test_missing_when_not_resolvable(self) -> None:
        with patch("sandboxctl.health.resolve_container_name", return_value=None):
            assert check_container_state("test") == ContainerState.MISSING

    def test_paused(self) -> None:
        with (
            patch("sandboxctl.health.resolve_container_name", return_value=f"{_CONTAINER_PREFIX}test"),
            patch("sandboxctl.health._run") as mock,
        ):
            mock.return_value = MagicMock(returncode=0, stdout="Paused")
            assert check_container_state("test") == ContainerState.PAUSED


class TestHealthReport:
    def test_healthy(self) -> None:
        report = HealthReport(
            sandbox_name="test",
            container_state=ContainerState.RUNNING,
            compute_state=ComputeState.RUNNING,
            gateway_state=GatewayState.RUNNING,
            gateway_api_state=GatewayApiState.RUNNING,
            ssh_reachable=True,
            recovery_action="none",
            details=[],
        )
        assert report.healthy is True

    def test_unhealthy_stopped(self) -> None:
        report = HealthReport(
            sandbox_name="test",
            container_state=ContainerState.STOPPED,
            compute_state=ComputeState.RUNNING,
            gateway_state=GatewayState.RUNNING,
            gateway_api_state=GatewayApiState.RUNNING,
            ssh_reachable=False,
            recovery_action="container_restarted",
            details=[],
        )
        assert report.healthy is False


class TestDiagnose:
    def test_healthy_sandbox(self) -> None:
        with (
            patch("sandboxctl.health.check_gateway_state", return_value=GatewayState.RUNNING),
            patch("sandboxctl.health.check_compute_state", return_value=ComputeState.RUNNING),
            patch("sandboxctl.health.check_gateway_api_state", return_value=GatewayApiState.RUNNING),
            patch("sandboxctl.health.check_container_state", return_value=ContainerState.RUNNING),
            patch("sandboxctl.health.check_ssh_connectivity", return_value=True),
        ):
            report = diagnose("test")
            assert report.healthy is True
            assert report.recovery_action == "none"

    def test_diagnose_passes_strict_ssh_to_the_probe(self) -> None:
        """A pre-repair doctor diagnosis must verify, not pre-trust, the host key."""
        with (
            patch("sandboxctl.health.check_gateway_state", return_value=GatewayState.RUNNING),
            patch("sandboxctl.health.check_compute_state", return_value=ComputeState.RUNNING),
            patch("sandboxctl.health.check_gateway_api_state", return_value=GatewayApiState.RUNNING),
            patch("sandboxctl.health.check_container_state", return_value=ContainerState.RUNNING),
            patch("sandboxctl.health.check_ssh_connectivity", return_value=True) as mock_ssh,
        ):
            diagnose("test", strict_ssh=True)

        mock_ssh.assert_called_once_with("test", strict=True)

    def test_diagnose_default_probe_stays_permissive(self) -> None:
        """open/health keep the historical permissive probe."""
        with (
            patch("sandboxctl.health.check_gateway_state", return_value=GatewayState.RUNNING),
            patch("sandboxctl.health.check_compute_state", return_value=ComputeState.RUNNING),
            patch("sandboxctl.health.check_gateway_api_state", return_value=GatewayApiState.RUNNING),
            patch("sandboxctl.health.check_container_state", return_value=ContainerState.RUNNING),
            patch("sandboxctl.health.check_ssh_connectivity", return_value=True) as mock_ssh,
        ):
            diagnose("test")

        mock_ssh.assert_called_once_with("test", strict=False)

    def test_ssh_alias_ambiguity_is_reported_and_fatal(self) -> None:
        """diagnose records the ambiguity and never marks the sandbox healthy."""
        with (
            patch("sandboxctl.health.check_gateway_state", return_value=GatewayState.RUNNING),
            patch("sandboxctl.health.check_compute_state", return_value=ComputeState.RUNNING),
            patch("sandboxctl.health.check_gateway_api_state", return_value=GatewayApiState.RUNNING),
            patch("sandboxctl.health.check_container_state", return_value=ContainerState.RUNNING),
            patch(
                "sandboxctl.health.check_ssh_connectivity",
                side_effect=SshAliasAmbiguityError("test", "alias(es) openshell-test.default are ambiguous"),
            ),
        ):
            report = diagnose("test")

        assert report.healthy is False
        assert report.ssh_alias_ambiguity is not None
        assert "ambiguous" in report.ssh_alias_ambiguity
        assert any("Refusing to use it" in detail for detail in report.details)

    def test_gateway_resolution_error_is_explicit_not_an_active_gateway_fallback(self) -> None:
        """A stale/unresolvable association must raise, never silently use the active gateway."""
        with patch(
            "sandboxctl.openshell.gateway_env_for_sandbox",
            side_effect=SandboxError("gateway 'gone' is not configured"),
        ):
            with pytest.raises(SandboxError, match="not configured"):
                _target_gateway_env("test")

    def test_starting_wedge_with_running_container_enters_recovery(self) -> None:
        """#236 review: RUNNING stale containers + Starting/SupervisorNotConnected must recover."""
        with (
            patch("sandboxctl.health.check_gateway_state", return_value=GatewayState.RUNNING),
            patch("sandboxctl.health.check_compute_state", return_value=ComputeState.RUNNING),
            patch("sandboxctl.health.check_gateway_api_state", return_value=GatewayApiState.RUNNING),
            patch(
                "sandboxctl.health.check_container_state",
                side_effect=[ContainerState.RUNNING, ContainerState.RUNNING],
            ),
            patch("sandboxctl.health._is_starting_wedge", return_value=True) as mock_wedge,
            patch("sandboxctl.health._recover_starting_wedge", return_value=True) as mock_recover,
            patch("sandboxctl.health.check_ssh_connectivity", return_value=True),
        ):
            report = diagnose("test", auto_recover=True)

        assert mock_wedge.called
        mock_recover.assert_called_once()
        assert report.recovery_action == "starting_wedge_recovered"
        assert report.healthy is True

    def test_starting_wedge_with_running_container_recovery_failure(self) -> None:
        """A failed wedge recovery is reported, never silently skipped as healthy."""
        with (
            patch("sandboxctl.health.check_gateway_state", return_value=GatewayState.RUNNING),
            patch("sandboxctl.health.check_compute_state", return_value=ComputeState.RUNNING),
            patch("sandboxctl.health.check_gateway_api_state", return_value=GatewayApiState.RUNNING),
            patch("sandboxctl.health.check_container_state", return_value=ContainerState.RUNNING),
            patch("sandboxctl.health._is_starting_wedge", return_value=True),
            patch("sandboxctl.health._recover_starting_wedge", return_value=False),
            patch("sandboxctl.health.check_ssh_connectivity", return_value=False),
        ):
            report = diagnose("test", auto_recover=True)

        assert report.recovery_action == "starting_wedge_recovery_failed"
        assert not report.healthy

    def test_starting_wedge_recovery_failure_stays_unhealthy_with_ssh_ok(self) -> None:
        """A failed wedge recovery must not be masked by a successful SSH probe."""
        with (
            patch("sandboxctl.health.check_gateway_state", return_value=GatewayState.RUNNING),
            patch("sandboxctl.health.check_compute_state", return_value=ComputeState.RUNNING),
            patch("sandboxctl.health.check_gateway_api_state", return_value=GatewayApiState.RUNNING),
            patch("sandboxctl.health.check_container_state", return_value=ContainerState.RUNNING),
            patch("sandboxctl.health._is_starting_wedge", return_value=True),
            patch("sandboxctl.health._recover_starting_wedge", return_value=False),
            patch("sandboxctl.health.check_ssh_connectivity", return_value=True),
        ):
            report = diagnose("test", auto_recover=True)

        assert report.recovery_action == "starting_wedge_recovery_failed"
        assert report.ssh_reachable is True
        assert report.wedge_recovery_failed is True
        assert report.healthy is False
        assert any("manual recovery" in detail for detail in report.details)

    def test_starting_wedge_phase_output_with_running_container_enters_recovery(self) -> None:
        """End-to-end detector: real Starting/SupervisorNotConnected output routes to recovery."""
        uuid = "8b9c3917-fcf7-4b3a-bb20-273c0b9ef1d3"
        sandbox_container = f"openshell-default--mybox-{uuid}"
        supervisor_container = f"openshell-supervisor-{uuid}"
        cli_results = [
            MagicMock(returncode=0, stdout=f"Phase: Starting\nReason: SupervisorNotConnected\nID: {uuid}", stderr=""),
            MagicMock(returncode=0, stdout=f"Phase: Starting\nReason: SupervisorNotConnected\nID: {uuid}", stderr=""),
            MagicMock(returncode=0, stdout="Phase: Error", stderr=""),
            MagicMock(returncode=0, stderr="", stdout=""),
            MagicMock(returncode=0, stderr="", stdout=""),
        ]
        run_results = [
            MagicMock(returncode=0, stdout=supervisor_container),
            MagicMock(returncode=0, stdout=""),
            MagicMock(returncode=0, stdout=""),
        ]
        with (
            patch("sandboxctl.health.check_gateway_state", return_value=GatewayState.RUNNING),
            patch("sandboxctl.health.check_compute_state", return_value=ComputeState.RUNNING),
            patch("sandboxctl.health.check_gateway_api_state", return_value=GatewayApiState.RUNNING),
            patch(
                "sandboxctl.health.check_container_state",
                side_effect=[ContainerState.RUNNING, ContainerState.RUNNING],
            ),
            patch("sandboxctl.health._target_gateway_env", return_value=None),
            patch("sandboxctl.health._container_candidates", return_value=[sandbox_container]),
            patch("sandboxctl.health._openshell_cli", side_effect=cli_results),
            patch("sandboxctl.health._run", side_effect=run_results),
            patch("sandboxctl.health.check_ssh_connectivity", return_value=True),
        ):
            report = diagnose("mybox", auto_recover=True)

        assert report.recovery_action == "starting_wedge_recovered"
        assert report.container_state == ContainerState.RUNNING

    def test_stopped_container_auto_recovers(self) -> None:
        with (
            patch("sandboxctl.health.check_gateway_state", return_value=GatewayState.RUNNING),
            patch("sandboxctl.health.check_compute_state", return_value=ComputeState.RUNNING),
            patch("sandboxctl.health.check_gateway_api_state", return_value=GatewayApiState.RUNNING),
            patch("sandboxctl.health.check_container_state", return_value=ContainerState.STOPPED),
            patch("sandboxctl.health.recover_container", return_value=True),
            patch("sandboxctl.health.check_ssh_connectivity", return_value=True),
        ):
            report = diagnose("test", auto_recover=True)
            assert report.recovery_action == "container_restarted"

    def test_missing_container_needs_recreate(self) -> None:
        with (
            patch("sandboxctl.health.check_gateway_state", return_value=GatewayState.RUNNING),
            patch("sandboxctl.health.check_compute_state", return_value=ComputeState.RUNNING),
            patch("sandboxctl.health.check_gateway_api_state", return_value=GatewayApiState.RUNNING),
            patch("sandboxctl.health.check_container_state", return_value=ContainerState.MISSING),
        ):
            report = diagnose("test")
            assert report.recovery_action == "container_missing_needs_recreate"
            assert not report.healthy

    def test_gateway_down_auto_recovers(self) -> None:
        with (
            patch(
                "sandboxctl.health.check_gateway_state",
                side_effect=[GatewayState.STOPPED, GatewayState.RUNNING],
            ),
            patch("sandboxctl.health.check_compute_state", return_value=ComputeState.RUNNING),
            patch("sandboxctl.health.recover_gateway", return_value=True),
            patch("sandboxctl.health.check_gateway_api_state", return_value=GatewayApiState.RUNNING),
            patch("sandboxctl.health.check_container_state", return_value=ContainerState.RUNNING),
            patch("sandboxctl.health.check_ssh_connectivity", return_value=True),
        ):
            report = diagnose("test", auto_recover=True)
            assert report.recovery_action == "gateway_restarted"

    def test_no_auto_recover(self) -> None:
        with (
            patch("sandboxctl.health.check_compute_state", return_value=ComputeState.RUNNING),
            patch("sandboxctl.health.check_gateway_state", return_value=GatewayState.STOPPED),
        ):
            report = diagnose("test", auto_recover=False)
            assert report.recovery_action == "gateway_not_running"
            assert not report.healthy

    def test_gateway_recovery_failure(self) -> None:
        with (
            patch("sandboxctl.health.check_gateway_state", return_value=GatewayState.STOPPED),
            patch("sandboxctl.health.check_compute_state", return_value=ComputeState.RUNNING),
            patch("sandboxctl.health.recover_gateway", return_value=False),
        ):
            report = diagnose("test", auto_recover=True)
            assert report.recovery_action == "gateway_recovery_failed"
            assert not report.healthy

    def test_container_recovery_failure(self) -> None:
        with (
            patch("sandboxctl.health.check_gateway_state", return_value=GatewayState.RUNNING),
            patch("sandboxctl.health.check_compute_state", return_value=ComputeState.RUNNING),
            patch("sandboxctl.health.check_gateway_api_state", return_value=GatewayApiState.RUNNING),
            patch("sandboxctl.health.check_container_state", return_value=ContainerState.STOPPED),
            patch("sandboxctl.health.recover_container", return_value=False),
        ):
            report = diagnose("test", auto_recover=True)
            assert report.recovery_action == "container_recovery_failed"


class TestSshConnectivity:
    def test_reachable(self) -> None:
        with patch("sandboxctl.health._run") as mock:
            mock.return_value = MagicMock(returncode=0, stdout="ok")
            assert check_ssh_connectivity("test") is True

    def test_prefers_workspace_scoped_alias(self) -> None:
        with patch("sandboxctl.health._run") as mock:
            mock.return_value = MagicMock(returncode=0, stdout="ok")
            check_ssh_connectivity("mybox")
            cmd = mock.call_args[0][0]
            assert "openshell-mybox.default" in cmd

    def test_falls_back_to_bare_alias(self) -> None:
        with patch("sandboxctl.health._run") as mock:
            # First attempt (.default) fails, second (bare) succeeds
            mock.side_effect = [
                MagicMock(returncode=1, stdout=""),
                MagicMock(returncode=0, stdout="ok"),
            ]
            assert check_ssh_connectivity("mybox") is True
            assert mock.call_count == 2
            second_cmd = mock.call_args_list[1][0][0]
            assert "openshell-mybox" in second_cmd
            assert "openshell-mybox.default" not in second_cmd

    def test_unreachable(self) -> None:
        with patch("sandboxctl.health._run") as mock:
            mock.return_value = MagicMock(returncode=1, stdout="")
            assert check_ssh_connectivity("test") is False

    def test_timeout(self) -> None:
        with patch("sandboxctl.health._run", side_effect=subprocess.TimeoutExpired("cmd", 5)):
            assert check_ssh_connectivity("test") is False

    def test_not_found(self) -> None:
        with patch("sandboxctl.health._run", side_effect=FileNotFoundError):
            assert check_ssh_connectivity("test") is False

    def test_resolve_ssh_host_returns_none_when_unreachable(self) -> None:
        with patch("sandboxctl.health._run") as mock:
            mock.return_value = MagicMock(returncode=1, stdout="")
            assert resolve_ssh_host("test") is None

    def test_check_ssh_connectivity_forwards_strict(self) -> None:
        with patch("sandboxctl.health.resolve_ssh_host", return_value="openshell-test.default") as mock_resolve:
            assert check_ssh_connectivity("test", timeout=3, strict=True) is True

        mock_resolve.assert_called_once_with("test", timeout=3, strict=True)

    def test_resolve_ssh_host_default_probe_is_permissive(self) -> None:
        """health/open keep the historical non-strict probe."""
        with patch("sandboxctl.health._run") as mock:
            mock.return_value = MagicMock(returncode=1, stdout="")
            resolve_ssh_host("test")

        cmd = mock.call_args_list[0].args[0]
        assert "StrictHostKeyChecking=no" in cmd
        assert "BatchMode=yes" not in cmd

    def test_resolve_ssh_host_strict_probe_verifies_the_key(self) -> None:
        """doctor must not pre-trust a host key or prompt interactively."""
        with patch("sandboxctl.health._run") as mock:
            mock.return_value = MagicMock(returncode=0, stdout="ok\n")
            assert resolve_ssh_host("test", strict=True) == "openshell-test.default"

        cmd = mock.call_args_list[0].args[0]
        assert "StrictHostKeyChecking=yes" in cmd
        assert "BatchMode=yes" in cmd
        assert "StrictHostKeyChecking=no" not in cmd

    def test_resolve_ssh_host_raises_on_ambiguous_alias(self) -> None:
        """An ambiguous alias is never probed: it may target another sandbox."""
        with (
            patch(
                "sandboxctl.openshell.ssh_alias_ambiguity",
                return_value="alias(es) openshell-test.default are ambiguous",
            ),
            patch("sandboxctl.health._run") as mock_run,
            pytest.raises(SshAliasAmbiguityError, match="ambiguous"),
        ):
            resolve_ssh_host("test")

        mock_run.assert_not_called()

    def test_check_ssh_connectivity_propagates_ambiguity(self) -> None:
        with (
            patch(
                "sandboxctl.openshell.ssh_alias_ambiguity",
                return_value="alias(es) openshell-test.default are ambiguous",
            ),
            patch("sandboxctl.health._run") as mock_run,
            pytest.raises(SshAliasAmbiguityError),
        ):
            check_ssh_connectivity("test")

        mock_run.assert_not_called()

    def test_resolve_ssh_host_blocks_unmarked_dotted_config_entry(self, tmp_path: Path) -> None:
        """Filesystem-level: the real ssh_config ambiguity blocks the probe."""
        config_dir = tmp_path / ".config" / "openshell"
        config_dir.mkdir(parents=True)
        (config_dir / "ssh_config").write_text("Host openshell-test.default\n  HostName 10.0.0.9\n")

        with (
            patch("sandboxctl.openshell.Path.home", return_value=tmp_path),
            patch("sandboxctl.health._run") as mock_run,
            pytest.raises(SshAliasAmbiguityError, match="ambiguous"),
        ):
            resolve_ssh_host("test")

        mock_run.assert_not_called()


class TestRecoveryFunctions:
    def test_recover_gateway_success_on_darwin(self) -> None:
        with (
            patch("sandboxctl.health.sys") as mock_sys,
            patch("sandboxctl.health._run") as mock_run,
        ):
            mock_sys.platform = "darwin"
            mock_run.return_value = MagicMock(returncode=0)
            assert recover_gateway() is True

    def test_recover_gateway_restarts_service_on_linux(self) -> None:
        with patch("sandboxctl.health.sys") as mock_sys, patch("sandboxctl.health._run") as mock_run:
            mock_sys.platform = "linux"
            mock_run.return_value = MagicMock(returncode=0)
            assert recover_gateway() is True
            assert mock_run.call_args.args[0] == ["systemctl", "--user", "restart", "openshell-gateway"]

    def test_recover_gateway_failure(self) -> None:
        with (
            patch("sandboxctl.health.sys") as mock_sys,
            patch("sandboxctl.health._run", side_effect=FileNotFoundError),
        ):
            mock_sys.platform = "darwin"
            assert recover_gateway() is False

    def test_recover_gateway_timeout(self) -> None:
        with (
            patch("sandboxctl.health.sys") as mock_sys,
            patch("sandboxctl.health._run", side_effect=subprocess.TimeoutExpired("cmd", 60)),
        ):
            mock_sys.platform = "darwin"
            assert recover_gateway() is False

    def test_recover_container_success(self) -> None:
        with (
            patch("sandboxctl.health.resolve_container_name", return_value=f"{_CONTAINER_PREFIX}test"),
            patch("sandboxctl.health._run") as mock,
        ):
            mock.return_value = MagicMock(returncode=0)
            assert recover_container("test") is True

    def test_recover_container_is_gateway_mediated(self) -> None:
        """The gateway must start the sandbox; raw podman start cannot re-provision."""
        with (
            patch("sandboxctl.health.resolve_container_name") as mock_resolve,
            patch("sandboxctl.health._run") as mock,
        ):
            mock.return_value = MagicMock(returncode=0)
            assert recover_container("mybox") is True
            cmd = mock.call_args[0][0]
            assert cmd == ["openshell", "sandbox", "start", "mybox"]
            mock_resolve.assert_not_called()

    def test_recover_container_error_phase_stops_then_starts(self) -> None:
        """Sandboxes in the Error phase must be stopped before StartSandbox."""
        results = [
            MagicMock(returncode=1, stderr="stop the sandbox before retrying start", stdout=""),
            MagicMock(returncode=0, stderr="", stdout=""),
            MagicMock(returncode=0, stderr="", stdout=""),
        ]
        with (
            patch("sandboxctl.health.resolve_container_name") as mock_resolve,
            patch("sandboxctl.health._run", side_effect=results) as mock,
        ):
            assert recover_container("test") is True
            cmds = [call.args[0] for call in mock.call_args_list]
            assert cmds == [
                ["openshell", "sandbox", "start", "test"],
                ["openshell", "sandbox", "stop", "test"],
                ["openshell", "sandbox", "start", "test"],
            ]
            mock_resolve.assert_not_called()

    def test_recover_container_falls_back_to_podman_start_with_verified_identity(self) -> None:
        """Older gateways: raw start only after the gateway verifies the container UUID."""
        uuid = "8b9c3917-fcf7-4b3a-bb20-273c0b9ef1d3"
        container = f"openshell-default--mybox-{uuid}"
        cli_results = [
            MagicMock(returncode=1, stderr="gateway rejected start", stdout=""),
            # #236 Starting-wedge phase probe: unreadable → no wedge.
            MagicMock(returncode=1, stderr="", stdout=""),
            # Identity probe: the gateway reports the sandbox UUID.
            MagicMock(returncode=0, stdout=f"Name: mybox\nID: {uuid}\n", stderr=""),
        ]
        with (
            patch("sandboxctl.health._container_candidates", return_value=[container]),
            patch("sandboxctl.health._openshell_cli", side_effect=cli_results) as mock_cli,
            patch("sandboxctl.health._run") as mock_run,
        ):
            mock_run.return_value = MagicMock(returncode=0)
            assert recover_container("mybox", env={}) is True

        cli_cmds = [call.args[0] for call in mock_cli.call_args_list]
        assert cli_cmds[0] == ["sandbox", "start", "mybox"]
        assert ["sandbox", "get", "mybox"] in cli_cmds
        start_cmds = [call.args[0] for call in mock_run.call_args_list if call.args[0][:2] == ["podman", "start"]]
        assert start_cmds == [["podman", "start", container]]

    def test_recover_container_unreachable_gateway_refuses_raw_start(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Unreachable gateway: no identity → refuse instead of starting the first name match."""
        uuid = "8b9c3917-fcf7-4b3a-bb20-273c0b9ef1d3"
        container = f"openshell-default--mybox-{uuid}"
        cli_results = [
            MagicMock(returncode=1, stderr="gateway unreachable", stdout=""),
            # wedge probe
            MagicMock(returncode=1, stderr="", stdout=""),
            # identity probe: gateway still unreachable
            MagicMock(returncode=1, stderr="gateway unreachable", stdout=""),
        ]
        with (
            patch("sandboxctl.health._container_candidates", return_value=[container]),
            patch("sandboxctl.health._openshell_cli", side_effect=cli_results),
            patch("sandboxctl.health._run") as mock_run,
        ):
            mock_run.return_value = MagicMock(returncode=0)
            assert recover_container("mybox", env={}) is False

        # Never act on a sole local name match alone.
        for call in mock_run.call_args_list:
            cmd = call.args[0]
            assert cmd[:2] not in (["podman", "start"], ["podman", "stop"])
            assert "volume" not in " ".join(cmd)

        err = capsys.readouterr().err
        assert "refusing to start" in err
        assert container in err
        assert "openshell sandbox get mybox" in err

    def test_recover_container_failure(self) -> None:
        with (
            patch("sandboxctl.health.resolve_container_name", return_value=f"{_CONTAINER_PREFIX}test"),
            patch("sandboxctl.health._run", side_effect=FileNotFoundError),
        ):
            assert recover_container("test") is False

    def test_recover_container_missing_returns_false(self) -> None:
        with (
            patch("sandboxctl.health.resolve_container_name", return_value=None),
            patch("sandboxctl.health._run") as mock,
        ):
            # Gateway start fails and there is no container to fall back to.
            mock.return_value = MagicMock(returncode=1, stderr="not found", stdout="")
            assert recover_container("test") is False


class TestRecoverStartingWedge:
    """#236: sandbox wedged in Starting with stale running containers."""

    UUID = "8b9c3917-fcf7-4b3a-bb20-273c0b9ef1d3"
    UUID_OTHER = "11111111-2222-3333-4444-555555555555"
    SANDBOX_CONTAINER = f"openshell-default--mybox-{UUID}"
    SUPERVISOR_CONTAINER = f"openshell-supervisor-{UUID}"

    def test_wedge_detected_via_stderr_stops_containers_then_restarts(self, capsys: pytest.CaptureFixture[str]) -> None:
        """'already running generation' → podman stop of sandbox+supervisor, phase-wait, stop → start."""
        cli_results = [
            # gateway start rejected: stale generation still running
            MagicMock(returncode=1, stderr="Podman sandbox is already running generation 3", stdout=""),
            # sandbox get: exact UUID for the wedge containers
            MagicMock(returncode=0, stdout=f"Name: mybox\nID: {self.UUID}\n", stderr=""),
            # phase probe during the bounded wait: phase left Starting (Error)
            MagicMock(returncode=0, stdout="Name: mybox\nPhase: Error\n", stderr=""),
            # gateway stop after the containers were stopped
            MagicMock(returncode=0, stderr="", stdout=""),
            # gateway start retry
            MagicMock(returncode=0, stderr="", stdout=""),
        ]
        run_results = [
            # supervisor existence probe
            MagicMock(returncode=0, stdout=self.SUPERVISOR_CONTAINER),
            # podman stop: sandbox container
            MagicMock(returncode=0, stdout=""),
            # podman stop: supervisor container
            MagicMock(returncode=0, stdout=""),
        ]
        with (
            patch("sandboxctl.health._container_candidates", return_value=[self.SANDBOX_CONTAINER]),
            patch("sandboxctl.health._openshell_cli", side_effect=cli_results) as mock_cli,
            patch("sandboxctl.health._run", side_effect=run_results) as mock_run,
        ):
            assert recover_container("mybox") is True

        cli_cmds = [call.args[0] for call in mock_cli.call_args_list]
        assert cli_cmds == [
            ["sandbox", "start", "mybox"],
            ["sandbox", "get", "mybox"],
            ["sandbox", "get", "mybox"],
            ["sandbox", "stop", "mybox"],
            ["sandbox", "start", "mybox"],
        ]
        stop_cmds = [call.args[0] for call in mock_run.call_args_list if call.args[0][:2] == ["podman", "stop"]]
        assert stop_cmds == [
            ["podman", "stop", "--ignore", "-t", "10", self.SANDBOX_CONTAINER],
            ["podman", "stop", "--ignore", "-t", "10", self.SUPERVISOR_CONTAINER],
        ]
        # No volume was ever touched.
        for call in mock_run.call_args_list:
            assert "volume" not in " ".join(call.args[0])

    def test_wedge_detected_via_phase_when_stderr_is_unrelated(self) -> None:
        """Start fails for another reason but the phase is Starting/SupervisorNotConnected."""
        cli_results = [
            MagicMock(returncode=1, stderr="start failed: boom", stdout=""),
            # wedge detection probe
            MagicMock(returncode=0, stdout="Phase: Starting\nReason: SupervisorNotConnected", stderr=""),
            # uuid probe for the wedge containers
            MagicMock(returncode=0, stdout=f"Name: mybox\nID: {self.UUID}\n", stderr=""),
            # phase-wait probe: left Starting
            MagicMock(returncode=0, stdout="Phase: Error", stderr=""),
            MagicMock(returncode=0, stderr="", stdout=""),  # stop
            MagicMock(returncode=0, stderr="", stdout=""),  # start retry
        ]
        run_results = [
            MagicMock(returncode=0, stdout=self.SUPERVISOR_CONTAINER),
            MagicMock(returncode=0, stdout=""),
            MagicMock(returncode=0, stdout=""),
        ]
        with (
            patch("sandboxctl.health._container_candidates", return_value=[self.SANDBOX_CONTAINER]),
            patch("sandboxctl.health._openshell_cli", side_effect=cli_results),
            patch("sandboxctl.health._run", side_effect=run_results) as mock_run,
        ):
            assert recover_container("mybox") is True
        assert any(call.args[0][:2] == ["podman", "stop"] for call in mock_run.call_args_list)

    def test_wedge_phase_wait_is_bounded(self) -> None:
        """The phase stays Starting: the wait gives up after the bounded poll, no hang."""
        cli_results = [
            MagicMock(returncode=1, stderr="Podman sandbox is already running generation 3", stdout=""),
            # uuid probe
            MagicMock(returncode=0, stdout=f"Name: mybox\nID: {self.UUID}\n", stderr=""),
            MagicMock(returncode=0, stderr="", stdout=""),  # stop
            MagicMock(returncode=0, stderr="", stdout=""),  # start retry
        ]
        run_results = [
            MagicMock(returncode=0, stdout=self.SUPERVISOR_CONTAINER),
            MagicMock(returncode=0, stdout=""),
            MagicMock(returncode=0, stdout=""),
        ]
        with (
            patch("sandboxctl.health._container_candidates", return_value=[self.SANDBOX_CONTAINER]),
            patch("sandboxctl.health._openshell_cli", side_effect=cli_results),
            patch("sandboxctl.health._run", side_effect=run_results),
            patch("sandboxctl.health.time.monotonic", side_effect=[0, 61.0]),
            patch("sandboxctl.health.time.sleep") as mock_sleep,
        ):
            assert recover_container("mybox") is True
            mock_sleep.assert_not_called()

    def test_wedge_unresolvable_containers_reports_actionable_error(self, capsys: pytest.CaptureFixture[str]) -> None:
        """No container/uuid resolvable: actionable stderr message, no podman stop, no hang."""
        with (
            patch("sandboxctl.health._container_candidates", return_value=[]),
            patch("sandboxctl.health._openshell_cli") as mock_cli,
            patch("sandboxctl.health._run") as mock_run,
        ):
            mock_cli.side_effect = [
                MagicMock(returncode=1, stderr="Podman sandbox is already running generation 3", stdout=""),
            ]
            mock_run.return_value = MagicMock(returncode=0, stdout="")
            assert recover_container("ghost") is False

        err = capsys.readouterr().err
        assert "wedged" in err
        assert "openshell sandbox get ghost" in err
        assert "podman ps -a" in err
        assert "openshell sandbox stop ghost" in err
        # No stop attempt, no volume mutation, no false success.
        for call in mock_run.call_args_list:
            cmd = call.args[0]
            assert cmd[:2] != ["podman", "stop"]
            assert "volume" not in " ".join(cmd)

    def test_resolve_wedge_containers_requires_verified_gateway_identity(self) -> None:
        """An unknown ID, a foreign ID, or an unreachable gateway never selects a sole local match."""
        with (
            patch("sandboxctl.health._container_candidates", return_value=[self.SANDBOX_CONTAINER]),
            patch("sandboxctl.health._gateway_uuids", return_value=[]),
        ):
            assert resolve_wedge_containers("mybox", env={}) == []

        with (
            patch("sandboxctl.health._container_candidates", return_value=[self.SANDBOX_CONTAINER]),
            patch("sandboxctl.health._gateway_uuids", return_value=[self.UUID_OTHER]),
        ):
            assert resolve_wedge_containers("mybox", env={}) == []

    def test_wedge_unknown_gateway_refuses_sole_local_candidate(self, capsys: pytest.CaptureFixture[str]) -> None:
        """A sole local container is not stopped when the gateway cannot verify its ID."""
        with (
            patch("sandboxctl.health._container_candidates", return_value=[self.SANDBOX_CONTAINER]),
            patch("sandboxctl.health._openshell_cli") as mock_cli,
            patch("sandboxctl.health._run") as mock_run,
        ):
            mock_cli.side_effect = [
                MagicMock(returncode=1, stderr="Podman sandbox is already running generation 3", stdout=""),
                # sandbox get cannot name the sandbox on this gateway
                MagicMock(returncode=1, stderr="sandbox not found on this gateway", stdout=""),
            ]
            mock_run.return_value = MagicMock(returncode=0)
            assert recover_container("mybox", env={}) is False

        for call in mock_run.call_args_list:
            cmd = call.args[0]
            assert cmd[:2] not in (["podman", "stop"], ["podman", "start"])
        err = capsys.readouterr().err
        assert "could not be verified" in err
        assert self.SANDBOX_CONTAINER in err

    def test_wedge_podman_stop_failure_reports_actionable_error(self, capsys: pytest.CaptureFixture[str]) -> None:
        """podman stop fails: actionable error naming the containers, no false success."""
        with (
            patch("sandboxctl.health._container_candidates", return_value=[self.SANDBOX_CONTAINER]),
            patch("sandboxctl.health.resolve_container_name", return_value=None),
            patch("sandboxctl.health._openshell_cli") as mock_cli,
            patch("sandboxctl.health._run") as mock_run,
        ):
            mock_cli.side_effect = [
                MagicMock(returncode=1, stderr="Podman sandbox is already running generation 3", stdout=""),
                MagicMock(returncode=0, stdout=f"Name: mybox\nID: {self.UUID}\n", stderr=""),
            ]
            mock_run.side_effect = [
                MagicMock(returncode=0, stdout=self.SUPERVISOR_CONTAINER),  # supervisor probe
                MagicMock(returncode=125, stdout="", stderr="podman stop failed"),  # podman stop
            ]
            assert recover_container("mybox") is False

        err = capsys.readouterr().err
        assert "wedged" in err
        assert self.SANDBOX_CONTAINER in err
        assert self.SUPERVISOR_CONTAINER in err
        assert "podman stop" in err

    def test_wedge_start_retry_failure_returns_false(self) -> None:
        """Containers stopped but the start retry still fails: no false success."""
        cli_results = [
            MagicMock(returncode=1, stderr="Podman sandbox is already running generation 3", stdout=""),
            MagicMock(returncode=0, stdout=f"Name: mybox\nID: {self.UUID}\n", stderr=""),  # uuid probe
            MagicMock(returncode=0, stdout="Phase: Error", stderr=""),  # phase-wait probe
            MagicMock(returncode=0, stderr="", stdout=""),  # stop
            MagicMock(returncode=1, stderr="start failed again", stdout=""),  # start retry
        ]
        run_results = [
            MagicMock(returncode=0, stdout=self.SUPERVISOR_CONTAINER),
            MagicMock(returncode=0, stdout=""),
            MagicMock(returncode=0, stdout=""),
        ]
        with (
            patch("sandboxctl.health._container_candidates", return_value=[self.SANDBOX_CONTAINER]),
            patch("sandboxctl.health.resolve_container_name", return_value=None),
            patch("sandboxctl.health._openshell_cli", side_effect=cli_results),
            patch("sandboxctl.health._run", side_effect=run_results),
        ):
            assert recover_container("mybox") is False

    def test_recover_wedge_uses_associated_gateway_env(self) -> None:
        """Recovery targets the sandbox's gateway, not whichever gateway is active."""
        gateway_env = {"OPENSHELL_GATEWAY": "gw-2"}
        cli_results = [
            MagicMock(returncode=1, stderr="Podman sandbox is already running generation 3", stdout=""),
            MagicMock(returncode=0, stdout=f"Name: mybox\nID: {self.UUID}\n", stderr=""),
            MagicMock(returncode=0, stdout="Phase: Error", stderr=""),
            MagicMock(returncode=0, stderr="", stdout=""),
            MagicMock(returncode=0, stderr="", stdout=""),
        ]
        run_results = [
            MagicMock(returncode=0, stdout=self.SUPERVISOR_CONTAINER),
            MagicMock(returncode=0, stdout=""),
            MagicMock(returncode=0, stdout=""),
        ]
        with (
            patch("sandboxctl.health._target_gateway_env", return_value=gateway_env),
            patch("sandboxctl.health._container_candidates", return_value=[self.SANDBOX_CONTAINER]),
            patch("sandboxctl.health._openshell_cli", side_effect=cli_results) as mock_cli,
            patch("sandboxctl.health._run", side_effect=run_results),
        ):
            assert recover_container("mybox") is True

        assert all(call.kwargs.get("env") == gateway_env for call in mock_cli.call_args_list)

    def test_resolve_wedge_containers_includes_supervisor_for_legacy_name(self) -> None:
        """Legacy name is accepted only with labels linking it to gateway + sandbox."""
        legacy = f"{_CONTAINER_PREFIX}mybox"
        get = MagicMock(returncode=0, stdout=f"Name: mybox\nID: {self.UUID}\n", stderr="")
        inspect = MagicMock(
            returncode=0,
            stdout=json.dumps(
                [
                    {
                        "Name": legacy,
                        "Config": {
                            "Labels": {
                                "openshell.managed": "true",
                                "openshell.ai/sandbox-id": self.UUID,
                                "openshell.ai/sandbox-name": "mybox",
                            }
                        },
                    }
                ]
            ),
            stderr="",
        )
        supervisor_probe = MagicMock(returncode=0, stdout=self.SUPERVISOR_CONTAINER)
        with (
            patch("sandboxctl.health._container_candidates", return_value=[legacy]),
            patch("sandboxctl.health._openshell_cli", return_value=get),
            patch("sandboxctl.health._run", side_effect=[inspect, supervisor_probe]),
        ):
            assert resolve_wedge_containers("mybox") == [
                legacy,
                self.SUPERVISOR_CONTAINER,
            ]

    def test_legacy_container_labels_must_match_the_target_gateway(self) -> None:
        """A legacy container labeled for another gateway ID is never selected."""
        legacy = f"{_CONTAINER_PREFIX}mybox"
        get = MagicMock(returncode=0, stdout=f"Name: mybox\nID: {self.UUID_OTHER}\n", stderr="")
        inspect = MagicMock(
            returncode=0,
            stdout=json.dumps(
                [
                    {
                        "Name": legacy,
                        "Config": {
                            "Labels": {
                                "openshell.managed": "true",
                                "openshell.ai/sandbox-id": self.UUID,
                                "openshell.ai/sandbox-name": "mybox",
                            }
                        },
                    }
                ]
            ),
            stderr="",
        )
        with (
            patch("sandboxctl.health._container_candidates", return_value=[legacy]),
            patch("sandboxctl.health._openshell_cli", return_value=get),
            patch("sandboxctl.health._run", return_value=inspect),
        ):
            assert resolve_wedge_containers("mybox") == []

    def test_legacy_container_labels_must_match_the_sandbox_name(self) -> None:
        """A legacy container labeled for a same-ID different sandbox is never selected."""
        legacy = f"{_CONTAINER_PREFIX}mybox"
        get = MagicMock(returncode=0, stdout=f"Name: mybox\nID: {self.UUID}\n", stderr="")
        inspect = MagicMock(
            returncode=0,
            stdout=json.dumps(
                [
                    {
                        "Name": legacy,
                        "Config": {
                            "Labels": {
                                "openshell.managed": "true",
                                "openshell.ai/sandbox-id": self.UUID,
                                "openshell.ai/sandbox-name": "otherbox",
                            }
                        },
                    }
                ]
            ),
            stderr="",
        )
        with (
            patch("sandboxctl.health._container_candidates", return_value=[legacy]),
            patch("sandboxctl.health._openshell_cli", return_value=get),
            patch("sandboxctl.health._run", return_value=inspect),
        ):
            assert resolve_wedge_containers("mybox") == []

    def test_foreign_gateway_uuid_with_legacy_name_refuses_and_never_acts(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Foreign gateway UUID + UUID-less legacy container: refuse, no podman stop/start."""
        legacy = f"{_CONTAINER_PREFIX}mybox"
        cli_results = [
            MagicMock(returncode=1, stderr="Podman sandbox is already running generation 3", stdout=""),
            # Gateway reports a different sandbox ID; the legacy container has no labels.
            MagicMock(returncode=0, stdout=f"Name: mybox\nID: {self.UUID_OTHER}\n", stderr=""),
        ]
        inspect = MagicMock(returncode=0, stdout=json.dumps([{"Name": legacy, "Config": {"Labels": None}}]), stderr="")
        with (
            patch("sandboxctl.health._container_candidates", return_value=[legacy]),
            patch("sandboxctl.health._openshell_cli", side_effect=cli_results),
            patch("sandboxctl.health._run", return_value=inspect) as mock_run,
        ):
            assert recover_container("mybox", env={}) is False

        for call in mock_run.call_args_list:
            cmd = call.args[0]
            assert cmd[:2] not in (["podman", "stop"], ["podman", "start"])
        err = capsys.readouterr().err
        assert "could not be resolved or stopped automatically" in err
        assert legacy in err
        assert "openshell.ai/sandbox-id" in err

    def test_verified_legacy_labels_allow_wedge_recovery(self) -> None:
        """Matching labels are independent evidence: stop the legacy + supervisor containers."""
        legacy = f"{_CONTAINER_PREFIX}mybox"
        cli_results = [
            MagicMock(returncode=1, stderr="Podman sandbox is already running generation 3", stdout=""),
            MagicMock(returncode=0, stdout=f"Name: mybox\nID: {self.UUID}\n", stderr=""),
            MagicMock(returncode=0, stdout="Phase: Error", stderr=""),
            MagicMock(returncode=0, stderr="", stdout=""),  # gateway stop
            MagicMock(returncode=0, stderr="", stdout=""),  # gateway start retry
        ]
        inspect = MagicMock(
            returncode=0,
            stdout=json.dumps(
                [
                    {
                        "Name": legacy,
                        "Config": {
                            "Labels": {
                                "openshell.managed": "true",
                                "openshell.ai/sandbox-id": self.UUID,
                                "openshell.ai/sandbox-name": "mybox",
                            }
                        },
                    }
                ]
            ),
            stderr="",
        )
        run_results = [
            inspect,
            MagicMock(returncode=0, stdout=self.SUPERVISOR_CONTAINER),  # supervisor exists
            MagicMock(returncode=0, stdout=""),  # podman stop legacy
            MagicMock(returncode=0, stdout=""),  # podman stop supervisor
        ]
        with (
            patch("sandboxctl.health._container_candidates", return_value=[legacy]),
            patch("sandboxctl.health._openshell_cli", side_effect=cli_results),
            patch("sandboxctl.health._run", side_effect=run_results) as mock_run,
        ):
            assert recover_container("mybox", env={}) is True

        stop_cmds = [call.args[0] for call in mock_run.call_args_list if call.args[0][:2] == ["podman", "stop"]]
        assert stop_cmds == [
            ["podman", "stop", "--ignore", "-t", "10", legacy],
            ["podman", "stop", "--ignore", "-t", "10", self.SUPERVISOR_CONTAINER],
        ]

    def test_resolve_wedge_containers_targets_exact_gateway_uuid_among_duplicates(self) -> None:
        """Duplicate names across workspaces: only the container with the gateway UUID is selected."""
        other_container = f"openshell-other--mybox-{self.UUID_OTHER}"
        get = MagicMock(returncode=0, stdout=f"Name: mybox\nID: {self.UUID}\n", stderr="")
        run_results = [
            MagicMock(returncode=0, stdout=self.SUPERVISOR_CONTAINER),  # supervisor existence
        ]
        with (
            patch(
                "sandboxctl.health._container_candidates",
                return_value=[other_container, self.SANDBOX_CONTAINER],
            ),
            patch("sandboxctl.health._openshell_cli", return_value=get),
            patch("sandboxctl.health._run", side_effect=run_results),
        ):
            containers = resolve_wedge_containers("mybox")

        assert containers == [self.SANDBOX_CONTAINER, self.SUPERVISOR_CONTAINER]
        assert other_container not in containers

    def test_uuid_shaped_sandbox_name_uses_only_the_container_uuid_suffix(self) -> None:
        """A UUID-shaped NAME must not be mistaken for the container's UUID suffix."""
        uuid_name = self.UUID
        real_uuid = self.UUID_OTHER
        other_uuid = "99999999-8888-7777-6666-555555555555"
        target = f"openshell-default--{uuid_name}-{real_uuid}"
        other = f"openshell-other--{uuid_name}-{other_uuid}"
        get = MagicMock(returncode=0, stdout=f"Name: {uuid_name}\nID: {real_uuid}\n", stderr="")
        with (
            patch("sandboxctl.health._container_candidates", return_value=[target, other]),
            patch("sandboxctl.health._openshell_cli", return_value=get),
            patch("sandboxctl.health._run") as mock_run,
        ):
            mock_run.return_value = MagicMock(returncode=0, stdout=f"openshell-supervisor-{real_uuid}")
            containers = resolve_wedge_containers(uuid_name)

        assert containers == [target, f"openshell-supervisor-{real_uuid}"]
        assert other not in containers

    def test_same_named_workspace_containers_without_a_gateway_id_refuse(self) -> None:
        """Two workspace containers share a name and no ID is readable: refuse."""
        other_container = f"openshell-other--mybox-{self.UUID_OTHER}"
        get = MagicMock(returncode=0, stdout="Name: mybox\nPhase: Starting\n", stderr="")
        with (
            patch(
                "sandboxctl.health._container_candidates",
                return_value=[self.SANDBOX_CONTAINER, other_container],
            ),
            patch("sandboxctl.health._openshell_cli", return_value=get),
            patch("sandboxctl.health._run"),
        ):
            assert resolve_wedge_containers("mybox") == []

    def test_ambiguous_duplicate_names_refuse_and_report_candidates(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Ambiguous name + no resolvable UUID: never guess, report candidates, no podman stop."""
        other_container = f"openshell-other--mybox-{self.UUID_OTHER}"
        with (
            patch(
                "sandboxctl.health._container_candidates",
                return_value=[self.SANDBOX_CONTAINER, other_container],
            ),
            patch("sandboxctl.health.resolve_container_name", return_value=None),
            patch("sandboxctl.health._openshell_cli") as mock_cli,
            patch("sandboxctl.health._run") as mock_run,
        ):
            mock_cli.side_effect = [
                MagicMock(returncode=1, stderr="Podman sandbox is already running generation 3", stdout=""),
                # gateway output has no UUID: cannot disambiguate the two names
                MagicMock(returncode=0, stdout="Name: mybox\nPhase: Starting\n", stderr=""),
            ]
            assert recover_container("mybox") is False

        err = capsys.readouterr().err
        assert "refusing to guess" in err
        assert self.SANDBOX_CONTAINER in err
        assert other_container in err
        for call in mock_run.call_args_list:
            assert call.args[0][:2] != ["podman", "stop"]

    def test_ambiguous_wedge_refusal_never_falls_back_to_raw_start(self, capsys: pytest.CaptureFixture[str]) -> None:
        """After refusing to guess, do not raw-start the first same-named match."""
        other_container = f"openshell-other--mybox-{self.UUID_OTHER}"
        with (
            patch(
                "sandboxctl.health._container_candidates",
                return_value=[self.SANDBOX_CONTAINER, other_container],
            ),
            # Even if the legacy resolver would pick a name, the wedge path
            # must return failure rather than start it.
            patch("sandboxctl.health.resolve_container_name", return_value=self.SANDBOX_CONTAINER),
            patch("sandboxctl.health._openshell_cli") as mock_cli,
            patch("sandboxctl.health._run") as mock_run,
        ):
            mock_cli.side_effect = [
                MagicMock(returncode=1, stderr="Podman sandbox is already running generation 3", stdout=""),
                MagicMock(returncode=0, stdout="Name: mybox\nPhase: Starting\n", stderr=""),
            ]
            assert recover_container("mybox") is False

        err = capsys.readouterr().err
        assert "refusing to guess" in err
        for call in mock_run.call_args_list:
            cmd = call.args[0]
            assert cmd[:2] != ["podman", "start"]
            assert cmd[:2] != ["podman", "stop"]


class TestPodmanEnv:
    def test_darwin_sets_machine_provider(self) -> None:
        from sandboxctl.health import _podman_env

        with patch("sandboxctl.health.sys") as mock_sys:
            mock_sys.platform = "darwin"
            env = _podman_env()
            assert env is not None
            assert env["CONTAINERS_MACHINE_PROVIDER"] == "applehv"

    def test_darwin_preserves_existing_provider(self) -> None:
        from sandboxctl.health import _podman_env

        with (
            patch("sandboxctl.health.sys") as mock_sys,
            patch.dict("os.environ", {"CONTAINERS_MACHINE_PROVIDER": "libkrun"}),
        ):
            mock_sys.platform = "darwin"
            env = _podman_env()
            assert env is not None
            assert env["CONTAINERS_MACHINE_PROVIDER"] == "libkrun"

    def test_linux_returns_none(self) -> None:
        from sandboxctl.health import _podman_env

        with patch("sandboxctl.health.sys") as mock_sys:
            mock_sys.platform = "linux"
            assert _podman_env() is None
