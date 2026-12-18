"""Tests for configuration module."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

import pytest

from sandboxctl.config import load_config, resolved_custom_providers


def test_load_config_defaults(tmp_path: Path) -> None:
    """Config loads with sensible defaults when no file exists."""
    cfg = load_config(config_dir=tmp_path)
    assert cfg.config_dir == tmp_path
    assert cfg.profiles_dir == tmp_path / "profiles"
    assert cfg.default_theme == "dark"
    assert cfg.default_zoom == -1
    assert cfg.git_user_name == ""
    assert cfg.git_user_email == ""


def test_load_config_from_file(tmp_path: Path) -> None:
    """Config reads values from config.toml."""
    config_file = tmp_path / "config.toml"
    config_file.write_text(
        '[identity]\nuser_name = "Test User"\nuser_email = "test@example.com"\n'
        '[defaults]\nmodel = "claude-opus-4-6"\ntheme = "light"\nzoom = 0\n'
    )
    cfg = load_config(config_dir=tmp_path)
    assert cfg.git_user_name == "Test User"
    assert cfg.git_user_email == "test@example.com"
    assert cfg.default_model == "claude-opus-4-6"
    assert cfg.default_theme == "light"
    assert cfg.default_zoom == 0


def test_load_config_env_override(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Environment variables override file values."""
    config_file = tmp_path / "config.toml"
    config_file.write_text('[identity]\nuser_name = "File User"\n')
    monkeypatch.setenv("SANDBOXCTL_IDENTITY__USER_NAME", "Env User")
    cfg = load_config(config_dir=tmp_path)
    assert cfg.git_user_name == "Env User"


def test_xdg_config_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Respects XDG_CONFIG_HOME environment variable."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    cfg = load_config()
    assert cfg.config_dir == tmp_path / "sandboxctl"


def test_ensure_config_dir(tmp_path: Path) -> None:
    """Creates config and profiles directories."""
    from sandboxctl.config import ensure_config_dir

    cfg = load_config(config_dir=tmp_path / "new")
    ensure_config_dir(cfg)
    assert cfg.config_dir.is_dir()
    assert cfg.profiles_dir.is_dir()


def test_config_properties(tmp_path: Path) -> None:
    """Convenience properties provide flat access to nested config."""
    cfg = load_config(config_dir=tmp_path)
    assert cfg.default_model == "claude-sonnet-4-20250514"
    assert cfg.default_theme == "dark"
    assert cfg.default_zoom == -1
    assert cfg.vertex_project_id == ""
    assert cfg.keychain_github == "sandboxctl-github-token"
    assert cfg.keychain_gitlab == "sandboxctl-gitlab-token"
    assert isinstance(cfg.ssh_key, Path)
    assert cfg.ca_bundle is None


def test_vertex_env_override(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Vertex project ID settable via nested env var."""
    monkeypatch.setenv("SANDBOXCTL_PROVIDERS__VERTEX_PROJECT_ID", "my-project")
    cfg = load_config(config_dir=tmp_path)
    assert cfg.vertex_project_id == "my-project"


def test_nested_model_from_toml(tmp_path: Path) -> None:
    """Nested models populated from TOML sections."""
    config_file = tmp_path / "config.toml"
    config_file.write_text(
        '[providers]\nvertex_project_id = "gcp-proj"\nvertex_region = "us-east1"\n'
        '[keychain]\ngithub_service = "custom-gh"\n'
    )
    cfg = load_config(config_dir=tmp_path)
    assert cfg.providers.vertex_project_id == "gcp-proj"
    assert cfg.providers.vertex_region == "us-east1"
    assert cfg.keychain.github_service == "custom-gh"
    assert cfg.keychain.gitlab_service == "sandboxctl-gitlab-token"


def test_opencode_config_from_toml(tmp_path: Path) -> None:
    """OpenCode provider settings load from their own config section.

    The retired `model`/`build_model`/`plan_model` overrides (#203 item 3)
    are ignored rather than rejected, like other unknown fields.
    """
    (tmp_path / "config.toml").write_text(
        '[opencode]\nenabled_providers = ["vertex", "openai-work"]\n'
        'openai_accounts = ["work"]\n'
        'disabled_providers = ["github-copilot"]\n'
        'model = "vertex/claude-sonnet"\n'
        'build_model = "openai-work/gpt-5.6"\n'
        'plan_model = "vertex/claude-opus"\n'
        "matilda = true\n"
        '[opencode.openai_models]\nwork = ["gpt-6.1-sol", "gpt-6-luna"]\n'
    )
    cfg = load_config(config_dir=tmp_path)
    assert cfg.opencode.enabled_providers == ["vertex", "openai-work"]
    assert cfg.opencode.disabled_providers == ["github-copilot"]
    # The legacy `matilda = true` shorthand was removed; the unknown field is
    # ignored and no built-in matilda provider is materialized.
    assert resolved_custom_providers(cfg.opencode) == {}
    assert cfg.opencode.openai_models == {"work": ["gpt-6.1-sol", "gpt-6-luna"]}


def test_opencode_rejects_invalid_model_list() -> None:
    """Manual OpenAI model IDs are validated before provider config generation."""
    import pytest

    from sandboxctl.config import OpencodeConfig

    with pytest.raises(ValueError, match="not listed in openai_accounts"):
        OpencodeConfig(openai_accounts=["work"], openai_models={"personal": ["gpt-6-luna"]})

    with pytest.raises(ValueError, match="Invalid OpenAI model ID"):
        OpencodeConfig(openai_accounts=["work"], openai_models={"work": ["gpt-6/luna"]})


def test_opencode_rejects_normalized_account_alias_collisions() -> None:
    """Distinct raw names that normalize to one provider/env would overwrite."""
    from sandboxctl.config import OpencodeConfig

    with pytest.raises(ValueError, match="same provider id"):
        OpencodeConfig(openai_accounts=["work-us", "work_us"])

    with pytest.raises(ValueError, match="same provider id"):
        OpencodeConfig(openai_accounts=["work.us", "work-us"])


def test_opencode_allows_distinct_normalized_account_aliases() -> None:
    from sandboxctl.config import OpencodeConfig

    cfg = OpencodeConfig(openai_accounts=["work-us", "home_us"])
    assert cfg.openai_accounts == ["work-us", "home_us"]


def test_opencode_config_load_allows_account_provider_id_for_pi(tmp_path: Path) -> None:
    """The account/custom id collision is OpenCode-only, not a generic load rule.

    pi keeps the account's built-in ``openai`` entry and a custom provider in
    distinct provider namespaces, so ``work`` + ``openai-work`` is a valid pi
    configuration. OpenCode create/doctor staging enforces the collision.
    """
    (tmp_path / "config.toml").write_text(
        '[opencode]\nopenai_accounts = ["work"]\n'
        "[opencode.custom_providers.openai-work]\n"
        'base_url = "https://custom.example/v1"\n'
        'models = ["m"]\n'
        'api_key_env = "CUSTOM_KEY"\n'
    )

    cfg = load_config(config_dir=tmp_path)

    assert cfg.opencode.openai_accounts == ["work"]
    assert list(cfg.opencode.custom_providers) == ["openai-work"]


def test_opencode_allows_account_and_unrelated_custom_provider() -> None:
    from sandboxctl.config import CustomProviderConfig, OpencodeConfig

    cfg = OpencodeConfig(
        openai_accounts=["work"],
        custom_providers={
            "acme": CustomProviderConfig(base_url="https://acme.example/v1", models=["m"]),
        },
    )
    assert list(cfg.custom_providers) == ["acme"]


def test_extra_fields_ignored(tmp_path: Path) -> None:
    """Unknown TOML fields don't cause errors."""
    config_file = tmp_path / "config.toml"
    config_file.write_text('[identity]\nuser_name = "Test"\nunknown_field = "ignored"\n')
    cfg = load_config(config_dir=tmp_path)
    assert cfg.git_user_name == "Test"


def test_path_expansion_in_config(tmp_path: Path) -> None:
    """Tilde paths in config are expanded."""
    config_file = tmp_path / "config.toml"
    config_file.write_text('[paths]\nssh_key = "~/.ssh/my_key"\n')
    cfg = load_config(config_dir=tmp_path)
    assert "~" not in str(cfg.ssh_key)
    assert str(cfg.ssh_key).endswith(".ssh/my_key")


def test_profile_mlflow_opt_in() -> None:
    """Profile.mlflow defaults to False; mlflow=true opts in."""
    import tempfile

    from sandboxctl.profile import load_profile

    # Profile with mlflow = true → Profile.mlflow is True
    with tempfile.TemporaryDirectory() as tmpdir:
        config_dir = Path(tmpdir)
        profiles_dir = config_dir / "profiles"
        profiles_dir.mkdir()
        profile_toml = profiles_dir / "opt-in.toml"
        profile_toml.write_text('mlflow = true\n\n[sandbox]\ncontainerfile = "Containerfile"\n')
        config = load_config(config_dir=config_dir)
        profile = load_profile("opt-in", config)
        assert profile.mlflow is True

    # Profile with no mlflow key → defaults to False (opt-in)
    with tempfile.TemporaryDirectory() as tmpdir:
        config_dir = Path(tmpdir)
        profiles_dir = config_dir / "profiles"
        profiles_dir.mkdir()
        profile_toml = profiles_dir / "default-off.toml"
        profile_toml.write_text('[sandbox]\ncontainerfile = "Containerfile"\n')
        config = load_config(config_dir=config_dir)
        profile = load_profile("default-off", config)
        assert profile.mlflow is False


def test_mlflow_config() -> None:
    """MlflowConfig section loads, validates, and rejects bad values."""
    import tempfile

    # Happy path: valid config
    with tempfile.TemporaryDirectory() as tmpdir:
        config_dir = Path(tmpdir)
        config_file = config_dir / "config.toml"
        config_file.write_text('[mlflow]\ntracking_uri = "http://localhost:5050"\nmanaged = true\nport = 5050\n')
        cfg = load_config(config_dir=config_dir)
        assert cfg.mlflow.tracking_uri == "http://localhost:5050"
        assert cfg.mlflow.managed is True
        assert cfg.mlflow.port == 5050
        assert cfg.mlflow_tracking_uri == "http://localhost:5050"

    # No [mlflow] section → defaults
    with tempfile.TemporaryDirectory() as tmpdir:
        config_dir = Path(tmpdir)
        cfg = load_config(config_dir=config_dir)
        assert cfg.mlflow.managed is True
        assert cfg.mlflow.port == 5050
        assert "mlflow-data" in str(cfg.mlflow.data_dir)

    # Bad port → ValueError
    with tempfile.TemporaryDirectory() as tmpdir:
        config_dir = Path(tmpdir)
        config_file = config_dir / "config.toml"
        config_file.write_text("[mlflow]\nport = 70000\n")
        with pytest.raises(ValueError, match="port must be between 1 and 65535"):
            load_config(config_dir=config_dir)

    # Parent traversal in data_dir → ValueError
    with tempfile.TemporaryDirectory() as tmpdir:
        config_dir = Path(tmpdir)
        config_file = config_dir / "config.toml"
        config_file.write_text('[mlflow]\ndata_dir = "/home/user/../etc/passwd"\n')
        with pytest.raises(ValueError, match="data_dir cannot contain parent directory traversal"):
            load_config(config_dir=config_dir)

    # Non-http scheme → ValueError
    with tempfile.TemporaryDirectory() as tmpdir:
        config_dir = Path(tmpdir)
        config_file = config_dir / "config.toml"
        config_file.write_text('[mlflow]\ntracking_uri = "file:///etc/passwd"\n')
        with pytest.raises(ValueError, match="tracking_uri scheme must be http or https"):
            load_config(config_dir=config_dir)


class TestFindTerminalApp:
    """Tests for terminal app detection (iTerm2-first, then Terminal.app, then None)."""

    def test_finds_iterm_when_present(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Returns 'iTerm' when iTerm.app exists."""
        from unittest.mock import patch

        from sandboxctl.config import find_terminal_app

        monkeypatch.delenv("ITERM_SESSION_ID", raising=False)
        monkeypatch.delenv("TERM_PROGRAM", raising=False)
        with patch("pathlib.Path.exists") as mock_exists:
            # /Applications/iTerm.app exists
            mock_exists.return_value = True
            result = find_terminal_app()
            assert result == "iTerm"

    def test_finds_terminal_when_iterm_absent(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Returns 'Terminal' when iTerm.app absent but Terminal.app exists."""
        from unittest.mock import patch

        from sandboxctl.config import find_terminal_app

        monkeypatch.delenv("ITERM_SESSION_ID", raising=False)
        monkeypatch.delenv("TERM_PROGRAM", raising=False)

        def exists_side_effect(path_self: Path) -> bool:
            # iTerm.app missing, Terminal.app present
            return str(path_self).endswith("Terminal.app")

        with (
            patch("pathlib.Path.exists", new=exists_side_effect),
            patch("subprocess.run", return_value=MagicMock(returncode=0, stdout="")),
        ):
            result = find_terminal_app()
            assert result == "Terminal"

    def test_returns_none_when_no_terminal(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Returns None when neither iTerm.app nor Terminal.app exists."""
        from unittest.mock import patch

        from sandboxctl.config import find_terminal_app

        monkeypatch.delenv("ITERM_SESSION_ID", raising=False)
        monkeypatch.delenv("TERM_PROGRAM", raising=False)
        with (
            patch("pathlib.Path.exists", return_value=False),
            patch("subprocess.run", return_value=MagicMock(returncode=0, stdout="")),
        ):
            result = find_terminal_app()
            assert result is None


class TestHerdrConfig:
    """The ``[herdr]`` section: defaults, loading, and schema validation (#317)."""

    def test_herdr_defaults(self, tmp_path: Path) -> None:
        """The integration never activates without an explicit opt-in."""
        cfg = load_config(config_dir=tmp_path)
        assert cfg.herdr.enabled is False
        assert cfg.herdr.auto_in_pane is True
        assert cfg.herdr.layout == "pane"
        assert cfg.herdr.binary == ""
        assert cfg.herdr.min_version == "0.9.5"
        assert cfg.herdr.right_ratio == 0.38
        assert cfg.herdr.attach_on_open is True

    def test_herdr_config_from_toml(self, tmp_path: Path) -> None:
        (tmp_path / "config.toml").write_text(
            "[herdr]\n"
            "enabled = true\n"
            "auto_in_pane = false\n"
            'layout = "cockpit"\n'
            'binary = "/opt/herdr/bin/herdr"\n'
            'min_version = "1.0.0"\n'
            "right_ratio = 0.5\n"
            "attach_on_open = false\n"
        )
        cfg = load_config(config_dir=tmp_path)
        assert cfg.herdr.enabled is True
        assert cfg.herdr.auto_in_pane is False
        assert cfg.herdr.layout == "cockpit"
        assert cfg.herdr.binary == "/opt/herdr/bin/herdr"
        assert cfg.herdr.min_version == "1.0.0"
        assert cfg.herdr.right_ratio == 0.5
        assert cfg.herdr.attach_on_open is False

    @pytest.mark.parametrize("layout", ["", "Pane", "window", "cockpit-pane", "2pane"])
    def test_bad_layout_is_rejected(self, layout: str) -> None:
        from sandboxctl.config import HerdrConfig

        with pytest.raises(ValueError, match="herdr.layout must be 'pane'"):
            HerdrConfig(layout=layout)

    @pytest.mark.parametrize("layout", ["pane", "cockpit"])
    def test_layout_values_are_accepted(self, layout: str) -> None:
        from sandboxctl.config import HerdrConfig

        assert HerdrConfig(layout=layout).layout == layout

    def test_enabled_without_layout_warns_about_the_default_flip(self) -> None:
        """#378 flipped the default layout: `[herdr] enabled = true` used to
        build the 2-pane cockpit and now builds the single-pane workspace, so
        a config that enables herdr without naming a layout is warned at load
        time — with the way to keep the cockpit."""
        from sandboxctl.config import HerdrConfig

        with pytest.warns(UserWarning, match="herdr.layout = .cockpit."):
            HerdrConfig(enabled=True)

    def test_enabled_with_explicit_layout_never_warns(self) -> None:
        import warnings

        from sandboxctl.config import HerdrConfig

        with warnings.catch_warnings():
            warnings.simplefilter("error")
            HerdrConfig(enabled=True, layout="pane")
            HerdrConfig(enabled=True, layout="cockpit")

    def test_disabled_config_never_warns_about_the_flip(self) -> None:
        import warnings

        from sandboxctl.config import HerdrConfig

        with warnings.catch_warnings():
            warnings.simplefilter("error")
            HerdrConfig()

    def test_enabled_without_layout_in_toml_warns_at_load(self, tmp_path: Path) -> None:
        (tmp_path / "config.toml").write_text("[herdr]\nenabled = true\n")
        with pytest.warns(UserWarning, match="single-pane workspace"):
            load_config(config_dir=tmp_path)

    def test_enabled_with_layout_in_toml_never_warns_at_load(self, tmp_path: Path) -> None:
        (tmp_path / "config.toml").write_text('[herdr]\nenabled = true\nlayout = "cockpit"\n')
        import warnings

        with warnings.catch_warnings():
            warnings.simplefilter("error")
            load_config(config_dir=tmp_path)

    def test_herdr_nested_env_override(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """The generic SANDBOXCTL_<SECTION>__<KEY> mechanism reaches [herdr]."""
        monkeypatch.setenv("SANDBOXCTL_HERDR__RIGHT_RATIO", "0.25")
        cfg = load_config(config_dir=tmp_path)
        assert cfg.herdr.right_ratio == 0.25

    def test_herdr_binary_tilde_expansion(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("HOME", str(tmp_path))
        (tmp_path / "config.toml").write_text('[herdr]\nbinary = "~/bin/herdr"\n')
        cfg = load_config(config_dir=tmp_path)
        assert cfg.herdr.binary == str(tmp_path / "bin" / "herdr")

    @pytest.mark.parametrize("ratio", [0.05, 0.95, 1.0, -0.2])
    def test_right_ratio_out_of_range_is_rejected(self, ratio: float) -> None:
        from sandboxctl.config import HerdrConfig

        with pytest.raises(ValueError, match="herdr.right_ratio must be between 0.1 and 0.9"):
            HerdrConfig(right_ratio=ratio)

    @pytest.mark.parametrize("ratio", [0.1, 0.38, 0.9])
    def test_right_ratio_bounds_are_inclusive(self, ratio: float) -> None:
        from sandboxctl.config import HerdrConfig

        # layout="cockpit": right_ratio is load-bearing there, so the
        # pane-layout inertness warning below must not fire here.
        assert HerdrConfig(right_ratio=ratio, layout="cockpit").right_ratio == ratio

    def test_right_ratio_with_pane_layout_warns_even_when_disabled(self) -> None:
        """`right_ratio` only sizes the cockpit's shell pane (#380 review): a
        config that explicitly sets it while the layout resolves to "pane"
        — even with herdr disabled — is warned at load time, instead of
        learning the key is inert only after flipping herdr on later.
        (Without a named layout the key auto-resolves the cockpit below
        instead, so the inert warning needs the explicit `layout = "pane"`.)"""
        from sandboxctl.config import HerdrConfig

        with pytest.warns(UserWarning, match="herdr.right_ratio only sizes the cockpit"):
            HerdrConfig(right_ratio=0.5, layout="pane")

    def test_right_ratio_with_cockpit_layout_never_warns(self) -> None:
        import warnings

        from sandboxctl.config import HerdrConfig

        with warnings.catch_warnings():
            warnings.simplefilter("error")
            HerdrConfig(right_ratio=0.5, layout="cockpit")
            HerdrConfig(enabled=True, right_ratio=0.5, layout="cockpit")

    def test_right_ratio_in_toml_with_pane_layout_warns_at_load(self, tmp_path: Path) -> None:
        (tmp_path / "config.toml").write_text('[herdr]\nright_ratio = 0.5\nlayout = "pane"\n')
        with pytest.warns(UserWarning, match="herdr.right_ratio only sizes the cockpit"):
            load_config(config_dir=tmp_path)

    # ── right_ratio auto-resolves the cockpit (#380 review) ──────────

    def test_right_ratio_without_a_named_layout_auto_resolves_the_cockpit(self) -> None:
        """`right_ratio` was load-bearing before the single-pane flip: a
        config that sets it without naming a layout had the 2-pane cockpit,
        so the layout auto-resolves to "cockpit" — disclosed at load time
        with the way to adopt the single-pane workspace — instead of
        silently changing the config's shape."""
        from sandboxctl.config import HerdrConfig

        with pytest.warns(UserWarning, match="auto-resolved to .cockpit."):
            config = HerdrConfig(right_ratio=0.5)

        assert config.layout == "cockpit"

    def test_right_ratio_auto_resolution_supersedes_the_flip_warning(self, tmp_path: Path) -> None:
        """A config that enables herdr and sets right_ratio without a layout
        keeps the cockpit it had: the auto-resolution warning replaces the
        default-flip warning (nothing about the config's shape changed)."""
        (tmp_path / "config.toml").write_text("[herdr]\nenabled = true\nright_ratio = 0.5\n")

        with pytest.warns(UserWarning, match="auto-resolved to .cockpit.") as caught:
            cfg = load_config(config_dir=tmp_path)

        assert cfg.herdr.layout == "cockpit"
        assert len(caught) == 1  # no flip warning on top: the shape is unchanged

    @pytest.mark.parametrize("version", ["latest", "1", "0.9.5-beta", "v0.9.5"])
    def test_min_version_bad_format_is_rejected(self, version: str) -> None:
        from sandboxctl.config import HerdrConfig

        with pytest.raises(ValueError, match="herdr.min_version must be a dotted version"):
            HerdrConfig(min_version=version)

    @pytest.mark.parametrize("version", ["0.9.5", "1.0", "0.10.1"])
    def test_min_version_dotted_formats_are_accepted(self, version: str) -> None:
        from sandboxctl.config import HerdrConfig

        assert HerdrConfig(min_version=version).min_version == version

    def test_binary_with_control_characters_is_rejected(self) -> None:
        from sandboxctl.config import HerdrConfig

        with pytest.raises(ValueError, match="herdr.binary must be a path string"):
            HerdrConfig(binary="/opt/herdr\necho pwned")

    def test_extra_panes_is_accepted_with_a_warning(self, tmp_path: Path) -> None:
        """Deferred, not rejected: a config carrying the future key keeps
        loading (no command fails), and the user is told it does nothing."""
        (tmp_path / "config.toml").write_text('[herdr]\nextra_panes = ["logs", "watcher"]\n')
        with pytest.warns(UserWarning, match="herdr.extra_panes is not implemented yet"):
            cfg = load_config(config_dir=tmp_path)
        assert cfg.herdr.extra_panes == ["logs", "watcher"]
        assert cfg.herdr.enabled is False  # the rest of the section still loads

    def test_extra_panes_empty_never_warns(self) -> None:
        import warnings

        from sandboxctl.config import HerdrConfig

        with warnings.catch_warnings():
            warnings.simplefilter("error")
            HerdrConfig(extra_panes=[])


class TestResolveHerdrEnabled:
    """The tri-state precedence resolver (#317): config < env < CLI.

    ``--no-herdr`` always wins; ``SANDBOXCTL_NO_HERDR`` is the env
    kill-switch; ``--herdr`` beats every env switch (a human typing it is
    the strongest signal); non-TTY/CI makes any *on* decision inert.
    """

    KILL = "SANDBOXCTL_NO_HERDR"
    ENABLE = "SANDBOXCTL_HERDR_ENABLED"
    PANE = "HERDR_ENV"
    TERM_PROGRAM = "TERM_PROGRAM"

    @pytest.fixture(autouse=True)
    def _clean_env(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        """No runtime switches leak in; every test gets a fresh config."""
        monkeypatch.delenv(self.KILL, raising=False)
        monkeypatch.delenv(self.ENABLE, raising=False)
        monkeypatch.delenv(self.PANE, raising=False)
        # A developer running the suite inside herdr carries TERM_PROGRAM=herdr;
        # it is an in-pane signal too, so scrub it unless a test sets it (#387).
        monkeypatch.delenv(self.TERM_PROGRAM, raising=False)
        monkeypatch.delenv("SANDBOXCTL_HERDR__ENABLED", raising=False)
        self.config = load_config(config_dir=tmp_path)

    # ── The precedence matrix ─────────────────────────────────────────────

    @pytest.mark.parametrize(
        ("config_enabled", "env", "cli", "expected"),
        [
            # Nothing asked for a cockpit.
            (False, {}, (), (False, "default")),
            # Config layer.
            (True, {}, (), (True, "config")),
            # Env enable-switch beats config (both directions).
            (False, {ENABLE: "1"}, (), (True, "env")),
            (True, {ENABLE: "0"}, (), (False, "env")),
            # Env kill-switch beats config and the env enable-switch.
            (True, {KILL: "1"}, (), (False, "env-kill-switch")),
            (True, {ENABLE: "1", KILL: "1"}, (), (False, "env-kill-switch")),
            # CLI --herdr beats config and every env switch (kill included).
            (False, {}, ("--herdr",), (True, "cli-herdr")),
            (True, {KILL: "1"}, ("--herdr",), (True, "cli-herdr")),
            # CLI --no-herdr ALWAYS wins — even over enabled + env + --herdr.
            (True, {ENABLE: "1"}, ("--no-herdr",), (False, "cli-no-herdr")),
            (True, {ENABLE: "1", KILL: "0"}, ("--herdr", "--no-herdr"), (False, "cli-no-herdr")),
        ],
    )
    def test_precedence_matrix(
        self,
        monkeypatch: pytest.MonkeyPatch,
        config_enabled: bool,
        env: dict[str, str],
        cli: tuple[str, ...],
        expected: tuple[bool, str],
    ) -> None:
        from sandboxctl.config import resolve_herdr_enabled

        object.__setattr__(self.config, "herdr", type(self.config.herdr)(enabled=config_enabled))
        for name, value in env.items():
            monkeypatch.setenv(name, value)

        decision = resolve_herdr_enabled(
            self.config,
            "--herdr" in cli,
            "--no-herdr" in cli,
            is_tty=True,
            ci=False,
        )

        assert (decision.enabled, decision.source) == expected
        assert decision.note is None  # interactive: no suppression note

    # ── The non-TTY/CI gate ───────────────────────────────────────────────

    @pytest.mark.parametrize("cli", [(True, False), (False, False)])
    def test_non_tty_makes_any_on_decision_inert(self, cli: tuple[bool, bool]) -> None:
        """A requested cockpit (--herdr, or enabled=true on a plain open) is
        inert without a TTY: disabled, with a printable note, never an error."""
        from sandboxctl.config import resolve_herdr_enabled

        object.__setattr__(self.config, "herdr", type(self.config.herdr)(enabled=True))
        decision = resolve_herdr_enabled(self.config, *cli, is_tty=False, ci=False)
        assert decision.enabled is False
        assert decision.note is not None
        assert "no interactive terminal" in decision.note

    def test_ci_environment_makes_an_on_decision_inert(self) -> None:
        from sandboxctl.config import resolve_herdr_enabled

        object.__setattr__(self.config, "herdr", type(self.config.herdr)(enabled=True))
        decision = resolve_herdr_enabled(self.config, is_tty=True, ci=True)
        assert decision.enabled is False
        assert decision.note is not None

    def test_off_decisions_never_carry_a_note(self) -> None:
        from sandboxctl.config import resolve_herdr_enabled

        decision = resolve_herdr_enabled(self.config, is_tty=False, ci=True)
        assert decision.enabled is False
        assert decision.note is None  # nothing was suppressed

    # ── The HERDR_ENV auto-detection layer (#378) ─────────────────────

    def test_herdr_env_auto_activates_even_when_disabled(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """HERDR_ENV=1 means the open runs inside a herdr pane: integration
        auto-activates regardless of [herdr] enabled. Like every other *on*
        layer it passes through the interactive gate — a real herdr pane is
        interactive, so the in-pane flow is unchanged there."""
        from sandboxctl.config import resolve_herdr_enabled

        monkeypatch.setenv(self.PANE, "1")
        decision = resolve_herdr_enabled(self.config, is_tty=True, ci=False)
        assert (decision.enabled, decision.source) == (True, "herdr-env")
        assert decision.note is None

    def test_term_program_herdr_auto_activates_without_herdr_env(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """herdr 0.9.5 does not always export HERDR_ENV to a pane shell, but
        it always sets TERM_PROGRAM=herdr: either signal means in-pane (#387)."""
        from sandboxctl.config import resolve_herdr_enabled

        monkeypatch.delenv(self.PANE, raising=False)
        monkeypatch.setenv(self.TERM_PROGRAM, "herdr")
        decision = resolve_herdr_enabled(self.config, is_tty=True, ci=False)
        assert (decision.enabled, decision.source) == (True, "herdr-env")
        assert decision.note is None

    def test_term_program_herdr_is_case_insensitive(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from sandboxctl.config import resolve_herdr_enabled

        monkeypatch.delenv(self.PANE, raising=False)
        monkeypatch.setenv(self.TERM_PROGRAM, "Herdr")
        decision = resolve_herdr_enabled(self.config, is_tty=True, ci=False)
        assert (decision.enabled, decision.source) == (True, "herdr-env")

    def test_other_term_program_does_not_auto_activate(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from sandboxctl.config import resolve_herdr_enabled

        monkeypatch.delenv(self.PANE, raising=False)
        monkeypatch.setenv(self.TERM_PROGRAM, "ghostty")
        decision = resolve_herdr_enabled(self.config, is_tty=True, ci=False)
        assert (decision.enabled, decision.source) == (False, "default")

    def test_explicit_herdr_env_zero_beats_term_program(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """HERDR_ENV is the documented marker: an explicit 0 still opts out,
        even when TERM_PROGRAM=herdr is present."""
        from sandboxctl.config import resolve_herdr_enabled

        monkeypatch.setenv(self.PANE, "0")
        monkeypatch.setenv(self.TERM_PROGRAM, "herdr")
        decision = resolve_herdr_enabled(self.config, is_tty=True, ci=False)
        assert (decision.enabled, decision.source) == (False, "default")

    def test_term_program_herdr_respects_the_persistent_opt_out(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from sandboxctl.config import resolve_herdr_enabled

        object.__setattr__(self.config, "herdr", type(self.config.herdr)(auto_in_pane=False))
        monkeypatch.delenv(self.PANE, raising=False)
        monkeypatch.setenv(self.TERM_PROGRAM, "herdr")
        decision = resolve_herdr_enabled(self.config, is_tty=True, ci=False)
        assert (decision.enabled, decision.source) == (False, "default")

    def test_herdr_env_is_inert_without_a_tty(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The herdr-env layer is gated like every other *on* decision: a
        stray HERDR_ENV=1 in a non-TTY/CI context must never trigger the
        downstream workspace build or the detection-hint re-exec."""
        from sandboxctl.config import resolve_herdr_enabled

        monkeypatch.setenv(self.PANE, "1")
        decision = resolve_herdr_enabled(self.config, is_tty=False, ci=False)
        assert (decision.enabled, decision.source) == (False, "herdr-env")
        assert decision.note is not None

    def test_herdr_env_is_inert_under_ci(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from sandboxctl.config import resolve_herdr_enabled

        monkeypatch.setenv(self.PANE, "1")
        decision = resolve_herdr_enabled(self.config, is_tty=True, ci=True)
        assert (decision.enabled, decision.source) == (False, "herdr-env")
        assert decision.note is not None

    def test_herdr_env_loses_to_explicit_env_off(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """SANDBOXCTL_HERDR_ENABLED=0 is the documented force-off switch, so
        an explicit 0 also opts out of the in-pane auto-detection — a user
        who forced herdr off for their shell meant it inside panes too."""
        from sandboxctl.config import resolve_herdr_enabled

        monkeypatch.setenv(self.PANE, "1")
        monkeypatch.setenv(self.ENABLE, "0")
        decision = resolve_herdr_enabled(self.config, is_tty=True, ci=False)
        assert (decision.enabled, decision.source) == (False, "env")
        assert decision.note is None

    def test_herdr_env_beats_explicit_env_on(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """An explicit on is still below the kill-switch layers — and both
        are on anyway, so the higher layer names the source."""
        from sandboxctl.config import resolve_herdr_enabled

        monkeypatch.setenv(self.PANE, "1")
        monkeypatch.setenv(self.ENABLE, "1")
        decision = resolve_herdr_enabled(self.config, is_tty=True, ci=False)
        assert (decision.enabled, decision.source) == (True, "herdr-env")

    def test_herdr_env_loses_to_the_kill_switch(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from sandboxctl.config import resolve_herdr_enabled

        monkeypatch.setenv(self.PANE, "1")
        monkeypatch.setenv(self.KILL, "1")
        decision = resolve_herdr_enabled(self.config, is_tty=True, ci=False)
        assert (decision.enabled, decision.source) == (False, "env-kill-switch")

    def test_no_herdr_wins_over_herdr_env(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from sandboxctl.config import resolve_herdr_enabled

        monkeypatch.setenv(self.PANE, "1")
        decision = resolve_herdr_enabled(self.config, cli_no_herdr=True, is_tty=True, ci=False)
        assert (decision.enabled, decision.source) == (False, "cli-no-herdr")

    def test_herdr_env_is_agent_mode_only(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """--shell/--code/--opencode-server opens never auto-activate (#378)."""
        from sandboxctl.config import resolve_herdr_enabled

        monkeypatch.setenv(self.PANE, "1")
        decision = resolve_herdr_enabled(self.config, agent_mode=False, is_tty=True, ci=False)
        assert (decision.enabled, decision.source) == (False, "default")

    def test_herdr_env_unset_falls_through_to_the_opt_in_layers(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from sandboxctl.config import resolve_herdr_enabled

        monkeypatch.delenv(self.PANE, raising=False)
        decision = resolve_herdr_enabled(self.config, is_tty=True, ci=False)
        assert (decision.enabled, decision.source) == (False, "default")

    # ── The persistent config opt-out (#380 review) ──────────

    def test_herdr_env_respects_the_persistent_config_opt_out(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """`[herdr] auto_in_pane = false` is the declarative opt-out of the
        in-pane auto-detection: a plain agent-mode open inside a herdr pane
        stays plain without per-invocation env switches (#380 review)."""
        from sandboxctl.config import resolve_herdr_enabled

        object.__setattr__(self.config, "herdr", type(self.config.herdr)(auto_in_pane=False))
        monkeypatch.setenv(self.PANE, "1")
        decision = resolve_herdr_enabled(self.config, is_tty=True, ci=False)
        assert (decision.enabled, decision.source) == (False, "default")
        assert decision.note is None  # nothing was suppressed

    def test_explicit_herdr_still_wins_over_the_persistent_config_opt_out(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The opt-out only disables the auto-detection layer: an explicit
        `--herdr` (a human typing it is the strongest signal) and the other
        opt-in layers still activate integration."""
        from sandboxctl.config import resolve_herdr_enabled

        object.__setattr__(self.config, "herdr", type(self.config.herdr)(auto_in_pane=False))
        monkeypatch.setenv(self.PANE, "1")
        decision = resolve_herdr_enabled(self.config, cli_herdr=True, is_tty=True, ci=False)
        assert (decision.enabled, decision.source) == (True, "cli-herdr")

    def test_config_opt_out_leaves_the_lower_opt_in_layers_intact(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """With the auto-detection declined, the layers below still resolve:
        an explicit env enable works, and so does `[herdr] enabled`."""
        from sandboxctl.config import resolve_herdr_enabled

        object.__setattr__(self.config, "herdr", type(self.config.herdr)(auto_in_pane=False))
        monkeypatch.setenv(self.PANE, "1")
        monkeypatch.setenv(self.ENABLE, "1")
        decision = resolve_herdr_enabled(self.config, is_tty=True, ci=False)
        assert (decision.enabled, decision.source) == (True, "env")

        object.__setattr__(self.config, "herdr", type(self.config.herdr)(auto_in_pane=False, enabled=True))
        monkeypatch.delenv(self.ENABLE, raising=False)
        decision = resolve_herdr_enabled(self.config, is_tty=True, ci=False)
        assert (decision.enabled, decision.source) == (True, "config")

    # ── The layout dimension (#378) ─────────────────────────────────

    def test_layout_defaults_to_pane(self) -> None:
        from sandboxctl.config import resolve_herdr_enabled

        decision = resolve_herdr_enabled(self.config, cli_herdr=True, is_tty=True, ci=False)
        assert decision.enabled is True
        assert decision.layout == "pane"

    def test_cockpit_flag_selects_the_cockpit_layout(self) -> None:
        from sandboxctl.config import resolve_herdr_enabled

        decision = resolve_herdr_enabled(self.config, cli_cockpit=True, is_tty=True, ci=False)
        assert decision.enabled is True
        assert decision.layout == "cockpit"

    def test_cockpit_flag_beats_the_pane_layout_config(self) -> None:
        from sandboxctl.config import resolve_herdr_enabled

        object.__setattr__(self.config, "herdr", type(self.config.herdr)(enabled=True))
        decision = resolve_herdr_enabled(self.config, cli_cockpit=True, is_tty=True, ci=False)
        assert decision.layout == "cockpit"

    def test_layout_config_selects_the_cockpit_layout(self) -> None:
        from sandboxctl.config import resolve_herdr_enabled

        object.__setattr__(self.config, "herdr", type(self.config.herdr)(enabled=True, layout="cockpit"))
        decision = resolve_herdr_enabled(self.config, is_tty=True, ci=False)
        assert decision.enabled is True
        assert decision.layout == "cockpit"

    def test_tty_detection_requires_both_stdout_and_stdin(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The gate probes both streams: the cockpit's panes write to stdout
        and the attached TUI reads stdin — either being a pipe makes the
        context non-interactive (#317 review)."""
        import sandboxctl.config as config_module
        from sandboxctl.config import resolve_herdr_enabled

        object.__setattr__(self.config, "herdr", type(self.config.herdr)(enabled=True))
        monkeypatch.setattr(config_module, "_ci_detected", lambda: False)

        # Both TTYs: interactive.
        monkeypatch.setattr(config_module, "_stdout_isatty", lambda: True)
        monkeypatch.setattr(config_module, "_stdin_isatty", lambda: True)
        assert resolve_herdr_enabled(self.config).enabled is True

        # stdout a TTY but stdin a pipe (herdr pane input, CI, scripts): inert.
        monkeypatch.setattr(config_module, "_stdin_isatty", lambda: False)
        decision = resolve_herdr_enabled(self.config)
        assert decision.enabled is False
        assert decision.note is not None

        # stdin a TTY but stdout a pipe (piped output): inert too.
        monkeypatch.setattr(config_module, "_stdout_isatty", lambda: False)
        monkeypatch.setattr(config_module, "_stdin_isatty", lambda: True)
        assert resolve_herdr_enabled(self.config).enabled is False

    def test_falsey_ci_values_do_not_count_as_ci(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """CI=0/false explicitly opts out of CI detection — the same boolean
        parsing as the herdr runtime switches (#317 review)."""
        import sandboxctl.config as config_module
        from sandboxctl.config import resolve_herdr_enabled

        object.__setattr__(self.config, "herdr", type(self.config.herdr)(enabled=True))
        monkeypatch.setattr(config_module, "_stdout_isatty", lambda: True)
        monkeypatch.setattr(config_module, "_stdin_isatty", lambda: True)
        # Isolate the CI variable: GitHub runners also export GITHUB_ACTIONS,
        # which is an independent (truthy) CI signal and must stay out of
        # this test's way.
        for name in ("CI", "GITLAB_CI", "GITHUB_ACTIONS"):
            monkeypatch.delenv(name, raising=False)

        for value in ("0", "false", "NO", "off"):
            monkeypatch.setenv("CI", value)
            assert config_module._ci_detected() is False, value
            assert resolve_herdr_enabled(self.config).enabled is True, value

    def test_truthy_sibling_ci_signal_still_counts_as_ci(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """CI=0 does not veto a sibling signal: GITHUB_ACTIONS=true on a
        GitHub runner still means CI (each variable is parsed on its own)."""
        import sandboxctl.config as config_module

        monkeypatch.delenv("GITLAB_CI", raising=False)
        monkeypatch.setenv("CI", "0")
        monkeypatch.setenv("GITHUB_ACTIONS", "true")
        assert config_module._ci_detected() is True

    def test_unknown_non_empty_ci_value_still_counts_as_ci(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import sandboxctl.config as config_module

        monkeypatch.setenv("CI", "some-runner-name")
        assert config_module._ci_detected() is True

    # ── Runtime switch parsing ────────────────────────────────────────────

    @pytest.mark.parametrize("value", ["1", "true", "YES", "on"])
    def test_kill_switch_truthy_values(self, value: str, monkeypatch: pytest.MonkeyPatch) -> None:
        from sandboxctl.config import resolve_herdr_enabled

        object.__setattr__(self.config, "herdr", type(self.config.herdr)(enabled=True))
        monkeypatch.setenv(self.KILL, value)
        assert resolve_herdr_enabled(self.config, is_tty=True, ci=False).enabled is False

    @pytest.mark.parametrize("value", ["0", "false", "NO", "off"])
    def test_kill_switch_falsey_values_do_nothing(self, value: str, monkeypatch: pytest.MonkeyPatch) -> None:
        from sandboxctl.config import resolve_herdr_enabled

        object.__setattr__(self.config, "herdr", type(self.config.herdr)(enabled=True))
        monkeypatch.setenv(self.KILL, value)
        assert resolve_herdr_enabled(self.config, is_tty=True, ci=False).enabled is True

    def test_empty_switch_value_is_unset(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from sandboxctl.config import resolve_herdr_enabled

        object.__setattr__(self.config, "herdr", type(self.config.herdr)(enabled=True))
        monkeypatch.setenv(self.KILL, "")
        assert resolve_herdr_enabled(self.config, is_tty=True, ci=False).enabled is True

    @pytest.mark.parametrize("name", [KILL, ENABLE])
    def test_unparseable_switch_fails_loudly(self, name: str, monkeypatch: pytest.MonkeyPatch) -> None:
        """A mistyped kill-switch must never silently read as off."""
        from sandboxctl.config import resolve_herdr_enabled

        monkeypatch.setenv(name, "maybe")
        with pytest.raises(ValueError, match=name):
            resolve_herdr_enabled(self.config, is_tty=True, ci=False)


class TestGitlabServiceNames:
    """Scoped GitLab keychain service naming (#392)."""

    def test_default_service_names(self, tmp_path: Path) -> None:
        cfg = load_config(config_dir=tmp_path)
        assert cfg.keychain_gitlab_read("gitlab.com") == "sandboxctl-gitlab-read-gitlab-com"
        assert cfg.keychain_gitlab_bootstrap("gitlab.com") == "sandboxctl-gitlab-bootstrap-gitlab-com"
        assert (
            cfg.keychain_gitlab_project("gitlab.com", "group/sub/project")
            == "sandboxctl-gitlab-project-gitlab-com-group%2Fsub%2Fproject"
        )

    def test_server_normalization(self, tmp_path: Path) -> None:
        from sandboxctl.config import gitlab_project_key, gitlab_server_key

        assert gitlab_server_key("gitlab.com") == "gitlab-com"
        assert gitlab_server_key("https://gitlab.cee.redhat.com/") == "gitlab-cee-redhat-com"
        assert gitlab_project_key("group/project") == "group%2Fproject"
        assert gitlab_project_key("/group/sub/project/") == "group%2Fsub%2Fproject"

    def test_project_key_encoding_is_injective(self, tmp_path: Path) -> None:
        """Distinct project paths must never collide onto one service key."""
        from sandboxctl.config import gitlab_project_key

        assert gitlab_project_key("team/one") != gitlab_project_key("team-one")
        assert gitlab_project_key("team/one") == "team%2Fone"
        assert gitlab_project_key("team-one") == "team-one"

    def test_configurable_patterns(self, tmp_path: Path) -> None:
        config_file = tmp_path / "config.toml"
        config_file.write_text(
            "[keychain]\n"
            'gitlab_read_service = "custom-read-{server}"\n'
            'gitlab_bootstrap_service = "custom-boot-{server}"\n'
            'gitlab_project_service = "custom-proj-{server}-{project}"\n'
        )
        cfg = load_config(config_dir=tmp_path)
        assert cfg.keychain_gitlab_read("gitlab.com") == "custom-read-gitlab-com"
        assert cfg.keychain_gitlab_project("gitlab.com", "a/b") == "custom-proj-gitlab-com-a%2Fb"

    def test_unknown_placeholder_fails_closed(self, tmp_path: Path) -> None:
        from pydantic import ValidationError

        config_file = tmp_path / "config.toml"
        config_file.write_text('[keychain]\ngitlab_read_service = "custom-{server}-{env}"\n')
        with pytest.raises(ValidationError, match="unsupported placeholder"):
            load_config(config_dir=tmp_path)

    def test_pattern_without_placeholder_fails_closed(self, tmp_path: Path) -> None:
        from pydantic import ValidationError

        config_file = tmp_path / "config.toml"
        config_file.write_text('[keychain]\ngitlab_read_service = "fixed-name"\n')
        with pytest.raises(ValidationError, match="server"):
            load_config(config_dir=tmp_path)

    def test_project_pattern_without_project_placeholder_fails_closed(self, tmp_path: Path) -> None:
        from pydantic import ValidationError

        config_file = tmp_path / "config.toml"
        config_file.write_text('[keychain]\ngitlab_project_service = "p-{server}"\n')
        with pytest.raises(ValidationError, match="project"):
            load_config(config_dir=tmp_path)

    def test_escaped_braces_fail_closed(self, tmp_path: Path) -> None:
        """A doubled-brace pattern renders literally at format() time and
        would collapse every server onto one service — reject it."""
        from pydantic import ValidationError

        config_file = tmp_path / "config.toml"
        config_file.write_text('[keychain]\ngitlab_read_service = "prefix-{{server}}"\n')
        with pytest.raises(ValidationError, match="escaped braces"):
            load_config(config_dir=tmp_path)

    def test_closing_escaped_brace_fail_closed(self, tmp_path: Path) -> None:
        from pydantic import ValidationError

        config_file = tmp_path / "config.toml"
        config_file.write_text('[keychain]\ngitlab_read_service = "prefix-{server}}"\n')
        with pytest.raises(ValidationError, match="escaped braces"):
            load_config(config_dir=tmp_path)

    def test_stray_closing_brace_fails_closed(self, tmp_path: Path) -> None:
        """A single stray brace passes the placeholder scan but raises an
        unhandled ValueError at format() time — reject it at config load."""
        from pydantic import ValidationError

        config_file = tmp_path / "config.toml"
        config_file.write_text('[keychain]\ngitlab_read_service = "x-{server}-}"\n')
        with pytest.raises(ValidationError, match="unbalanced brace"):
            load_config(config_dir=tmp_path)

    def test_stray_opening_brace_fails_closed(self, tmp_path: Path) -> None:
        from pydantic import ValidationError

        config_file = tmp_path / "config.toml"
        config_file.write_text('[keychain]\ngitlab_project_service = "p-{server}-{project}-{"\n')
        with pytest.raises(ValidationError, match="unbalanced brace"):
            load_config(config_dir=tmp_path)

    def test_server_key_collision_detection(self, tmp_path: Path) -> None:
        """gitlab.com and gitlab-com must not silently share a service."""
        from sandboxctl.config import gitlab_server_key_collision

        # No collision: distinct keys and env-var suffixes.
        assert gitlab_server_key_collision(["gitlab.com", "gitlab.example.com", "https://gitlab.org/"]) is None
        # Collision: dot-vs-hyphen hosts collapse onto one key.
        assert gitlab_server_key_collision(["gitlab.com", "gitlab-com"]) == (
            "gitlab-com",
            "gitlab.com",
            "gitlab-com",
            "keychain service",
        )
        # URL and bare forms of the same host are the same server, not a collision.
        assert gitlab_server_key_collision(["gitlab.com", "https://gitlab.com/"]) is None

    def test_server_env_suffix_collision_detection(self, tmp_path: Path) -> None:
        """Distinct keys that collapse onto one staged GITLAB_TOKEN_* env var
        must be rejected too — otherwise one instance's read PAT is echoed by
        the other host's credential helper (#392)."""
        from sandboxctl.config import gitlab_server_env_suffix, gitlab_server_key_collision

        # Underscore vs dot hosts: distinct keychain keys, same env suffix.
        assert gitlab_server_key_collision(["gitlab.example.com", "gitlab_example_com"]) == (
            "gitlab.example.com",
            "gitlab_example_com",
            "GITLAB_EXAMPLE_COM",
            "staged env var",
        )
        # Case variants: distinct keychain keys (no case folding), same suffix.
        assert gitlab_server_key_collision(["gitlab.com", "GITLAB.COM"]) == (
            "GITLAB.COM",
            "gitlab.com",
            "GITLAB_COM",
            "staged env var",
        )
        # The suffix map itself: non-alphanumerics collapse, case folds.
        assert gitlab_server_env_suffix("gitlab.example.com:8443") == "GITLAB_EXAMPLE_COM_8443"
        assert gitlab_server_env_suffix("https://GITLAB.example.com/") == "GITLAB_EXAMPLE_COM"

    def test_server_host_normalization(self, tmp_path: Path) -> None:
        from sandboxctl.config import gitlab_server_host

        assert gitlab_server_host("gitlab.com") == "gitlab.com"
        assert gitlab_server_host("https://gitlab.example.com/") == "gitlab.example.com"
        assert gitlab_server_host("http://gitlab.example.com:8443/some/path") == "gitlab.example.com:8443"

    def test_config_template_documents_project_encoding(self, tmp_path: Path) -> None:
        """The config.toml template must match gitlab_project_key's
        ``/`` → ``%2F`` encoding, or users pre-populate unreadable services."""
        from sandboxctl.config import CONFIG_TEMPLATE

        assert "percent-encoded as `%2F`" in CONFIG_TEMPLATE
        assert "slashes\n# replaced by hyphens" not in CONFIG_TEMPLATE
