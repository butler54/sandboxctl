"""OpenShell provider profiles managed by sandboxctl."""

from __future__ import annotations

from urllib.parse import urlparse

import yaml

from sandboxctl.policy import OPENCODE_POLICY_BINARIES, PI_POLICY_BINARIES

# OpenShell 0.1 no longer ships the Vertex profile with the local gateway. Keep
# this profile in sync with OpenShell's documented google-vertex-ai profile so
# --from-gcloud-adc has the credential schema it requires.
GOOGLE_VERTEX_AI_PROFILE = """\
id: google-vertex-ai
display_name: Google Vertex AI
description: Google Vertex AI inference provider
category: inference
inference_capable: true
credentials:
  - name: service_account_key
    env_vars: [GOOGLE_SERVICE_ACCOUNT_KEY]
    required: false
  - name: service_account_token
    env_vars: [GOOGLE_VERTEX_AI_SERVICE_ACCOUNT_TOKEN, VERTEX_AI_SERVICE_ACCOUNT_TOKEN]
    required: false
    auth_style: bearer
    header_name: authorization
  - name: gcloud_adc_token
    env_vars: [GOOGLE_VERTEX_AI_TOKEN, VERTEX_AI_TOKEN]
    required: false
    auth_style: bearer
    header_name: authorization
    refresh:
      strategy: oauth2_refresh_token
      token_url: https://oauth2.googleapis.com/token
      scopes: [https://www.googleapis.com/auth/cloud-platform]
      refresh_before_seconds: 300
      max_lifetime_seconds: 3600
      material:
        - name: client_id
          required: true
        - name: client_secret
          required: true
          secret: true
        - name: refresh_token
          required: true
          secret: true
discovery:
  credentials: [service_account_token, gcloud_adc_token]
endpoints:
  - host: "*-aiplatform.googleapis.com"
    port: 443
    protocol: rest
    access: read-write
    enforcement: enforce
  - host: aiplatform.googleapis.com
    port: 443
    protocol: rest
    access: read-write
    enforcement: enforce
  - host: aiplatform.us.rep.googleapis.com
    port: 443
    protocol: rest
    access: read-write
    enforcement: enforce
  - host: aiplatform.eu.rep.googleapis.com
    port: 443
    protocol: rest
    access: read-write
    enforcement: enforce
"""


GITHUB_PROFILE = """\
id: github
display_name: GitHub
description: GitHub API and Git operations
category: source_control
credentials:
  - name: api_token
    description: GitHub token
    env_vars: [GITHUB_TOKEN, GH_TOKEN]
    required: true
    auth_style: bearer
    header_name: authorization
discovery:
  credentials: [api_token]
endpoints:
  - host: api.github.com
    port: 443
    protocol: rest
    access: read-only
    enforcement: enforce
  - host: api.github.com
    port: 443
    path: /graphql
    protocol: graphql
    access: read-only
    enforcement: enforce
  - host: github.com
    port: 443
    protocol: rest
    enforcement: enforce
    rules:
      - allow: { method: GET, path: "**" }
      - allow: { method: HEAD, path: "**" }
      - allow: { method: OPTIONS, path: "**" }
      - allow: { method: POST, path: "/**/git-upload-pack" }
binaries: [/usr/bin/gh, /usr/local/bin/gh, /usr/bin/git, /usr/local/bin/git]
"""


def custom_provider_profile(provider_id: str, display_name: str, base_url: str, api_key_env: str) -> str:
    """OpenShell provider profile YAML for a custom OpenAI-compatible endpoint (#178, #205).

    The endpoint host and port are parsed from the (config-validated, HTTPS-only)
    base URL rather than interpolated as text, so only the bare hostname — never
    the URL path or any untrusted characters — lands in the profile.
    """
    parsed = urlparse(base_url)
    if parsed.scheme != "https" or not parsed.hostname:
        msg = f"custom provider base_url must be an HTTPS URL with a host, got: {base_url!r}"
        raise ValueError(msg)
    profile = {
        "id": provider_id,
        "display_name": display_name,
        "description": "Custom OpenAI-compatible provider (sandboxctl-managed)",
        "category": "inference",
        "inference_capable": True,
        "credentials": [
            {
                "name": "api_key",
                "env_vars": [api_key_env],
                "required": True,
                "auth_style": "bearer",
                "header_name": "authorization",
            }
        ],
        "discovery": {"credentials": ["api_key"]},
        "endpoints": [
            {
                "host": parsed.hostname,
                "port": parsed.port or 443,
                "protocol": "rest",
                "access": "read-write",
                "enforcement": "enforce",
            }
        ],
        # OpenCode + pi launcher/package paths: the profile is agent-agnostic —
        # either coding agent may connect through the custom endpoint (#247).
        "binaries": sorted([*OPENCODE_POLICY_BINARIES, *PI_POLICY_BINARIES]),
    }
    return yaml.safe_dump(profile, sort_keys=False)
