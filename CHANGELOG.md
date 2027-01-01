# CHANGELOG

<!-- version list -->

## v3.0.2 (2027-01-01)

### Bug Fixes

- Address GitLab token review findings ([#404](https://github.com/butler54/sandboxctl/pull/404),
  [`555a111`](https://github.com/butler54/sandboxctl/commit/555a11109dfd06d6354919d1e628e8fdfb828e6b))

- **doctor**: Avoid unusable GitLab recovery hint
  ([#404](https://github.com/butler54/sandboxctl/pull/404),
  [`555a111`](https://github.com/butler54/sandboxctl/commit/555a11109dfd06d6354919d1e628e8fdfb828e6b))

- **setup**: Address token recovery review feedback
  ([#404](https://github.com/butler54/sandboxctl/pull/404),
  [`555a111`](https://github.com/butler54/sandboxctl/commit/555a11109dfd06d6354919d1e628e8fdfb828e6b))

- **setup**: Align GitLab recovery server selection
  ([#404](https://github.com/butler54/sandboxctl/pull/404),
  [`555a111`](https://github.com/butler54/sandboxctl/commit/555a11109dfd06d6354919d1e628e8fdfb828e6b))

- **setup**: Implement setup --github-token and --gitlab-token recovery
  ([#404](https://github.com/butler54/sandboxctl/pull/404),
  [`555a111`](https://github.com/butler54/sandboxctl/commit/555a11109dfd06d6354919d1e628e8fdfb828e6b))

### Chores

- Bump fullsend from v0.59.0 to v0.60.0 ([#402](https://github.com/butler54/sandboxctl/pull/402),
  [`c1c8146`](https://github.com/butler54/sandboxctl/commit/c1c8146e122bf2e061dc47094dfaa31c906c9d32))

- Bump the github-actions group across 1 directory with 5 updates
  ([#401](https://github.com/butler54/sandboxctl/pull/401),
  [`a1d246e`](https://github.com/butler54/sandboxctl/commit/a1d246eb896d0c14545e34b046ea1e2a4f7312c2))

- Update fullsend per-repo installation ([#400](https://github.com/butler54/sandboxctl/pull/400),
  [`203e49f`](https://github.com/butler54/sandboxctl/commit/203e49f7a7f1372de7805e0f833fff854b793196))


## v3.0.1 (2026-12-16)

### Bug Fixes

- **herdr**: Detect in-pane opens via TERM_PROGRAM=herdr (#387)
  ([#388](https://github.com/butler54/sandboxctl/pull/388),
  [`20db5ba`](https://github.com/butler54/sandboxctl/commit/20db5baf5cd76d6aec268c3bd5f0b3b63af1474c))


## v3.0.0 (2026-12-16)

### Bug Fixes

- **herdr**: Address fifth review round on PR #380
  ([#380](https://github.com/butler54/sandboxctl/pull/380),
  [`63ca005`](https://github.com/butler54/sandboxctl/commit/63ca005abc5c9fcae9acbd740b94c0c7623e2297))

- **herdr**: Address fourth review round on PR #380
  ([#380](https://github.com/butler54/sandboxctl/pull/380),
  [`63ca005`](https://github.com/butler54/sandboxctl/commit/63ca005abc5c9fcae9acbd740b94c0c7623e2297))

- **herdr**: Address review feedback on PR #380
  ([#380](https://github.com/butler54/sandboxctl/pull/380),
  [`63ca005`](https://github.com/butler54/sandboxctl/commit/63ca005abc5c9fcae9acbd740b94c0c7623e2297))

- **herdr**: Address second review round on PR #380
  ([#380](https://github.com/butler54/sandboxctl/pull/380),
  [`63ca005`](https://github.com/butler54/sandboxctl/commit/63ca005abc5c9fcae9acbd740b94c0c7623e2297))

- **herdr**: Address third review round on PR #380
  ([#380](https://github.com/butler54/sandboxctl/pull/380),
  [`63ca005`](https://github.com/butler54/sandboxctl/commit/63ca005abc5c9fcae9acbd740b94c0c7623e2297))

### Features

- **herdr**: Single-pane herdr presence with cockpit as opt-in
  ([#380](https://github.com/butler54/sandboxctl/pull/380),
  [`63ca005`](https://github.com/butler54/sandboxctl/commit/63ca005abc5c9fcae9acbd740b94c0c7623e2297))


## v2.13.9 (2026-12-16)

### Bug Fixes

- **doctor**: Address CA probe edge cases from #375 review
  ([#375](https://github.com/butler54/sandboxctl/pull/375),
  [`d3ad198`](https://github.com/butler54/sandboxctl/commit/d3ad198710ed73c5f80d70795a6e6a2c5fd32fff))

- **doctor**: Harden CA bundle re-sync and freshness probe
  ([#375](https://github.com/butler54/sandboxctl/pull/375),
  [`d3ad198`](https://github.com/butler54/sandboxctl/commit/d3ad198710ed73c5f80d70795a6e6a2c5fd32fff))

- **doctor**: Harden CA bundle re-sync, probe, and reporting (#375 review)
  ([#375](https://github.com/butler54/sandboxctl/pull/375),
  [`d3ad198`](https://github.com/butler54/sandboxctl/commit/d3ad198710ed73c5f80d70795a6e6a2c5fd32fff))

- **doctor**: Re-sync CA bundle before fail-closed provider gate
  ([#375](https://github.com/butler54/sandboxctl/pull/375),
  [`d3ad198`](https://github.com/butler54/sandboxctl/commit/d3ad198710ed73c5f80d70795a6e6a2c5fd32fff))

- **doctor**: Rebuild pre-gate CA bundle only on confirmed drift
  ([#375](https://github.com/butler54/sandboxctl/pull/375),
  [`d3ad198`](https://github.com/butler54/sandboxctl/commit/d3ad198710ed73c5f80d70795a6e6a2c5fd32fff))

- **doctor**: Run -no_check_time gate after the supervisor-CA probe branch (#375 review)
  ([#375](https://github.com/butler54/sandboxctl/pull/375),
  [`d3ad198`](https://github.com/butler54/sandboxctl/commit/d3ad198710ed73c5f80d70795a6e6a2c5fd32fff))

### Chores

- Bump the github-actions group across 1 directory with 8 updates
  ([#376](https://github.com/butler54/sandboxctl/pull/376),
  [`b19cf53`](https://github.com/butler54/sandboxctl/commit/b19cf53f0c91838172d9291f8a8f80040db58b4e))


## v2.13.8 (2026-12-16)

### Bug Fixes

- **#382**: Guard forwarded TERM on sandbox terminfo availability
  ([#383](https://github.com/butler54/sandboxctl/pull/383),
  [`8061f43`](https://github.com/butler54/sandboxctl/commit/8061f438dfc859ea191a00c1c3d7595a16b91663))

- **#382**: Key the terminfo probe cache on the resolved gateway
  ([#383](https://github.com/butler54/sandboxctl/pull/383),
  [`8061f43`](https://github.com/butler54/sandboxctl/commit/8061f438dfc859ea191a00c1c3d7595a16b91663))


## v2.13.7 (2026-12-16)

### Bug Fixes

- Forward terminal identity env over interactive sandbox execs
  ([#381](https://github.com/butler54/sandboxctl/pull/381),
  [`2cefbe3`](https://github.com/butler54/sandboxctl/commit/2cefbe3f6dea12699d4628fe2f2241dde9ffc380))

- Guard --env values against non-round-trippable control chars
  ([#381](https://github.com/butler54/sandboxctl/pull/381),
  [`2cefbe3`](https://github.com/butler54/sandboxctl/commit/2cefbe3f6dea12699d4628fe2f2241dde9ffc380))

- Probe openshell --env support at launch ([#381](https://github.com/butler54/sandboxctl/pull/381),
  [`2cefbe3`](https://github.com/butler54/sandboxctl/commit/2cefbe3f6dea12699d4628fe2f2241dde9ffc380))

- **#379**: Forward terminal identity env over interactive sandbox execs
  ([#381](https://github.com/butler54/sandboxctl/pull/381),
  [`2cefbe3`](https://github.com/butler54/sandboxctl/commit/2cefbe3f6dea12699d4628fe2f2241dde9ffc380))

### Chores

- Initialize fullsend per-repo installation
  ([#371](https://github.com/butler54/sandboxctl/pull/371),
  [`fa3aabc`](https://github.com/butler54/sandboxctl/commit/fa3aabc023e9a32d9f8729a9422b50174be4d73e))

- Update fullsend per-repo installation ([#373](https://github.com/butler54/sandboxctl/pull/373),
  [`32a5a9a`](https://github.com/butler54/sandboxctl/commit/32a5a9a3a6c240b45f90cfc407d0230f1b311421))

### Testing

- Avoid generic-secret false positives ([#370](https://github.com/butler54/sandboxctl/pull/370),
  [`3e230aa`](https://github.com/butler54/sandboxctl/commit/3e230aacd445a433f3563d275ef5b446cf23a52a))

- Cover empty-string terminal identity env ([#381](https://github.com/butler54/sandboxctl/pull/381),
  [`2cefbe3`](https://github.com/butler54/sandboxctl/commit/2cefbe3f6dea12699d4628fe2f2241dde9ffc380))


## v2.13.6 (2026-12-07)

### Bug Fixes

- **ssh**: Migrate pre-2.x SSH blocks and repair doctor --fix
  ([#366](https://github.com/butler54/sandboxctl/pull/366),
  [`e308ac8`](https://github.com/butler54/sandboxctl/commit/e308ac872a903064ffe2d92150e42ab1f8123b4b))


## v2.13.5 (2026-12-04)

### Bug Fixes

- **herdr**: Name the live 0.9.5 verbs in user-facing guidance
  ([#355](https://github.com/butler54/sandboxctl/pull/355),
  [`7dae73c`](https://github.com/butler54/sandboxctl/commit/7dae73ce528a387583c8feee3db796e5f5f3ca9b))

### Documentation

- **herdr**: Add the integration guide and known limitations
  ([#355](https://github.com/butler54/sandboxctl/pull/355),
  [`7dae73c`](https://github.com/butler54/sandboxctl/commit/7dae73ce528a387583c8feee3db796e5f5f3ca9b))

- **herdr**: Drop the doc-derived preview caveat after live validation
  ([#355](https://github.com/butler54/sandboxctl/pull/355),
  [`7dae73c`](https://github.com/butler54/sandboxctl/commit/7dae73ce528a387583c8feee3db796e5f5f3ca9b))

- **herdr**: Rework guide against live-verified 0.9.5 contracts
  ([#355](https://github.com/butler54/sandboxctl/pull/355),
  [`7dae73c`](https://github.com/butler54/sandboxctl/commit/7dae73ce528a387583c8feee3db796e5f5f3ca9b))


## v2.13.4 (2026-12-04)

### Bug Fixes

- **herdr**: Drop unsupported -- separator from pane run invocations
  ([#364](https://github.com/butler54/sandboxctl/pull/364),
  [`e843403`](https://github.com/butler54/sandboxctl/commit/e843403d2d9eb3dfb4980dc50928e352489ae8e4))


## v2.13.3 (2026-12-04)

### Bug Fixes

- **herdr**: Correct live 0.9.5 verb contracts
  ([#361](https://github.com/butler54/sandboxctl/pull/361),
  [`383f502`](https://github.com/butler54/sandboxctl/commit/383f50237259886594630a321c382d1a18f0728c))


## v2.13.2 (2026-12-04)

### Bug Fixes

- **herdr**: Align client contracts with live 0.9.5
  ([#359](https://github.com/butler54/sandboxctl/pull/359),
  [`ecb7a24`](https://github.com/butler54/sandboxctl/commit/ecb7a241189e58aa40a19823bc9713963cea543d))

### Code Style

- **herdr**: Fit fake-herdr to the pre-commit ruff line limit
  ([#359](https://github.com/butler54/sandboxctl/pull/359),
  [`ecb7a24`](https://github.com/butler54/sandboxctl/commit/ecb7a241189e58aa40a19823bc9713963cea543d))


## v2.13.1 (2026-12-04)

### Bug Fixes

- **provider**: Non-destructive adoption for pre-record sandboxes
  ([`59ddf68`](https://github.com/butler54/sandboxctl/commit/59ddf684e0ca364a2b2c4ea91a6a29ec9b2e8f00))

### Testing

- **herdr**: Fixtures guard and opt-in live smoke marker
  ([`bb73dce`](https://github.com/butler54/sandboxctl/commit/bb73dcecc21fbb65af504d17ed25aeb385177b50))


## v2.13.0 (2026-12-03)

### Features

- **doctor**: Herdr checks and per-pane agent summary
  ([`28f17df`](https://github.com/butler54/sandboxctl/commit/28f17dfb59cf52b5acd53e8e1774a2031489350d))


## v2.12.0 (2026-12-03)

### Features

- **config**: [herdr] section and opt-out precedence
  ([`e06f9dc`](https://github.com/butler54/sandboxctl/commit/e06f9dc2477b97d56dd946c3402873b224afbdbd))


## v2.11.0 (2026-12-03)

### Features

- **open**: --herdr 2-pane cockpit with agent detection
  ([`fa073a5`](https://github.com/butler54/sandboxctl/commit/fa073a51342566636eb179ccc547bab988eb850a))


## v2.10.0 (2026-12-03)

### Continuous Integration

- Run PR-title lint via a local reusable workflow on pull_request
  ([`dd9edb5`](https://github.com/butler54/sandboxctl/commit/dd9edb50fba464a31f40ceb7328247bf8083508b))

### Features

- **herdr**: Deterministic workspace identity and lifecycle
  ([`3500c4a`](https://github.com/butler54/sandboxctl/commit/3500c4acf904688a86b8642dedb8a4e079f77052))


## v2.9.0 (2026-12-03)

### Features

- **herdr**: Add client seam and error taxonomy for the Herdr TUI
  ([`75c7377`](https://github.com/butler54/sandboxctl/commit/75c7377e738dd09a6c54faf88e130c8a20c7bf8b))


## v2.8.24 (2026-12-02)

### Bug Fixes

- **provider**: Scope the account/custom provider id collision check
  ([`43b4974`](https://github.com/butler54/sandboxctl/commit/43b4974d3fc4221631096ade7261f3012e149a78))


## v2.8.23 (2026-12-02)

### Bug Fixes

- **provider**: Reserve anthropic profile ids and scope name validation
  ([`6bf9686`](https://github.com/butler54/sandboxctl/commit/6bf968670617ca0ff189e0d849ee7dc2d48a5a11))


## v2.8.22 (2026-12-02)

### Bug Fixes

- **provider**: Reject collisions with reserved gateway provider names
  ([`616ceb6`](https://github.com/butler54/sandboxctl/commit/616ceb645985c393f56c791a8c8870a9aa4b6356))


## v2.8.21 (2026-12-02)

### Bug Fixes

- **provider**: Bound generated gateway names to the openshell limit
  ([`fc7ee1b`](https://github.com/butler54/sandboxctl/commit/fc7ee1bde1dcc40f34feb53aa6bec0a297e058c5))


## v2.8.20 (2026-12-02)

### Bug Fixes

- **provider**: Kebab-case versioned gateway ids and ADC refresh spelling
  ([`873a0e3`](https://github.com/butler54/sandboxctl/commit/873a0e3a0d6129d807fbdcb3ee16b69abbb13f18))


## v2.8.19 (2026-12-02)

### Bug Fixes

- **provider**: Isolate profile ids and rotate or replace pinned providers
  ([`176cffe`](https://github.com/butler54/sandboxctl/commit/176cffeb02e93d6a3c1c0b7e401b56707da87b59))


## v2.8.18 (2026-12-02)

### Bug Fixes

- **provider**: Verify reuse, isolate agent identities, and rotate pinned credentials
  ([`3854571`](https://github.com/butler54/sandboxctl/commit/3854571be2e02e53106dd68276dc4ba34c7dd0c0))


## v2.8.17 (2026-12-02)

### Bug Fixes

- **pi**: Tolerate BOM and undecodable ponytail config
  ([#340](https://github.com/butler54/sandboxctl/pull/340),
  [`411bd0d`](https://github.com/butler54/sandboxctl/commit/411bd0d366d083107975ef6e0e31e7d3869df61a))


## v2.8.16 (2026-12-02)

### Bug Fixes

- **provider**: Verify gateway provider identity before reuse
  ([`89b7c78`](https://github.com/butler54/sandboxctl/commit/89b7c7883b02547c46eeb350b5fa69877f48391f))


## v2.8.15 (2026-12-02)

### Bug Fixes

- **opencode**: Compare removals to desired attachments and scope alias checks
  ([`29a35ab`](https://github.com/butler54/sandboxctl/commit/29a35ab227c045eb794631254fd74393339b188b))


## v2.8.14 (2026-12-02)

### Bug Fixes

- **opencode**: Require recreation for unproven removals and reject id collisions
  ([`e93ff20`](https://github.com/butler54/sandboxctl/commit/e93ff20760c4f744dd401477095c2b5d2409cefc))


## v2.8.13 (2026-12-02)

### Bug Fixes

- **pi**: Allowlist /usr/bin/node in pi egress policies
  ([#336](https://github.com/butler54/sandboxctl/pull/336),
  [`5980137`](https://github.com/butler54/sandboxctl/commit/5980137075088cb1735f5fb9511b675f27adbf73))


## v2.8.12 (2026-12-02)

### Bug Fixes

- **opencode**: Version attachment trust and reject normalized alias collisions
  ([`034edf3`](https://github.com/butler54/sandboxctl/commit/034edf3bafd9e7104e2fcd657cd9691a035087a1))


## v2.8.11 (2026-12-02)

### Bug Fixes

- **opencode**: Reject managed provider identity overrides
  ([`2141209`](https://github.com/butler54/sandboxctl/commit/21412090280c6b259f8a313ea312477f9d82f03f))


## v2.8.10 (2026-12-02)

### Bug Fixes

- **opencode**: Validate merged provider identities and unknown attachments
  ([`ccf37dd`](https://github.com/butler54/sandboxctl/commit/ccf37dd5b3ffc998c575ba392ae5ead3e91a9564))


## v2.8.9 (2026-12-02)

### Bug Fixes

- **opencode**: Compare transitions against persisted gateway attachments
  ([`65e617b`](https://github.com/butler54/sandboxctl/commit/65e617b438cb4542cf651842b3d475d0f2c9de84))

- **pi**: Stage host ponytail config to prevent double ladder injection
  ([`ef07f92`](https://github.com/butler54/sandboxctl/commit/ef07f92d078eadae1d2646c9cf776a4ba624ca66))


## v2.8.8 (2026-12-02)

### Bug Fixes

- **agent**: Extend recreate-on-change to opencode and classify commit states
  ([`e4bf95c`](https://github.com/butler54/sandboxctl/commit/e4bf95c8713ea44375f81608e159e22cc899eca7))


## v2.8.7 (2026-12-02)

### Bug Fixes

- **pi**: Require recreation for endpoint changes and report rollback truthfully
  ([`8a122ce`](https://github.com/butler54/sandboxctl/commit/8a122cef724544a282eb2939e09c4500a7d4b011))


## v2.8.6 (2026-12-02)

### Bug Fixes

- **pi**: Version credentials per endpoint and upload config atomically
  ([`7133b2f`](https://github.com/butler54/sandboxctl/commit/7133b2f395c02956b147382235fe80dca60d2977))


## v2.8.5 (2026-12-02)

### Bug Fixes

- **pi**: Prevent credential-store precedence and unsafe provider switches
  ([`ccbbb76`](https://github.com/butler54/sandboxctl/commit/ccbbb76f733b4e455907414aac5337a40dab57ea))


## v2.8.4 (2026-12-02)

### Bug Fixes

- **agent**: Atomic credential transitions and authoritative identity
  ([`1384e97`](https://github.com/butler54/sandboxctl/commit/1384e9742aeebcb92f9cfea070df95a8190f370f))


## v2.8.3 (2026-12-02)

### Bug Fixes

- **pi**: Separate ownership, persist agent identity, and complete provider rules
  ([`09ef5dc`](https://github.com/butler54/sandboxctl/commit/09ef5dc32dee01e5cee64515e3aec6a990ae0297))


## v2.8.2 (2026-12-02)

### Bug Fixes

- **pi**: Block managed-env collisions and complete schema/identity validation
  ([`0f1b6f0`](https://github.com/butler54/sandboxctl/commit/0f1b6f010ebc8df4891be689ace60842040e31d6))


## v2.8.1 (2026-12-02)

### Bug Fixes

- **pi**: Validate the plan before credentials and complete schema/defaults
  ([`ce1a531`](https://github.com/butler54/sandboxctl/commit/ce1a5319f7a25a0cffc42a815d5f0362f8e18296))


## v2.8.0 (2026-12-02)

### Features

- **pi**: Generate provider config from enabled sandboxctl providers
  ([`aad4663`](https://github.com/butler54/sandboxctl/commit/aad4663a11d2517d55f33ce0c6a787021933b458))


## v2.7.3 (2026-12-02)

### Bug Fixes

- **pi**: Harden credential isolation, endpoints, models, and readiness
  ([`ccc3090`](https://github.com/butler54/sandboxctl/commit/ccc3090ced7cc32a1601d9285d93751d5a74e7f4))


## v2.7.2 (2026-12-02)

### Bug Fixes

- **pi**: Isolate staged credentials and require usable models
  ([`276b070`](https://github.com/butler54/sandboxctl/commit/276b0704f5e92b44407a8066c9ed3bfbd1c9fd05))


## v2.7.1 (2026-12-02)

### Bug Fixes

- **pi**: Stage only validated in-scope providers with usable models
  ([`dd1ce9b`](https://github.com/butler54/sandboxctl/commit/dd1ce9be0c6182c19b9652992491f20e0dd25082))


## v2.7.0 (2026-12-02)

### Features

- **pi**: Support any enabled custom provider
  ([`39b69b8`](https://github.com/butler54/sandboxctl/commit/39b69b809be7be19f3a614a1cf38408ed22fad1e))


## v2.6.21 (2026-12-02)

### Bug Fixes

- **cli**: Quote gateway keys in dry-run follow-up commands
  ([`f84e579`](https://github.com/butler54/sandboxctl/commit/f84e5791c1a540e35c53a1ee9d879f91d7f21834))


## v2.6.20 (2026-12-02)

### Bug Fixes

- **cli**: Complete dry-run previews and preflight restart
  ([`b242e7c`](https://github.com/butler54/sandboxctl/commit/b242e7c6ef259b65aa2e96043aba602694db077c))


## v2.6.19 (2026-12-02)

### Bug Fixes

- **create**: Preflight ssh ambiguity and complete gateway recovery guidance
  ([`813107e`](https://github.com/butler54/sandboxctl/commit/813107e0b419942c1e0c035d45d8f7352e57bee9))


## v2.6.18 (2026-12-02)

### Bug Fixes

- **cli**: Keep gateway dry-run read-only and validate keys first
  ([`465ceb4`](https://github.com/butler54/sandboxctl/commit/465ceb49c165dafc224cfe9cad7e036369fa2828))

- **open**: Preserve managed ssh ownership on editor launch
  ([`c7530fa`](https://github.com/butler54/sandboxctl/commit/c7530fae2456f6550c4ea836cec8d6facbc3a4d3))

- **ssh**: Scan all blocks for ambiguity and check actual candidates
  ([`8abe694`](https://github.com/butler54/sandboxctl/commit/8abe694e5aac5f6f698d8f7a7c0fa798ef64468f))


## v2.6.17 (2026-12-02)

### Bug Fixes

- **ssh**: Block use of ambiguous managed aliases
  ([`465e930`](https://github.com/butler54/sandboxctl/commit/465e9300535f2923fc54889ad093d5bcb9e95317))


## v2.6.16 (2026-12-02)

### Bug Fixes

- **create**: Clean up on the creation gateway and restore both associations
  ([`77b2368`](https://github.com/butler54/sandboxctl/commit/77b236825acf1fe2ddf113981b7caad5c713e03f))


## v2.6.15 (2026-12-02)

### Bug Fixes

- **credentials**: Never apply symlink modes to managed rc files
  ([`61933fc`](https://github.com/butler54/sandboxctl/commit/61933fcfb72e169ea6c249c5433171cb6a83f40d))


## v2.6.14 (2026-12-02)

### Bug Fixes

- **create**: Validate associations before provisioning and handle write failures
  ([`322336b`](https://github.com/butler54/sandboxctl/commit/322336b32029af69ff0935ac4d8bed7111bfc4b2))

- **credentials**: Make export updates atomic and private
  ([`c4ad52e`](https://github.com/butler54/sandboxctl/commit/c4ad52e6dad6e686d266e8b909a7956b59c39788))

- **mcp**: Redact the full auth log before tailing
  ([`a2c8fae`](https://github.com/butler54/sandboxctl/commit/a2c8faef624bcf7838a9ac194873fb2cd514a52d))

- **recover**: Require independent container identity evidence
  ([`f678e57`](https://github.com/butler54/sandboxctl/commit/f678e571f5d15dfbf40a4006141f7d055091858a))

- **ssh**: Treat unmarked dotted aliases as ambiguous in both directions
  ([`1d286db`](https://github.com/butler54/sandboxctl/commit/1d286dbb53ad145b4d193a00f153ed0b3a32290e))


## v2.6.13 (2026-12-02)

### Bug Fixes

- **mcp**: Merge effective configs and harden url/log handling
  ([`5034f1c`](https://github.com/butler54/sandboxctl/commit/5034f1c2b6b643389d6f1e3879b6bfa9b98c69f0))


## v2.6.12 (2026-12-02)

### Bug Fixes

- **credentials**: Verified ownership and atomic auth updates
  ([`125b5de`](https://github.com/butler54/sandboxctl/commit/125b5de1358fa1fe4d23054c15b9c84290d4c205))


## v2.6.11 (2026-12-02)

### Bug Fixes

- **open**: Caller-credential readiness and lifecycle-safe cleanup
  ([`bd73f6e`](https://github.com/butler54/sandboxctl/commit/bd73f6ed3e054f2556b29ef450dad45e56eedfaa))

- **recover**: Require verified container identity before podman actions
  ([`aff1ab3`](https://github.com/butler54/sandboxctl/commit/aff1ab3fe46af2fdc3cb7fd80f8adfdaba598709))

- **redaction**: Redact structured secrets recursively
  ([`8f3249a`](https://github.com/butler54/sandboxctl/commit/8f3249a2d22573c406532c53c4bb28fae62b8855))


## v2.6.10 (2026-12-02)

### Bug Fixes

- **gateway**: Fail closed on corrupt association stores
  ([`d0bb0c0`](https://github.com/butler54/sandboxctl/commit/d0bb0c059eaa83f04b9d74b801c32ef0ecce0acd))


## v2.6.9 (2026-12-02)

### Bug Fixes

- **mcp**: Preserve urls, redact fully, isolate runs, and read sandbox state
  ([`76854ed`](https://github.com/butler54/sandboxctl/commit/76854ed6024499547e1556806f78abc299227961))


## v2.6.8 (2026-12-02)

### Bug Fixes

- **recover**: Fail closed on wedge ambiguity and gateway errors
  ([`694e023`](https://github.com/butler54/sandboxctl/commit/694e0236850495e298a40d863aa84f6fc06bfa38))


## v2.6.7 (2026-12-02)

### Bug Fixes

- **create**: Decode json before filtering mlflow plugin entries
  ([`4eb118e`](https://github.com/butler54/sandboxctl/commit/4eb118eb4314eac1a98551a80fe86b967b73fa6a))


## v2.6.6 (2026-12-02)

### Bug Fixes

- **doctor**: Complete credential scope reconciliation and ownership
  ([`da2039f`](https://github.com/butler54/sandboxctl/commit/da2039f220602b2326be827350fcf67e56065dd1))

- **open**: Require usable server auth and clean up on every path
  ([`6fdd627`](https://github.com/butler54/sandboxctl/commit/6fdd627a26df91a07500c21e9cd19457faa4c7e6))


## v2.6.5 (2026-12-02)

### Bug Fixes

- **ssh**: Match managed aliases exactly and support Host= syntax
  ([`c92592a`](https://github.com/butler54/sandboxctl/commit/c92592a79be20099fe11f355b57a45ffa2c0d465))

### Documentation

- **examples**: Fix observability profile to load under the current schema
  ([`a2004c5`](https://github.com/butler54/sandboxctl/commit/a2004c59ec739c50db842ec248006efa5c7e4eac))


## v2.6.4 (2026-12-02)

### Bug Fixes

- **create**: Harden jsonc rewrite, model precedence, and mlflow staging
  ([`a06d53a`](https://github.com/butler54/sandboxctl/commit/a06d53a8f241803b213000fb618049c84e237023))

- **mcp**: Harden oauth url handling, redaction, gateway routing, and status detection
  ([`ec76f49`](https://github.com/butler54/sandboxctl/commit/ec76f496e643dfb2980376808f0a7e57edd5c13a))


## v2.6.3 (2026-12-02)

### Bug Fixes

- **policy**: Validate before mutating and fail closed on policy reads
  ([`4837f33`](https://github.com/butler54/sandboxctl/commit/4837f33bef563dd7dbab70313c1225cdd58b30eb))

- **ssh**: Resync before failing and replace stale managed ssh config
  ([`984b810`](https://github.com/butler54/sandboxctl/commit/984b8108b0d5961ed93e0bbb8c4df7a9646d3cb9))


## v2.6.2 (2026-12-02)

### Bug Fixes

- **doctor**: Refuse unknown-profile injection and reconcile revoked credentials
  ([`f4a95e2`](https://github.com/butler54/sandboxctl/commit/f4a95e26692b9f4bf341c7cc08c1b9fc9a081f21))

- **open**: Authenticate server readiness probes and redact failures
  ([`6253963`](https://github.com/butler54/sandboxctl/commit/6253963b40f4c8783baa86a3463abca589734a27))

- **recover**: Route Starting wedges into recovery and clarify unknown-sandbox errors
  ([`363d514`](https://github.com/butler54/sandboxctl/commit/363d5141b2f9fa1d507b1ab08e2454d986008597))


## v2.6.1 (2026-12-02)

### Bug Fixes

- **config**: Make credential scoping consistent at create time
  ([`dd8c1c3`](https://github.com/butler54/sandboxctl/commit/dd8c1c350178eaa814411033039082e1a2f987d6))


## v2.6.0 (2026-12-02)

### Features

- **doctor**: Surface remote MCP auth status
  ([`63acb04`](https://github.com/butler54/sandboxctl/commit/63acb044a87ffc45aeae7bb85f05b0be44d0dd5a))


## v2.5.0 (2026-12-02)

### Features

- **config**: Scope credential injection to profile-enabled providers
  ([`1635d37`](https://github.com/butler54/sandboxctl/commit/1635d37fc139b987291941c4f0f7e077db5c8312))

- **mcp**: Add mcp-auth orchestration for remote OAuth servers
  ([`92c8de3`](https://github.com/butler54/sandboxctl/commit/92c8de3e372512d50804be95aca987bc5e013a6b))


## v2.4.0 (2026-12-02)

### Bug Fixes

- **recover**: Unwedge Starting sandboxes and clarify unknown-sandbox errors
  ([`68401a2`](https://github.com/butler54/sandboxctl/commit/68401a2efb9a4d2e7e86b56f25bec771697fcc89))

### Features

- **config**: Retire opencode model override fields
  ([`ef1e2c9`](https://github.com/butler54/sandboxctl/commit/ef1e2c99784e35faa2c1674cd586c7a3bbea88f7))


## v2.3.0 (2026-12-02)

### Features

- **config**: Make host opencode config the single source for provider models
  ([`b1cec82`](https://github.com/butler54/sandboxctl/commit/b1cec824eac10b38144f176da82d836fb9a17dce))


## v2.2.0 (2026-12-02)

### Features

- **open**: Harden --opencode-server readiness and tunnel
  ([`5294087`](https://github.com/butler54/sandboxctl/commit/5294087b7fe6a9af1a8fe869c2381d34d2d99896))


## v2.1.2 (2026-12-02)

### Bug Fixes

- **ssh**: Harden inbound alias resolution and doctor
  ([`3568630`](https://github.com/butler54/sandboxctl/commit/35686308872f0b0c2d509e9fb49dc26a88109d81))


## v2.1.1 (2026-12-02)

### Bug Fixes

- **policy**: Reject hand-authored rules overlapping composed provider rules
  ([`4791662`](https://github.com/butler54/sandboxctl/commit/4791662e345380f88e8df1bcb9f194d11c2d104f))


## v2.1.0 (2026-12-02)

### Features

- **mlflow**: Pivot to opencode-only plugin-free tracking
  ([`cf99546`](https://github.com/butler54/sandboxctl/commit/cf995463d4919df5e997ae69a6980b2c34b0eea2))


## v2.0.0 (2026-12-02)

### Features

- **config**: Remove the built-in matilda provider shorthand
  ([`506f037`](https://github.com/butler54/sandboxctl/commit/506f03709feee87e01fd5aaadbc76098f01752bd))

- **ssh**: Deprecate generated [ssh] profile blocks
  ([`e1c5fae`](https://github.com/butler54/sandboxctl/commit/e1c5fae0220783867946dc743eb990d4cb6a2932))


## v1.37.0 (2026-12-02)

### Continuous Integration

- **release**: Skip stale release runs when main has advanced
  ([`389f128`](https://github.com/butler54/sandboxctl/commit/389f1280badbba0ecaa8f72ef6bab600d3940b8a))

### Features

- **cli**: Deprecate the Claude Code launch path
  ([`602cae4`](https://github.com/butler54/sandboxctl/commit/602cae4a328927d089cc403c83922519b6644777))


## v1.36.0 (2026-12-01)

### Bug Fixes

- **open**: Agent-aware --code and pi state backup
  ([`dc913d2`](https://github.com/butler54/sandboxctl/commit/dc913d289bc7ec2af41446c5f1fd90ad6693a9bd))

### Features

- **doctor**: Validate pi host config readiness
  ([`af8299d`](https://github.com/butler54/sandboxctl/commit/af8299d2d7def8620c53d35303f6eba2eb7b5522))


## v1.35.0 (2026-12-01)

### Features

- **config**: Validate and document per-model context windows
  ([`b80449f`](https://github.com/butler54/sandboxctl/commit/b80449fbe407acac65b7447de075d671d89d35cd))

### Testing

- **provider**: Pin enforcement precedence for silent policies
  ([`4c5331c`](https://github.com/butler54/sandboxctl/commit/4c5331c54d8fad7c09e0e3ecc895cea74deb57f2))


## v1.34.7 (2026-12-01)

### Bug Fixes

- **doctor**: Association-aware guidance, coverage, and changelog cleanup
  ([`4593415`](https://github.com/butler54/sandboxctl/commit/4593415e6803606774e5e789641a7f0af109020e))


## v1.34.6 (2026-12-01)

### Bug Fixes

- **create**: Harden opencode injectors (printf escaping, failure propagation, auth read safety)
  ([`a940cd8`](https://github.com/butler54/sandboxctl/commit/a940cd8b75164c89a975bda40d7196857ab86598))

### Chores

- Bump the github-actions group with 4 updates
  ([#250](https://github.com/butler54/sandboxctl/pull/250),
  [`d060744`](https://github.com/butler54/sandboxctl/commit/d060744f42e3ff95070b6b5a904fc01331a4e372))


## v1.34.5 (2026-11-30)

### Bug Fixes

- **provider**: Merge carried endpoint settings per key
  ([#255](https://github.com/butler54/sandboxctl/pull/255),
  [`5cf0458`](https://github.com/butler54/sandboxctl/commit/5cf045831d89e0f3e9a6c0a84b9cbff8094c6216))


## v1.34.4 (2026-11-30)

### Bug Fixes

- **pi**: Stop echoing literal api keys in staging errors
  ([#254](https://github.com/butler54/sandboxctl/pull/254),
  [`f120cc2`](https://github.com/butler54/sandboxctl/commit/f120cc267d85a4f9d7bbbd948db7c790cfdd3a03))


## v1.34.3 (2026-11-30)

### Bug Fixes

- **create**: Merge opencode auth.json instead of overwriting it
  ([#253](https://github.com/butler54/sandboxctl/pull/253),
  [`c20ce2a`](https://github.com/butler54/sandboxctl/commit/c20ce2a62af280811739f6247c1bbe1afdabb69d))


## v1.34.2 (2026-11-30)

### Bug Fixes

- **create**: Decode opencode config at source to stop quote breakage
  ([#252](https://github.com/butler54/sandboxctl/pull/252),
  [`a8bdd92`](https://github.com/butler54/sandboxctl/commit/a8bdd92819b6a60246b46f6a83eac2a0f914bea0))


## v1.34.1 (2026-11-30)

### Bug Fixes

- **doctor**: Resolve profile associations when re-injecting opencode config
  ([#251](https://github.com/butler54/sandboxctl/pull/251),
  [`7b3190d`](https://github.com/butler54/sandboxctl/commit/7b3190d018f70039cd6a98c0a7390cc5c7349580))

### Chores

- Bump astral-sh/setup-uv from 10.3.0 to 10.4.0
  ([#245](https://github.com/butler54/sandboxctl/pull/245),
  [`83f4397`](https://github.com/butler54/sandboxctl/commit/83f4397ef019d780ab1f97346203060697f8361b))

- Bump step-security/harden-runner from 2.22.2 to 2.23.0
  ([#246](https://github.com/butler54/sandboxctl/pull/246),
  [`6a34e14`](https://github.com/butler54/sandboxctl/commit/6a34e14b2286ddb9ac9758ee055110778b3290c8))

- **ci**: Run dependabot daily with grouped updates
  ([#249](https://github.com/butler54/sandboxctl/pull/249),
  [`67ce31f`](https://github.com/butler54/sandboxctl/commit/67ce31ff88cabc3534f42c4862b8d394609fdf1e))


## v1.34.0 (2026-11-30)

### Bug Fixes

- **config**: Stop nested config sections reading bare env vars
  ([#248](https://github.com/butler54/sandboxctl/pull/248),
  [`50386ac`](https://github.com/butler54/sandboxctl/commit/50386ac9beb75095e3a9a29d787691ed81e0224d))

- **create**: Pi staging validation, image-settings merge, agent-agnostic MCP
  ([#248](https://github.com/butler54/sandboxctl/pull/248),
  [`50386ac`](https://github.com/butler54/sandboxctl/commit/50386ac9beb75095e3a9a29d787691ed81e0224d))

- **doctor**: Probe sandbox filesystem for the agent before re-push
  ([#248](https://github.com/butler54/sandboxctl/pull/248),
  [`50386ac`](https://github.com/butler54/sandboxctl/commit/50386ac9beb75095e3a9a29d787691ed81e0224d))

- **open**: Agent-aware default mode and dependable PI_OFFLINE launches
  ([#248](https://github.com/butler54/sandboxctl/pull/248),
  [`50386ac`](https://github.com/butler54/sandboxctl/commit/50386ac9beb75095e3a9a29d787691ed81e0224d))

- **pi**: Association-aware open defaults and pi hardening
  ([#248](https://github.com/butler54/sandboxctl/pull/248),
  [`50386ac`](https://github.com/butler54/sandboxctl/commit/50386ac9beb75095e3a9a29d787691ed81e0224d))

- **pi**: Isolate literal-apiKey warning from secret-bearing entries
  ([#248](https://github.com/butler54/sandboxctl/pull/248),
  [`50386ac`](https://github.com/butler54/sandboxctl/commit/50386ac9beb75095e3a9a29d787691ed81e0224d))

- **pi**: Keep api_key_env out of the literal-apiKey warning
  ([#248](https://github.com/butler54/sandboxctl/pull/248),
  [`50386ac`](https://github.com/butler54/sandboxctl/commit/50386ac9beb75095e3a9a29d787691ed81e0224d))

- **pi**: Warn on literal apiKey in staged non-enmaas providers
  ([#248](https://github.com/butler54/sandboxctl/pull/248),
  [`50386ac`](https://github.com/butler54/sandboxctl/commit/50386ac9beb75095e3a9a29d787691ed81e0224d))

- **policy**: Cover /usr/bin/pi launcher and narrow npm egress allowlist
  ([#248](https://github.com/butler54/sandboxctl/pull/248),
  [`50386ac`](https://github.com/butler54/sandboxctl/commit/50386ac9beb75095e3a9a29d787691ed81e0224d))

### Documentation

- Agent defaults, image-settings merge, and egress residual risk
  ([#248](https://github.com/butler54/sandboxctl/pull/248),
  [`50386ac`](https://github.com/butler54/sandboxctl/commit/50386ac9beb75095e3a9a29d787691ed81e0224d))

- Pi coding agent as profile agent alternative
  ([#248](https://github.com/butler54/sandboxctl/pull/248),
  [`50386ac`](https://github.com/butler54/sandboxctl/commit/50386ac9beb75095e3a9a29d787691ed81e0224d))

### Features

- Pi coding agent as alternative to opencode via agent profile parameter
  ([#248](https://github.com/butler54/sandboxctl/pull/248),
  [`50386ac`](https://github.com/butler54/sandboxctl/commit/50386ac9beb75095e3a9a29d787691ed81e0224d))

- **create**: Pi agent config staging and opencode injection gating
  ([#248](https://github.com/butler54/sandboxctl/pull/248),
  [`50386ac`](https://github.com/butler54/sandboxctl/commit/50386ac9beb75095e3a9a29d787691ed81e0224d))

- **open**: Pi launch mode and --pi-only flag
  ([#248](https://github.com/butler54/sandboxctl/pull/248),
  [`50386ac`](https://github.com/butler54/sandboxctl/commit/50386ac9beb75095e3a9a29d787691ed81e0224d))

- **policy**: Pi binary allowlist expansion
  ([#248](https://github.com/butler54/sandboxctl/pull/248),
  [`50386ac`](https://github.com/butler54/sandboxctl/commit/50386ac9beb75095e3a9a29d787691ed81e0224d))

- **profile**: Agent parameter selecting the sandbox coding agent
  ([#248](https://github.com/butler54/sandboxctl/pull/248),
  [`50386ac`](https://github.com/butler54/sandboxctl/commit/50386ac9beb75095e3a9a29d787691ed81e0224d))

### Testing

- Pi agent coverage ([#248](https://github.com/butler54/sandboxctl/pull/248),
  [`50386ac`](https://github.com/butler54/sandboxctl/commit/50386ac9beb75095e3a9a29d787691ed81e0224d))

- **pi**: Assert --pi-only on ANSI-stripped help output
  ([#248](https://github.com/butler54/sandboxctl/pull/248),
  [`50386ac`](https://github.com/butler54/sandboxctl/commit/50386ac9beb75095e3a9a29d787691ed81e0224d))


## v1.33.0 (2026-11-30)

### Bug Fixes

- **create**: Close brace group in config upsert; fail loud on injection errors
  ([#241](https://github.com/butler54/sandboxctl/pull/241),
  [`ab1bf94`](https://github.com/butler54/sandboxctl/commit/ab1bf947c02d695392b5b488b3326544fb3f2df5))

- **create**: Preserve synced provider endpoint keys when policy is silent
  ([#241](https://github.com/butler54/sandboxctl/pull/241),
  [`ab1bf94`](https://github.com/butler54/sandboxctl/commit/ab1bf947c02d695392b5b488b3326544fb3f2df5))

- **doctor**: Log profile load failures during config re-injection
  ([#241](https://github.com/butler54/sandboxctl/pull/241),
  [`ab1bf94`](https://github.com/butler54/sandboxctl/commit/ab1bf947c02d695392b5b488b3326544fb3f2df5))

- **profile**: Validate raw [opencode.config] fragment early
  ([#241](https://github.com/butler54/sandboxctl/pull/241),
  [`ab1bf94`](https://github.com/butler54/sandboxctl/commit/ab1bf947c02d695392b5b488b3326544fb3f2df5))

### Documentation

- **profile**: Document raw config precedence and auth.json injection
  ([#241](https://github.com/butler54/sandboxctl/pull/241),
  [`ab1bf94`](https://github.com/butler54/sandboxctl/commit/ab1bf947c02d695392b5b488b3326544fb3f2df5))

### Features

- **create**: Propagate opencode config to running sandboxes + model context limits
  ([#241](https://github.com/butler54/sandboxctl/pull/241),
  [`ab1bf94`](https://github.com/butler54/sandboxctl/commit/ab1bf947c02d695392b5b488b3326544fb3f2df5))

- **profile**: Raw opencode config fragments via [opencode.config]
  ([#241](https://github.com/butler54/sandboxctl/pull/241),
  [`ab1bf94`](https://github.com/butler54/sandboxctl/commit/ab1bf947c02d695392b5b488b3326544fb3f2df5))

### Testing

- **profile**: Prove [opencode.config] overrides generated provider block
  ([#241](https://github.com/butler54/sandboxctl/pull/241),
  [`ab1bf94`](https://github.com/butler54/sandboxctl/commit/ab1bf947c02d695392b5b488b3326544fb3f2df5))


## v1.32.4 (2026-11-30)

### Bug Fixes

- **create**: Upsert GitLab token export on create
  ([#238](https://github.com/butler54/sandboxctl/pull/238),
  [`e862bca`](https://github.com/butler54/sandboxctl/commit/e862bcab77233e86cbec5942e6ef8fd01914a725))

- **credentials**: Decode sandbox rc secrets at source
  ([#238](https://github.com/butler54/sandboxctl/pull/238),
  [`e862bca`](https://github.com/butler54/sandboxctl/commit/e862bcab77233e86cbec5942e6ef8fd01914a725))

- **credentials**: Upsert sandbox env secrets so rotated keys propagate
  ([#238](https://github.com/butler54/sandboxctl/pull/238),
  [`e862bca`](https://github.com/butler54/sandboxctl/commit/e862bcab77233e86cbec5942e6ef8fd01914a725))

### Chores

- Bump actions/create-github-app-token from 3.3.0 to 3.4.0
  ([#244](https://github.com/butler54/sandboxctl/pull/244),
  [`31ce596`](https://github.com/butler54/sandboxctl/commit/31ce59609cb797e67d30f94d062da129cb620729))

- Bump actions/setup-python from 7.0.0 to 7.1.0
  ([#228](https://github.com/butler54/sandboxctl/pull/228),
  [`6db1450`](https://github.com/butler54/sandboxctl/commit/6db14503d3a04f8a3c6e97931d6231a4b2be5071))

- Bump the codeql-action group across 1 directory with 3 updates
  ([#227](https://github.com/butler54/sandboxctl/pull/227),
  [`8fc6b45`](https://github.com/butler54/sandboxctl/commit/8fc6b45726194832a1141a79d08e61fedbd836d4))

### Testing

- Add Python 3.14 to the hatch test matrix
  ([`ee956d8`](https://github.com/butler54/sandboxctl/commit/ee956d858b228c06cefbc94f1b9e944e00808eb2))


## v1.32.3 (2026-11-08)

### Bug Fixes

- **recover**: Gateway-mediated sandbox recovery for OpenShell >= 0.1.7
  ([`348e2f5`](https://github.com/butler54/sandboxctl/commit/348e2f5d84287973c5791aa5ebaddfd11a4230de))


## v1.32.2 (2026-11-04)

### Bug Fixes

- **health**: Detect the OpenShell >= 0.1.7 gateway LaunchAgent
  ([#233](https://github.com/butler54/sandboxctl/pull/233),
  [`cff4d93`](https://github.com/butler54/sandboxctl/commit/cff4d937131e5cee77200cd5ef1795e48134afad))


## v1.32.1 (2026-11-04)

### Bug Fixes

- **openshell**: Sync tls/allow_uninspected_credentials from profile policy into provider profiles
  ([#232](https://github.com/butler54/sandboxctl/pull/232),
  [`4b4a907`](https://github.com/butler54/sandboxctl/commit/4b4a9073630c2248d8fa525160aedb429ce65dfe))


## v1.32.0 (2026-10-28)

### Features

- **gateways**: Multi-gateway support — per-sandbox gateway routing
  ([#226](https://github.com/butler54/sandboxctl/pull/226),
  [`79ebbce`](https://github.com/butler54/sandboxctl/commit/79ebbce17ca2f1a0507bbd60e4de9c487a702e0a))


## v1.31.0 (2026-10-28)

### Bug Fixes

- **ci**: Satisfy pre-commit gate; document backend override in config docs
  ([#225](https://github.com/butler54/sandboxctl/pull/225),
  [`13f02f4`](https://github.com/butler54/sandboxctl/commit/13f02f4f179cb3799738d4df1e8cee944ddf03f3))

### Chores

- Bump actions/create-github-app-token from 3.2.0 to 3.3.0
  ([#219](https://github.com/butler54/sandboxctl/pull/219),
  [`7413f95`](https://github.com/butler54/sandboxctl/commit/7413f957515a24957cd9a42ff7a3be4555cc0b19))

- Bump pypa/gh-action-pypi-publish from 1.14.2 to 1.14.3
  ([#221](https://github.com/butler54/sandboxctl/pull/221),
  [`eb5919f`](https://github.com/butler54/sandboxctl/commit/eb5919f5e110c772770cad1a0d565ac8cc43e394))

- Bump step-security/harden-runner from 2.22.1 to 2.22.2
  ([#222](https://github.com/butler54/sandboxctl/pull/222),
  [`279c3f9`](https://github.com/butler54/sandboxctl/commit/279c3f9f8965f4b35abbbdb74d22660cde7fe267))

- Bump the codeql-action group with 3 updates
  ([#220](https://github.com/butler54/sandboxctl/pull/220),
  [`47aa57d`](https://github.com/butler54/sandboxctl/commit/47aa57d37ab1da176ae0549d0af7fb06a9279c90))

### Features

- **openshell**: Route non-interactive exec/delete through the openshell SDK
  ([#225](https://github.com/butler54/sandboxctl/pull/225),
  [`13f02f4`](https://github.com/butler54/sandboxctl/commit/13f02f4f179cb3799738d4df1e8cee944ddf03f3))

- **openshell**: Route non-interactive exec/delete through the openshell SDK (Phase 1)
  ([#225](https://github.com/butler54/sandboxctl/pull/225),
  [`13f02f4`](https://github.com/butler54/sandboxctl/commit/13f02f4f179cb3799738d4df1e8cee944ddf03f3))


## v1.30.1 (2026-10-27)

### Bug Fixes

- **config**: Allow uppercase characters in custom provider model IDs
  ([`0969763`](https://github.com/butler54/sandboxctl/commit/0969763b802e6bc5fba1460bebd8963e6c28675c))


## v1.30.0 (2026-10-27)

### Features

- **open**: Resume most recent OpenCode session by default, add --new flag
  ([#223](https://github.com/butler54/sandboxctl/pull/223),
  [`6fe9b82`](https://github.com/butler54/sandboxctl/commit/6fe9b82ab73e514c0da35e21c72b65a809bf42a7))


## v1.29.1 (2026-10-14)

### Bug Fixes

- **config**: Allow namespaced model IDs in custom provider declarations
  ([`133a02e`](https://github.com/butler54/sandboxctl/commit/133a02ea21fcf7b2fbff7610f0d4ca3a232c73cd))

### Chores

- Bump astral-sh/setup-uv from 10.2.0 to 10.3.0
  ([#210](https://github.com/butler54/sandboxctl/pull/210),
  [`30e46cb`](https://github.com/butler54/sandboxctl/commit/30e46cb6ef4109e9d7c7c77ced03f86dcd8690e0))

- Bump ossf/scorecard-action from 2.4.4 to 2.5.0
  ([#211](https://github.com/butler54/sandboxctl/pull/211),
  [`37abafc`](https://github.com/butler54/sandboxctl/commit/37abafcac37560226efa43000ffa2dfff8d35e38))

- Bump step-security/harden-runner from 2.22.0 to 2.22.1
  ([#212](https://github.com/butler54/sandboxctl/pull/212),
  [`e74deed`](https://github.com/butler54/sandboxctl/commit/e74deedc4cdb1252941a7a37b8a1c19c338bc810))

- Bump the codeql-action group with 3 updates
  ([#209](https://github.com/butler54/sandboxctl/pull/209),
  [`4f1918e`](https://github.com/butler54/sandboxctl/commit/4f1918ef5bd51e1661b9a5fbc3bcb5851dc3d158))

### Documentation

- Egress troubleshooting guide (policy, binary identity, provider layers)
  ([#217](https://github.com/butler54/sandboxctl/pull/217),
  [`270fa0b`](https://github.com/butler54/sandboxctl/commit/270fa0b7ea47b2a6bade7cc4bab3e723a81f3795))


## v1.29.0 (2026-10-14)

### Features

- **doctor**: Egress deny diagnostics — static policy correlation + bounded observed denies (#206)
  ([#216](https://github.com/butler54/sandboxctl/pull/216),
  [`55f8e47`](https://github.com/butler54/sandboxctl/commit/55f8e47c03a56d509732bd4d0245ca6a528c43b4))


## v1.28.0 (2026-10-14)

### Features

- **policy**: Policy show/sync commands, drift warnings at open, sandbox-profile association (#207)
  ([#215](https://github.com/butler54/sandboxctl/pull/215),
  [`220eda6`](https://github.com/butler54/sandboxctl/commit/220eda6dc634b0f7f535610c87b86fa82f11db66))


## v1.27.0 (2026-10-14)

### Features

- **opencode**: Generic custom OpenAI-compatible providers with fail-closed egress (#178, #205)
  ([#214](https://github.com/butler54/sandboxctl/pull/214),
  [`4294a91`](https://github.com/butler54/sandboxctl/commit/4294a91094ba48ab83ef8409b35ba9e2338fe001))


## v1.26.1 (2026-10-14)

### Bug Fixes

- **policy**: Cover v2 @opencode/cli binary layout with package-root globs (#204)
  ([#213](https://github.com/butler54/sandboxctl/pull/213),
  [`42d14e3`](https://github.com/butler54/sandboxctl/commit/42d14e3940d6cf0b56f7d6b6a8da86a6885b0c8e))

### Chores

- Bump github/codeql-action/upload-sarif from 4.38.1 to 4.38.2
  ([`ab28509`](https://github.com/butler54/sandboxctl/commit/ab28509cf922b6d3a15099cdf7e8a1fee6f37de7))

- Bump step-security/harden-runner from 2.21.1 to 2.22.0
  ([#200](https://github.com/butler54/sandboxctl/pull/200),
  [`d58c39f`](https://github.com/butler54/sandboxctl/commit/d58c39f884259cfdca027bc1a6fe0e445fbfb5a8))

- **ci**: Bump codeql-action to 4.38.2 together and group future bumps
  ([#208](https://github.com/butler54/sandboxctl/pull/208),
  [`d55a854`](https://github.com/butler54/sandboxctl/commit/d55a854ddfdcd42d6652901a5e5077de11eeb357))


## v1.26.0 (2026-10-07)

### Features

- **opencode**: Configure OpenAI model catalogs
  ([`8c4b5e8`](https://github.com/butler54/sandboxctl/commit/8c4b5e862e1c1d1519bcd30ea42b49cf1f4846bb))


## v1.25.15 (2026-10-07)

### Bug Fixes

- **context**: Exclude stale OpenCode state
  ([`2ffd8d0`](https://github.com/butler54/sandboxctl/commit/2ffd8d04167a33454ef440a9a5634d7577c8b37f))


## v1.25.14 (2026-10-07)

### Bug Fixes

- **opencode**: Unblock scoped plugin startup
  ([`80979f3`](https://github.com/butler54/sandboxctl/commit/80979f31cf7d1be1c7c76039ae0addf1ec476cc2))

- **policy**: Discover yamlc profile policies
  ([`c1ced2e`](https://github.com/butler54/sandboxctl/commit/c1ced2e4f109846f064f32d0d61bba9e0addd43d))

### Code Style

- **policy**: Format migration script
  ([`ed81310`](https://github.com/butler54/sandboxctl/commit/ed8131081fb576b0e4a2ab588707f85587bb0b53))


## v1.25.13 (2026-10-06)

### Bug Fixes

- **mlflow**: Verify baked tracing package
  ([`0804f53`](https://github.com/butler54/sandboxctl/commit/0804f535d31858f756450633f207283202cd4d8c))


## v1.25.12 (2026-10-06)

### Bug Fixes

- **policy**: Allow Claude npm plugin installs
  ([`1bf0593`](https://github.com/butler54/sandboxctl/commit/1bf0593a78c716600ba85b32bb95701b5cb98d32))


## v1.25.11 (2026-10-06)

### Bug Fixes

- **policy**: Allow npm CLI registry access
  ([`a45ef6c`](https://github.com/butler54/sandboxctl/commit/a45ef6cdcd48af39763656bbc803582f82b655f7))


## v1.25.10 (2026-10-06)

### Bug Fixes

- **tls**: Include OpenShell supervisor CA ([#190](https://github.com/butler54/sandboxctl/pull/190),
  [`bc2ffa0`](https://github.com/butler54/sandboxctl/commit/bc2ffa02ab1c76280b71816f773049d1529fd264))


## v1.25.9 (2026-10-06)

### Bug Fixes

- **tls**: Preserve system certificate roots
  ([#189](https://github.com/butler54/sandboxctl/pull/189),
  [`415226f`](https://github.com/butler54/sandboxctl/commit/415226f31103968ce7a0590482d30fd5d2a21a97))


## v1.25.8 (2026-10-06)

### Bug Fixes

- **mlflow**: Use HTTPS marketplace source ([#188](https://github.com/butler54/sandboxctl/pull/188),
  [`784a09c`](https://github.com/butler54/sandboxctl/commit/784a09c928faac969f12a5300a22796d8d0d63d1))


## v1.25.7 (2026-10-06)

### Bug Fixes

- **providers**: Match policy endpoint enforcement
  ([#187](https://github.com/butler54/sandboxctl/pull/187),
  [`4e275aa`](https://github.com/butler54/sandboxctl/commit/4e275aaefc9a9983adde3416435fcf51a7fe698d))


## v1.25.6 (2026-10-06)

### Bug Fixes

- **policy**: Normalize direct legacy rules
  ([`8551a78`](https://github.com/butler54/sandboxctl/commit/8551a785a80d97126683f652233c6f37c7a773ac))


## v1.25.5 (2026-10-06)

### Bug Fixes

- **policy**: Allow credentials on legacy L4 endpoints
  ([`50fa99f`](https://github.com/butler54/sandboxctl/commit/50fa99f3476c3243e654e69977e96aaeae90afef))


## v1.25.4 (2026-10-06)

### Bug Fixes

- **policy**: Omit legacy TLS termination
  ([`0e84481`](https://github.com/butler54/sandboxctl/commit/0e84481ac509b2388015d7973b94b40023813cd0))


## v1.25.3 (2026-10-06)

### Bug Fixes

- **providers**: Preserve profile revisions
  ([#183](https://github.com/butler54/sandboxctl/pull/183),
  [`43051f2`](https://github.com/butler54/sandboxctl/commit/43051f244d6d84cda524b46c75e1a02cece4e62d))


## v1.25.2 (2026-10-06)

### Bug Fixes

- **providers**: Recreate GitHub provider on create
  ([#182](https://github.com/butler54/sandboxctl/pull/182),
  [`cf7af24`](https://github.com/butler54/sandboxctl/commit/cf7af24ef27d861e42505dac62c30201ab4b0fd8))


## v1.25.1 (2026-10-06)

### Bug Fixes

- **openshell**: Support 0.1 sandbox creation
  ([#181](https://github.com/butler54/sandboxctl/pull/181),
  [`7ad85af`](https://github.com/butler54/sandboxctl/commit/7ad85afff690f9059f2d859b0f135ce506222d62))

### Chores

- Bump astral-sh/setup-uv from 10.0.1 to 10.2.0
  ([#177](https://github.com/butler54/sandboxctl/pull/177),
  [`7dd8ba3`](https://github.com/butler54/sandboxctl/commit/7dd8ba3116b6baeb10a1b96045a3e2b73933f121))

- Bump github/codeql-action/analyze from 4.37.9 to 4.38.1
  ([#174](https://github.com/butler54/sandboxctl/pull/174),
  [`950a1b2`](https://github.com/butler54/sandboxctl/commit/950a1b2b4babeb2dab8b1ca8acb752b16e40173d))

- Bump github/codeql-action/init from 4.37.9 to 4.38.1
  ([#173](https://github.com/butler54/sandboxctl/pull/173),
  [`faebdfb`](https://github.com/butler54/sandboxctl/commit/faebdfb8549d7fe6940aecee1e3a376e7673e62e))

- Bump github/codeql-action/upload-sarif from 4.37.9 to 4.38.1
  ([#176](https://github.com/butler54/sandboxctl/pull/176),
  [`653f80a`](https://github.com/butler54/sandboxctl/commit/653f80a5164cbaabf7b1c064f6c49dcffdddb004))

- Bump python-semantic-release/python-semantic-release
  ([#175](https://github.com/butler54/sandboxctl/pull/175),
  [`e7b6d5d`](https://github.com/butler54/sandboxctl/commit/e7b6d5dcf81f03238a96a5e66e106e3fadf9e155))


## v1.25.0 (2026-09-12)

### Features

- **doctor**: Add sandbox storage breakdown
  ([#165](https://github.com/butler54/sandboxctl/pull/165),
  [`f098e85`](https://github.com/butler54/sandboxctl/commit/f098e85192324f49d083193f93b218e80ae51f88))


## v1.24.0 (2026-09-12)

### Features

- **doctor**: Report Podman disk pressure ([#164](https://github.com/butler54/sandboxctl/pull/164),
  [`4f0d37b`](https://github.com/butler54/sandboxctl/commit/4f0d37b5f5a21c307cc7b0f93b91ae32b4701d14))


## v1.23.0 (2026-09-12)

### Features

- **create**: Report configured OpenCode models
  ([#162](https://github.com/butler54/sandboxctl/pull/162),
  [`2fe7df7`](https://github.com/butler54/sandboxctl/commit/2fe7df7504a0af8e530f6e5efb8ef5d1d696c4f3))


## v1.22.1 (2026-09-12)

### Bug Fixes

- **health**: Separate gateway service checks
  ([#159](https://github.com/butler54/sandboxctl/pull/159),
  [`bca7d43`](https://github.com/butler54/sandboxctl/commit/bca7d438eaa0ef1ca5ced1e2b6187648ec800000))

- **openshell**: Surface gateway command failures
  ([#159](https://github.com/butler54/sandboxctl/pull/159),
  [`bca7d43`](https://github.com/butler54/sandboxctl/commit/bca7d438eaa0ef1ca5ced1e2b6187648ec800000))


## v1.22.0 (2026-09-12)

### Features

- **opencode**: Stage global command directories
  ([#161](https://github.com/butler54/sandboxctl/pull/161),
  [`b822f80`](https://github.com/butler54/sandboxctl/commit/b822f80e3fba2946b1d9716ddc85f38dced9fdae))


## v1.21.1 (2026-09-05)

### Bug Fixes

- **policy**: Render OpenShell binary objects
  ([#153](https://github.com/butler54/sandboxctl/pull/153),
  [`0da5530`](https://github.com/butler54/sandboxctl/commit/0da5530b1d45dcef0729e80936d128b2f9182aaa))


## v1.21.0 (2026-09-05)

### Features

- **opencode**: Add profile policy overrides
  ([#152](https://github.com/butler54/sandboxctl/pull/152),
  [`b4a7a04`](https://github.com/butler54/sandboxctl/commit/b4a7a048ccfbe61f9a06cd8e8ecdfce073ea8c3b))


## v1.20.0 (2026-09-05)

### Chores

- Bump github/codeql-action/analyze from 4.37.8 to 4.37.9
  ([#147](https://github.com/butler54/sandboxctl/pull/147),
  [`8962b90`](https://github.com/butler54/sandboxctl/commit/8962b901809e820eb25351aa725d97df67187b9c))

- Bump github/codeql-action/init from 4.37.8 to 4.37.9
  ([#145](https://github.com/butler54/sandboxctl/pull/145),
  [`60e232f`](https://github.com/butler54/sandboxctl/commit/60e232fe9d9b1dfb45dbd12c46384ce33bf52500))

- Bump github/codeql-action/upload-sarif from 4.37.8 to 4.37.9
  ([#144](https://github.com/butler54/sandboxctl/pull/144),
  [`d01b003`](https://github.com/butler54/sandboxctl/commit/d01b00383c317b22446c117bd41d16dfaa3b9039))

- Bump python-semantic-release/python-semantic-release
  ([#146](https://github.com/butler54/sandboxctl/pull/146),
  [`60ad509`](https://github.com/butler54/sandboxctl/commit/60ad5092f8ab022e0a28261b192ea6f9bcfcf9bc))

- Bump step-security/harden-runner from 2.21.0 to 2.21.1
  ([#148](https://github.com/butler54/sandboxctl/pull/148),
  [`b7785d4`](https://github.com/butler54/sandboxctl/commit/b7785d415bc1585138c185b446d1396bc8a658a1))

### Features

- **opencode**: Configure providers and detect policy drift
  ([#151](https://github.com/butler54/sandboxctl/pull/151),
  [`ad2be75`](https://github.com/butler54/sandboxctl/commit/ad2be7594b7c2c29b619bb0bbc3a99c7bc02a999))


## v1.19.1 (2026-08-31)

### Bug Fixes

- **mlflow**: Use host.openshell.internal gateway + allowed-hosts so tracing is reachable from
  sandboxes ([#139](https://github.com/butler54/sandboxctl/pull/139),
  [`1b9f55e`](https://github.com/butler54/sandboxctl/commit/1b9f55e81ee9cebe01779a253b7d25db2a7e4ed6))


## v1.19.0 (2026-08-31)

### Bug Fixes

- Retry MLflow health check after container start (#122)
  ([#136](https://github.com/butler54/sandboxctl/pull/136),
  [`baab39f`](https://github.com/butler54/sandboxctl/commit/baab39fe8fc0dd19e27ffc170f618a0550ece2b6))

### Documentation

- Document mlflow, opencode/MCP config, and per-profile scoping (#116)
  ([#137](https://github.com/butler54/sandboxctl/pull/137),
  [`7f95c4c`](https://github.com/butler54/sandboxctl/commit/7f95c4c2d52c939a59bcbd12f436312cde66a062))

### Features

- Register codebase-memory-mcp as an MCP server (#123)
  ([#135](https://github.com/butler54/sandboxctl/pull/135),
  [`f084ace`](https://github.com/butler54/sandboxctl/commit/f084aceeddeae3e97036ef88e349a1fb497295f3))


## v1.18.0 (2026-08-31)

### Features

- Generate selectable opencode OpenAI providers (zero-config switching)
  ([#134](https://github.com/butler54/sandboxctl/pull/134),
  [`778ee67`](https://github.com/butler54/sandboxctl/commit/778ee6797569fa8529fd69181d0ad23e46dd41ad))

- Opencode YOLO mode and OpenAI key staging (#128, #129)
  ([#134](https://github.com/butler54/sandboxctl/pull/134),
  [`778ee67`](https://github.com/butler54/sandboxctl/commit/778ee6797569fa8529fd69181d0ad23e46dd41ad))


## v1.17.0 (2026-08-31)

### Features

- Stage opencode custom agents into sandboxes (#124)
  ([#133](https://github.com/butler54/sandboxctl/pull/133),
  [`7dccb56`](https://github.com/butler54/sandboxctl/commit/7dccb566a328bcf86ff1791c23dc747bc900577d))


## v1.16.0 (2026-08-31)

### Features

- Per-profile skill and agent selection (#118, #119)
  ([#132](https://github.com/butler54/sandboxctl/pull/132),
  [`80e90fe`](https://github.com/butler54/sandboxctl/commit/80e90fe8e781f5d062e61a266a66ce33816b1288))


## v1.15.2 (2026-08-31)

### Bug Fixes

- Quiet vertex-claude provider create-time errors (#120, #121)
  ([#131](https://github.com/butler54/sandboxctl/pull/131),
  [`bb07444`](https://github.com/butler54/sandboxctl/commit/bb074443467c8065121f29ba4025853e433bc4eb))

### Chores

- Bump github/codeql-action/analyze from 4.37.7 to 4.37.8
  ([#125](https://github.com/butler54/sandboxctl/pull/125),
  [`139cc49`](https://github.com/butler54/sandboxctl/commit/139cc491e730b27916d3b646efc1dfae561e9a97))

- Bump github/codeql-action/init from 4.37.7 to 4.37.8
  ([#127](https://github.com/butler54/sandboxctl/pull/127),
  [`4198f30`](https://github.com/butler54/sandboxctl/commit/4198f300713ad47de63c8b39ee54224bcc0c5e0e))

- Bump github/codeql-action/upload-sarif from 4.37.7 to 4.37.8
  ([#126](https://github.com/butler54/sandboxctl/pull/126),
  [`1544033`](https://github.com/butler54/sandboxctl/commit/15440338c5013e98a54e4b9db1283d134d9b0b74))


## v1.15.1 (2026-08-22)

### Bug Fixes

- Opencode Vertex auth via env vars, multi-filename config lookup (#115)
  ([#117](https://github.com/butler54/sandboxctl/pull/117),
  [`8611992`](https://github.com/butler54/sandboxctl/commit/8611992502809943de7f931fce04ceb04a00ca64))


## v1.15.0 (2026-08-22)

### Chores

- Bump astral-sh/setup-uv from 9.0.0 to 10.0.1
  ([#110](https://github.com/butler54/sandboxctl/pull/110),
  [`999f0b6`](https://github.com/butler54/sandboxctl/commit/999f0b68e37ac6f94627bd1ee0a05c34d25c6387))

- Bump github/codeql-action/analyze from 4.37.6 to 4.37.7
  ([#106](https://github.com/butler54/sandboxctl/pull/106),
  [`69b5526`](https://github.com/butler54/sandboxctl/commit/69b55260189828d904f02abddf7678d19d1eeb1f))

- Bump github/codeql-action/init from 4.37.6 to 4.37.7
  ([#109](https://github.com/butler54/sandboxctl/pull/109),
  [`635dbf2`](https://github.com/butler54/sandboxctl/commit/635dbf215e7e3ddd1f2a51bf3b67434509021aa9))

- Bump github/codeql-action/upload-sarif from 4.37.3 to 4.37.7
  ([#107](https://github.com/butler54/sandboxctl/pull/107),
  [`be5f447`](https://github.com/butler54/sandboxctl/commit/be5f44731b6d7950eed1dc8016e40d5c75eecdd6))

- Bump step-security/harden-runner from 2.20.1 to 2.21.0
  ([#108](https://github.com/butler54/sandboxctl/pull/108),
  [`68768bd`](https://github.com/butler54/sandboxctl/commit/68768bd15606e33c41f9ad727d312b119e008883))

### Code Style

- Fix ruff lint and format violations ([#114](https://github.com/butler54/sandboxctl/pull/114),
  [`df3e46c`](https://github.com/butler54/sandboxctl/commit/df3e46ce31b9baaa4db2072eacad7a4cacbda82b))

### Features

- Opencode as default agent, GSD opt-in, context restore hardening
  ([#114](https://github.com/butler54/sandboxctl/pull/114),
  [`df3e46c`](https://github.com/butler54/sandboxctl/commit/df3e46ce31b9baaa4db2072eacad7a4cacbda82b))


## v1.14.2 (2026-08-14)

### Bug Fixes

- Provider YAML id field and plugin install CA env
  ([#104](https://github.com/butler54/sandboxctl/pull/104),
  [`81d7d76`](https://github.com/butler54/sandboxctl/commit/81d7d762fc85ebf723ef83672623e868b611c105))

- **mlflow**: Start stopped container via podman start, not podman run
  ([#104](https://github.com/butler54/sandboxctl/pull/104),
  [`81d7d76`](https://github.com/butler54/sandboxctl/commit/81d7d762fc85ebf723ef83672623e868b611c105))


## v1.14.1 (2026-08-13)

### Bug Fixes

- Provider YAML id field and plugin install CA env
  ([#103](https://github.com/butler54/sandboxctl/pull/103),
  [`ba42d0d`](https://github.com/butler54/sandboxctl/commit/ba42d0d74b26cf27864f31e6af0c49712a6fb6eb))


## v1.14.0 (2026-08-12)

### Chores

- Bump github/codeql-action from 4.37.3 to 4.37.6
  ([#102](https://github.com/butler54/sandboxctl/pull/102),
  [`13b9d3b`](https://github.com/butler54/sandboxctl/commit/13b9d3beaea5da457ce1dbd95297c1f422f308e5))

### Code Style

- Fix ruff-format line length in MLflow plugin error raise
  ([#101](https://github.com/butler54/sandboxctl/pull/101),
  [`84565df`](https://github.com/butler54/sandboxctl/commit/84565dfcee4b9cfff713c41e3638cb842a8d9f9f))

### Features

- **22**: Wire MLflow Claude Code tracing plugin install and env var injection (TRACE-01/02/03)
  ([#101](https://github.com/butler54/sandboxctl/pull/101),
  [`84565df`](https://github.com/butler54/sandboxctl/commit/84565dfcee4b9cfff713c41e3638cb842a8d9f9f))

- **22**: Wire MLflow Claude Code tracing plugin install and env vars
  ([#101](https://github.com/butler54/sandboxctl/pull/101),
  [`84565df`](https://github.com/butler54/sandboxctl/commit/84565dfcee4b9cfff713c41e3638cb842a8d9f9f))


## v1.13.7 (2026-08-12)

### Bug Fixes

- **open**: Restore claude --continue session resume
  ([#99](https://github.com/butler54/sandboxctl/pull/99),
  [`fa896df`](https://github.com/butler54/sandboxctl/commit/fa896df3315b75a688c95dc23031077c9d617964))

### Chores

- Bump pypa/gh-action-pypi-publish from 1.14.1 to 1.14.2
  ([#87](https://github.com/butler54/sandboxctl/pull/87),
  [`7da6886`](https://github.com/butler54/sandboxctl/commit/7da6886a1d1f9293167c3d7713930f40095e86e3))

- Bump sigstore/gh-action-sigstore-python from 3.4.0 to 3.5.0
  ([#89](https://github.com/butler54/sandboxctl/pull/89),
  [`7c890cb`](https://github.com/butler54/sandboxctl/commit/7c890cbc89fd9e7fb63b87db776e7fb92b96573d))

- Bump step-security/harden-runner from 2.20.0 to 2.20.1
  ([#88](https://github.com/butler54/sandboxctl/pull/88),
  [`9265a3e`](https://github.com/butler54/sandboxctl/commit/9265a3e7062c9a7dba6f490ed90e9e754ed981ba))


## v1.13.6 (2026-08-12)

### Bug Fixes

- Use valid google-vertex-ai provider type for Vertex project ID
  ([#100](https://github.com/butler54/sandboxctl/pull/100),
  [`4878533`](https://github.com/butler54/sandboxctl/commit/4878533599781b48dab2c89166e26e531957eecc))


## v1.13.5 (2026-08-11)

### Bug Fixes

- **open**: Restore inline Claude launch in current terminal session
  ([#98](https://github.com/butler54/sandboxctl/pull/98),
  [`5916a9b`](https://github.com/butler54/sandboxctl/commit/5916a9b3e39889860891c9187f0d36390e1e8ec7))


## v1.13.4 (2026-08-11)

### Bug Fixes

- **config**: Improve iTerm2 detection via ITERM_SESSION_ID and mdfind
  ([#97](https://github.com/butler54/sandboxctl/pull/97),
  [`bba8efc`](https://github.com/butler54/sandboxctl/commit/bba8efc222e0eb1640a68759880de00485221885))

- **config**: Infer current terminal from env vars before checking installed apps
  ([#97](https://github.com/butler54/sandboxctl/pull/97),
  [`bba8efc`](https://github.com/butler54/sandboxctl/commit/bba8efc222e0eb1640a68759880de00485221885))

- **config**: Infer current terminal from env vars, not installed apps
  ([#97](https://github.com/butler54/sandboxctl/pull/97),
  [`bba8efc`](https://github.com/butler54/sandboxctl/commit/bba8efc222e0eb1640a68759880de00485221885))


## v1.13.3 (2026-08-11)

### Bug Fixes

- **open**: Detect Apple Events -1743 auth error and show permission fix instructions
  ([#96](https://github.com/butler54/sandboxctl/pull/96),
  [`6d86044`](https://github.com/butler54/sandboxctl/commit/6d86044f3dcfea8212a149aefbafeead6dbdc8b1))


## v1.13.2 (2026-08-10)

### Bug Fixes

- **health**: Resolve container/SSH names across OpenShell naming schemes
  ([#95](https://github.com/butler54/sandboxctl/pull/95),
  [`871dbd8`](https://github.com/butler54/sandboxctl/commit/871dbd8b66e24ca2bcca9b907e3ad47f30cbd165))

- **open**: Resolve container/SSH naming and VS Code launch alias
  ([#95](https://github.com/butler54/sandboxctl/pull/95),
  [`871dbd8`](https://github.com/butler54/sandboxctl/commit/871dbd8b66e24ca2bcca9b907e3ad47f30cbd165))

- **open**: Resolve live SSH alias for VS Code launch and extension install
  ([#95](https://github.com/butler54/sandboxctl/pull/95),
  [`871dbd8`](https://github.com/butler54/sandboxctl/commit/871dbd8b66e24ca2bcca9b907e3ad47f30cbd165))


## v1.13.1 (2026-08-10)

### Bug Fixes

- Address issues #80 #81 #82 #91 #92 ([#94](https://github.com/butler54/sandboxctl/pull/94),
  [`3d6546f`](https://github.com/butler54/sandboxctl/commit/3d6546f661246cfe79558e30c76e995d121bdb8b))


## v1.13.0 (2026-08-10)

### Bug Fixes

- **21**: Fix all remaining ruff lint and format violations
  ([#93](https://github.com/butler54/sandboxctl/pull/93),
  [`1c0498e`](https://github.com/butler54/sandboxctl/commit/1c0498e001f2c01d550912d932a02bc6b987f8e9))

- **21-02**: Add noqa suppressions for S104 and S310 in mlflow_cmd.py
  ([#93](https://github.com/butler54/sandboxctl/pull/93),
  [`1c0498e`](https://github.com/butler54/sandboxctl/commit/1c0498e001f2c01d550912d932a02bc6b987f8e9))

- **21-02**: Anchor URL assertion to 'Tracking URI:' prefix to fix CodeQL S104
  ([#93](https://github.com/butler54/sandboxctl/pull/93),
  [`1c0498e`](https://github.com/butler54/sandboxctl/commit/1c0498e001f2c01d550912d932a02bc6b987f8e9))

- **21-02**: Fix ruff B007, B904, ANN001, S104 in mlflow_cmd and test
  ([#93](https://github.com/butler54/sandboxctl/pull/93),
  [`1c0498e`](https://github.com/butler54/sandboxctl/commit/1c0498e001f2c01d550912d932a02bc6b987f8e9))

- **21-02**: Move mlflow_app import to top of cli.py to fix ruff E402
  ([#93](https://github.com/butler54/sandboxctl/pull/93),
  [`1c0498e`](https://github.com/butler54/sandboxctl/commit/1c0498e001f2c01d550912d932a02bc6b987f8e9))

- **21-03**: Add mlflow=False to gitlab profile tests to avoid health-check errors
  ([#93](https://github.com/butler54/sandboxctl/pull/93),
  [`1c0498e`](https://github.com/butler54/sandboxctl/commit/1c0498e001f2c01d550912d932a02bc6b987f8e9))

### Features

- **21**: MLflow observability — container lifecycle, CLI, and sandbox integration
  ([#93](https://github.com/butler54/sandboxctl/pull/93),
  [`1c0498e`](https://github.com/butler54/sandboxctl/commit/1c0498e001f2c01d550912d932a02bc6b987f8e9))

- **21-02**: Implement status, directory size, external mode
  ([#93](https://github.com/butler54/sandboxctl/pull/93),
  [`1c0498e`](https://github.com/butler54/sandboxctl/commit/1c0498e001f2c01d550912d932a02bc6b987f8e9))

- **21-02**: Implement stop, is_running, health check
  ([#93](https://github.com/butler54/sandboxctl/pull/93),
  [`1c0498e`](https://github.com/butler54/sandboxctl/commit/1c0498e001f2c01d550912d932a02bc6b987f8e9))

- **21-03**: Add optional prompted MLflow setup step (MLFLOW-04)
  ([#93](https://github.com/butler54/sandboxctl/pull/93),
  [`1c0498e`](https://github.com/butler54/sandboxctl/commit/1c0498e001f2c01d550912d932a02bc6b987f8e9))

- **21-03**: Implement MLflow validate-then-start + fail-closed URI injection (GREEN)
  ([#93](https://github.com/butler54/sandboxctl/pull/93),
  [`1c0498e`](https://github.com/butler54/sandboxctl/commit/1c0498e001f2c01d550912d932a02bc6b987f8e9))

### Testing

- **21-02**: Add failing tests for mlflow start
  ([#93](https://github.com/butler54/sandboxctl/pull/93),
  [`1c0498e`](https://github.com/butler54/sandboxctl/commit/1c0498e001f2c01d550912d932a02bc6b987f8e9))

- **21-02**: Add tests for status, directory size, external mode
  ([#93](https://github.com/butler54/sandboxctl/pull/93),
  [`1c0498e`](https://github.com/butler54/sandboxctl/commit/1c0498e001f2c01d550912d932a02bc6b987f8e9))

- **21-02**: Add tests for stop, is_running, health check
  ([#93](https://github.com/butler54/sandboxctl/pull/93),
  [`1c0498e`](https://github.com/butler54/sandboxctl/commit/1c0498e001f2c01d550912d932a02bc6b987f8e9))

- **21-03**: Add failing test for MLflow URI injection (RED)
  ([#93](https://github.com/butler54/sandboxctl/pull/93),
  [`1c0498e`](https://github.com/butler54/sandboxctl/commit/1c0498e001f2c01d550912d932a02bc6b987f8e9))


## v1.12.0 (2026-08-08)

### Features

- **21-01**: Add MlflowConfig section with validation
  ([`fc724b1`](https://github.com/butler54/sandboxctl/commit/fc724b130529da7d40d02883daa3c2e10fc06d36))

- **21-01**: Add Profile.mlflow opt-out boolean (default-on)
  ([`032a717`](https://github.com/butler54/sandboxctl/commit/032a717e859490177053f0a69c44e415849db8ce))

### Testing

- **21-01**: Add Wave 0 test scaffolds for mlflow_cmd, setup, create
  ([`0a8065c`](https://github.com/butler54/sandboxctl/commit/0a8065c540fd7ae2293ff85a7715fc0793cac7d3))


## v1.11.0 (2026-08-07)

### Chores

- Bump actions/checkout from 7.0.0 to 7.0.1 ([#77](https://github.com/butler54/sandboxctl/pull/77),
  [`330571b`](https://github.com/butler54/sandboxctl/commit/330571be6fec9e4450c13720af9e084b094c3ed9))

- Bump actions/setup-python from 6.3.0 to 7.0.0
  ([#79](https://github.com/butler54/sandboxctl/pull/79),
  [`f8c9543`](https://github.com/butler54/sandboxctl/commit/f8c9543f56c9953f0144f8e39ad8faa4d423b3c2))

- Bump pypa/gh-action-pypi-publish from 1.14.0 to 1.14.1
  ([#78](https://github.com/butler54/sandboxctl/pull/78),
  [`219787f`](https://github.com/butler54/sandboxctl/commit/219787fcd9a15861628a67e4490d735fc5197923))

### Code Style

- **20-01**: Satisfy ruff (add -> None on test fns, minor fix)
  ([#84](https://github.com/butler54/sandboxctl/pull/84),
  [`dc35a3e`](https://github.com/butler54/sandboxctl/commit/dc35a3e7cc276272acd4ccd9ed9bf850c6d8f5cf))

### Documentation

- **20-03**: Add [extensions] examples to bundled profiles
  ([#84](https://github.com/butler54/sandboxctl/pull/84),
  [`dc35a3e`](https://github.com/butler54/sandboxctl/commit/dc35a3e7cc276272acd4ccd9ed9bf850c6d8f5cf))

### Features

- **20**: Extension management ([#84](https://github.com/butler54/sandboxctl/pull/84),
  [`dc35a3e`](https://github.com/butler54/sandboxctl/commit/dc35a3e7cc276272acd4ccd9ed9bf850c6d8f5cf))

- **20-01**: Extensions model + profile wiring end-to-end
  ([#84](https://github.com/butler54/sandboxctl/pull/84),
  [`dc35a3e`](https://github.com/butler54/sandboxctl/commit/dc35a3e7cc276272acd4ccd9ed9bf850c6d8f5cf))

- **20-01**: Implement denylist, ID validation, and full classifier
  ([#84](https://github.com/butler54/sandboxctl/pull/84),
  [`dc35a3e`](https://github.com/butler54/sandboxctl/commit/dc35a3e7cc276272acd4ccd9ed9bf850c6d8f5cf))

- **20-01**: Implement idempotent install helper
  ([#84](https://github.com/butler54/sandboxctl/pull/84),
  [`dc35a3e`](https://github.com/butler54/sandboxctl/commit/dc35a3e7cc276272acd4ccd9ed9bf850c6d8f5cf))

- **20-02**: Implement extension install hook in open_sandbox
  ([#84](https://github.com/butler54/sandboxctl/pull/84),
  [`dc35a3e`](https://github.com/butler54/sandboxctl/commit/dc35a3e7cc276272acd4ccd9ed9bf850c6d8f5cf))

- **20-02**: Populate workspace recommendations with full declared list
  ([#84](https://github.com/butler54/sandboxctl/pull/84),
  [`dc35a3e`](https://github.com/butler54/sandboxctl/commit/dc35a3e7cc276272acd4ccd9ed9bf850c6d8f5cf))

- **20-03**: Implement extensions install CLI command
  ([#84](https://github.com/butler54/sandboxctl/pull/84),
  [`dc35a3e`](https://github.com/butler54/sandboxctl/commit/dc35a3e7cc276272acd4ccd9ed9bf850c6d8f5cf))

### Testing

- **20-01**: Add failing tests for denylist and ID validation
  ([#84](https://github.com/butler54/sandboxctl/pull/84),
  [`dc35a3e`](https://github.com/butler54/sandboxctl/commit/dc35a3e7cc276272acd4ccd9ed9bf850c6d8f5cf))

- **20-01**: Add failing tests for install helper
  ([#84](https://github.com/butler54/sandboxctl/pull/84),
  [`dc35a3e`](https://github.com/butler54/sandboxctl/commit/dc35a3e7cc276272acd4ccd9ed9bf850c6d8f5cf))

- **20-02**: Add failing tests for extension install hook
  ([#84](https://github.com/butler54/sandboxctl/pull/84),
  [`dc35a3e`](https://github.com/butler54/sandboxctl/commit/dc35a3e7cc276272acd4ccd9ed9bf850c6d8f5cf))

- **20-02**: Add failing tests for workspace recommendations
  ([#84](https://github.com/butler54/sandboxctl/pull/84),
  [`dc35a3e`](https://github.com/butler54/sandboxctl/commit/dc35a3e7cc276272acd4ccd9ed9bf850c6d8f5cf))

- **20-03**: Add failing tests for extensions install command
  ([#84](https://github.com/butler54/sandboxctl/pull/84),
  [`dc35a3e`](https://github.com/butler54/sandboxctl/commit/dc35a3e7cc276272acd4ccd9ed9bf850c6d8f5cf))


## v1.10.0 (2026-08-06)

### Code Style

- **19**: Satisfy ruff lint on phase 19 test files
  ([#83](https://github.com/butler54/sandboxctl/pull/83),
  [`8f6a4b5`](https://github.com/butler54/sandboxctl/commit/8f6a4b50abb1451f9f0e9e2f414d9caae13d4d05))

### Features

- **19**: VS Code integration — decoupled launch, SSH auto-reconnect, workspace settings
  ([#83](https://github.com/butler54/sandboxctl/pull/83),
  [`8f6a4b5`](https://github.com/butler54/sandboxctl/commit/8f6a4b50abb1451f9f0e9e2f414d9caae13d4d05))

- **19-01**: Implement spawn_terminal_with_claude and refactor open_sandbox for decoupled launch
  ([#83](https://github.com/butler54/sandboxctl/pull/83),
  [`8f6a4b5`](https://github.com/butler54/sandboxctl/commit/8f6a4b50abb1451f9f0e9e2f414d9caae13d4d05))

- **19-01**: Implement terminal app detection and WorkspaceConfig.terminal_app
  ([#83](https://github.com/butler54/sandboxctl/pull/83),
  [`8f6a4b5`](https://github.com/butler54/sandboxctl/commit/8f6a4b50abb1451f9f0e9e2f414d9caae13d4d05))

- **19-02**: Implement ensure_ssh_keepalive for SSH resilience
  ([#83](https://github.com/butler54/sandboxctl/pull/83),
  [`8f6a4b5`](https://github.com/butler54/sandboxctl/commit/8f6a4b50abb1451f9f0e9e2f414d9caae13d4d05))

- **19-02**: Wire SSH keepalive into open_sandbox
  ([#83](https://github.com/butler54/sandboxctl/pull/83),
  [`8f6a4b5`](https://github.com/butler54/sandboxctl/commit/8f6a4b50abb1451f9f0e9e2f414d9caae13d4d05))

- **19-03**: Extend generate_workspace with Remote-SSH settings + extension recommendations
  ([#83](https://github.com/butler54/sandboxctl/pull/83),
  [`8f6a4b5`](https://github.com/butler54/sandboxctl/commit/8f6a4b50abb1451f9f0e9e2f414d9caae13d4d05))

### Testing

- **19-01**: Add failing tests for spawn_terminal_with_claude and open_sandbox refactor
  ([#83](https://github.com/butler54/sandboxctl/pull/83),
  [`8f6a4b5`](https://github.com/butler54/sandboxctl/commit/8f6a4b50abb1451f9f0e9e2f414d9caae13d4d05))

- **19-01**: Add failing tests for terminal detection and WorkspaceConfig.terminal_app
  ([#83](https://github.com/butler54/sandboxctl/pull/83),
  [`8f6a4b5`](https://github.com/butler54/sandboxctl/commit/8f6a4b50abb1451f9f0e9e2f414d9caae13d4d05))

- **19-02**: Add failing tests for ensure_ssh_keepalive idempotency
  ([#83](https://github.com/butler54/sandboxctl/pull/83),
  [`8f6a4b5`](https://github.com/butler54/sandboxctl/commit/8f6a4b50abb1451f9f0e9e2f414d9caae13d4d05))

- **19-02**: Add failing tests for keepalive wiring in open_sandbox
  ([#83](https://github.com/butler54/sandboxctl/pull/83),
  [`8f6a4b5`](https://github.com/butler54/sandboxctl/commit/8f6a4b50abb1451f9f0e9e2f414d9caae13d4d05))

- **19-03**: Add failing tests for Remote-SSH settings + extensions.recommendations
  ([#83](https://github.com/butler54/sandboxctl/pull/83),
  [`8f6a4b5`](https://github.com/butler54/sandboxctl/commit/8f6a4b50abb1451f9f0e9e2f414d9caae13d4d05))


## v1.9.2 (2026-07-31)

### Bug Fixes

- Work around CodeQL false positive on hostname string assertions
  ([`5841327`](https://github.com/butler54/sandboxctl/commit/5841327eb9332788d9da1765a535704266e5a1ac))

- **17-02**: Add tls:skip to Vertex provider YAML for OAuth endpoints
  ([#69](https://github.com/butler54/sandboxctl/pull/69),
  [`dc29771`](https://github.com/butler54/sandboxctl/commit/dc29771eca8170f3882f55547249c301944d8304))

### Chores

- Align codeql-action/init to v4.37.3 to match analyze
  ([`4244879`](https://github.com/butler54/sandboxctl/commit/4244879302f98ff616d388f7ea8b5ebfdb472aff))


## v1.9.1 (2026-07-31)

### Bug Fixes

- Add GH_SSL_CAINFO to CA bundle env vars ([#68](https://github.com/butler54/sandboxctl/pull/68),
  [`f9fa2b7`](https://github.com/butler54/sandboxctl/commit/f9fa2b72ee9fb0e104f80424474c58ec5825631d))

### Chores

- Bump astral-sh/setup-uv from 8.3.2 to 9.0.0
  ([`d731bcb`](https://github.com/butler54/sandboxctl/commit/d731bcb1584e128ff3af75ce979f9b78de0cdf2b))

- Bump github/codeql-action/analyze from 4.37.0 to 4.37.3
  ([`8619f22`](https://github.com/butler54/sandboxctl/commit/8619f22f834b65a41ceebcec4754af958194ba82))

- Bump github/codeql-action/upload-sarif from 4.37.0 to 4.37.3
  ([`998c201`](https://github.com/butler54/sandboxctl/commit/998c20128a01b7b9476f6830f3cd8a2faf1833f7))

- Bump ossf/scorecard-action from 2.4.3 to 2.4.4
  ([`17fa6c5`](https://github.com/butler54/sandboxctl/commit/17fa6c53b94f39059c749037bcbbacd3bf19581f))

- Bump python-semantic-release/python-semantic-release
  ([`cbc2f29`](https://github.com/butler54/sandboxctl/commit/cbc2f29e0abba8dfda049e4d13a02efd973f481c))

### Documentation

- Update README for v1.9, add shell completion to setup
  ([`722365b`](https://github.com/butler54/sandboxctl/commit/722365b9e7720c478647f30ec542c04294729e0c))


## v1.9.0 (2026-07-19)

### Bug Fixes

- Quote YAML values with embedded double-quotes in failure-catalog
  ([`684a93b`](https://github.com/butler54/sandboxctl/commit/684a93bc68910d0c84f642db351fec84425a4bf2))

### Chores

- Bump astral-sh/setup-uv from 8.2.0 to 8.3.2
  ([`7a0ede2`](https://github.com/butler54/sandboxctl/commit/7a0ede254f19ad2359432415c7191ed32af669a4))

- Bump github/codeql-action/analyze from 4.36.2 to 4.37.0
  ([`68beafd`](https://github.com/butler54/sandboxctl/commit/68beafd8b1b4966bf9ab75fbbe2bb7c0cfd6eb13))

- Bump github/codeql-action/init from 4.36.2 to 4.37.0
  ([`8ae0737`](https://github.com/butler54/sandboxctl/commit/8ae073726e3d2e4b3bf2d23a9851a58eb69fd187))

- Bump github/codeql-action/upload-sarif from 4.36.3 to 4.37.0
  ([`5fdc776`](https://github.com/butler54/sandboxctl/commit/5fdc77615eff1f2b20d9d8fda538f6bec4ceb514))

- Bump step-security/harden-runner from 2.19.4 to 2.20.0
  ([`4664872`](https://github.com/butler54/sandboxctl/commit/466487283345f18fba5c33dcd93e83934fe90c3a))

### Features

- Bundle sandboxctl skills and auto-install during setup
  ([`c36d618`](https://github.com/butler54/sandboxctl/commit/c36d6184ca41c58b151a617c83047bf03e72209c))


## v1.8.4 (2026-07-19)

### Bug Fixes

- Bootstrap GWS token_cache.json in doctor --fix
  ([#60](https://github.com/butler54/sandboxctl/pull/60),
  [`554fe2f`](https://github.com/butler54/sandboxctl/commit/554fe2fd7062e6c0747a8cc166a53b797390c588))


## v1.8.3 (2026-07-19)

### Bug Fixes

- **15-02**: Rewrite upgrade command with installation detection
  ([`b5d28b9`](https://github.com/butler54/sandboxctl/commit/b5d28b9f81446caf76949fcde9f204adb2e50163))

### Code Style

- Add missing type annotations for ruff ANN compliance
  ([`933de05`](https://github.com/butler54/sandboxctl/commit/933de05f34d6de1a1b961ebd84bfb2bed0ffa083))


## v1.8.2 (2026-07-19)

### Bug Fixes

- **15-01**: Write backup/restore tarballs to /sandbox/ instead of /tmp/
  ([`ccfa842`](https://github.com/butler54/sandboxctl/commit/ccfa842c712206f4ef0d44e8d9bb9fb0b900404d))


## v1.8.1 (2026-07-09)

### Bug Fixes

- Recover command container name prefix, podman env, and Linux support
  ([`ce45f36`](https://github.com/butler54/sandboxctl/commit/ce45f36cba73c181e81984d8561cae313fbc244d))


## v1.8.0 (2026-07-08)

### Code Style

- Fix ruff format in context.py
  ([`db607c5`](https://github.com/butler54/sandboxctl/commit/db607c5c06342d6cda4683e4543ff93f41887766))

### Features

- Resolve open issues #46-#50
  ([`e12d1a8`](https://github.com/butler54/sandboxctl/commit/e12d1a87361137d6ec1ee050b44993bf6ed89a73))


## v1.7.1 (2026-07-04)

### Bug Fixes

- Use openshell- prefix for SSH health check and update SSH config on create
  ([`0e28a97`](https://github.com/butler54/sandboxctl/commit/0e28a97879b3545863afc39aed2b38d041f78888))

### Code Style

- Fix line length in test_openshell.py
  ([`ebef1a5`](https://github.com/butler54/sandboxctl/commit/ebef1a5c9e40a6778599a9a6f5bd90bd278ba17e))


## v1.7.0 (2026-07-04)

### Chores

- Bump github/codeql-action/upload-sarif from 4.36.2 to 4.36.3
  ([`8c8226b`](https://github.com/butler54/sandboxctl/commit/8c8226b69f7b2014bb069f5fe81f067fd791b1f4))

### Features

- Add .claude-mem to backup paths and make extra paths configurable
  ([`68a19be`](https://github.com/butler54/sandboxctl/commit/68a19be5be84f71afea76a376c9f1100b52174e9))


## v1.6.0 (2026-07-03)

### Features

- Stage agents, backup rotation, and /opt in default policy
  ([`310e285`](https://github.com/butler54/sandboxctl/commit/310e2858e25386262c6dcd6b61b42718f430d428))


## v1.5.0 (2026-07-02)

### Bug Fixes

- Stage GWS OAuth credentials via live export during sandbox creation
  ([`0a8ba3b`](https://github.com/butler54/sandboxctl/commit/0a8ba3b7712724e87336af4a7d27107d9aab1ecf))

### Features

- Claude context backup and restore across sandbox lifecycle
  ([`0bb87e4`](https://github.com/butler54/sandboxctl/commit/0bb87e42b3e994cf6329d48335e9c35263072d35))


## v1.4.6 (2026-07-02)

### Bug Fixes

- Use $USER for keychain account lookup in post-launch setup
  ([`5db1514`](https://github.com/butler54/sandboxctl/commit/5db151454f109333f1577d45a09119118ee1933a))


## v1.4.5 (2026-07-02)

### Bug Fixes

- GitLab token shell quoting and per-server credential helpers
  ([`6940dc3`](https://github.com/butler54/sandboxctl/commit/6940dc34202fcc45ce5b58e7b174c9e449c70dcf))


## v1.4.4 (2026-07-02)

### Bug Fixes

- Inject Vertex AI env vars, GitLab token, and re-apply TLS policy
  ([`6a49e9f`](https://github.com/butler54/sandboxctl/commit/6a49e9fca7432221486111a11e2c3e16bff35c1f))


## v1.4.3 (2026-07-02)

### Bug Fixes

- Resolve migration blockers — provider YAML, image refs, CA bundle
  ([`e3530ba`](https://github.com/butler54/sandboxctl/commit/e3530bad525ba4e1102f419265ef92643b4cbd7b))


## v1.4.2 (2026-07-01)

### Bug Fixes

- Close remaining feature gaps from external analysis
  ([`e96c000`](https://github.com/butler54/sandboxctl/commit/e96c00065930fad818eb9cd1252e1bea946e75d7))


## v1.4.1 (2026-07-01)

### Bug Fixes

- Close security findings and feature gaps
  ([`fa4fb3e`](https://github.com/butler54/sandboxctl/commit/fa4fb3ea2f92152a285e6c59f30fa74e78723e71))

### Code Style

- Fix ruff format violations
  ([`b1d2c12`](https://github.com/butler54/sandboxctl/commit/b1d2c12d0d6bd2b6f924c7d1b1a4b12ff1468492))


## v1.4.0 (2026-06-30)

### Code Style

- Fix ruff format violation in cli.py
  ([`8d878ce`](https://github.com/butler54/sandboxctl/commit/8d878ce40e0f36a4402d3761f24c34c818c4baad))

### Features

- Security uplift — input validation, SAST, urllib refactor
  ([`6013016`](https://github.com/butler54/sandboxctl/commit/601301687a23de65913a3585929c47fb51ce5dfa))


## v1.3.0 (2026-06-30)

### Bug Fixes

- Strip ANSI codes in doctor help test assertion
  ([`a72aea0`](https://github.com/butler54/sandboxctl/commit/a72aea03a1e6b43b9a968e9fe99b9ce355a0ebf5))

### Features

- Enhanced doctor with credential validation, --fix, and --continue
  ([`9ceffcb`](https://github.com/butler54/sandboxctl/commit/9ceffcbf2b4df73033000f02c8af68fe0bfab572))


## v1.2.0 (2026-06-29)

### Bug Fixes

- Remove click import from test_setup — not a direct dependency
  ([`b82473f`](https://github.com/butler54/sandboxctl/commit/b82473fec2f7c12eb6181d8ace330a54ab1ae1ce))

### Features

- Add setup and restart commands
  ([`43dd535`](https://github.com/butler54/sandboxctl/commit/43dd535d8292df26c20afa219599f2321163d29c))


## v1.1.0 (2026-06-29)

### Bug Fixes

- Remove click import from test_open_cmd
  ([`292de90`](https://github.com/butler54/sandboxctl/commit/292de906c324a249c72802c2e76379e6a482675a))

- Strip ANSI codes in CLI help assertions
  ([`152c91f`](https://github.com/butler54/sandboxctl/commit/152c91f155216a11d841fdbc8e42268a2ea993fb))

### Chores

- Bump actions/setup-python from 6.2.0 to 6.3.0
  ([`6faba94`](https://github.com/butler54/sandboxctl/commit/6faba94b221f715442175f1178bcdefbb8d46bf5))

### Documentation

- Add Phase 8 documentation — README, CONTRIBUTING, MkDocs site
  ([`243dd4e`](https://github.com/butler54/sandboxctl/commit/243dd4e5169d0596e9dbb45f946ae59a7671b038))

- Address PR #18 review comments
  ([`75cca08`](https://github.com/butler54/sandboxctl/commit/75cca0874eca60f65aeb63cd92bc84c04a89e503))

- Address PR #18 review feedback
  ([`e76b5a3`](https://github.com/butler54/sandboxctl/commit/e76b5a3326ecd21178a1ec7a76a0fad356c61aba))

### Features

- Add create and open commands
  ([`af347a8`](https://github.com/butler54/sandboxctl/commit/af347a8b1db4854b70d6e46bcff6b482a30db90e))


## v1.0.2 (2026-06-26)

### Bug Fixes

- Trigger release to verify PyPI trusted publisher
  ([`9bbfec1`](https://github.com/butler54/sandboxctl/commit/9bbfec1156108998d2d2d721b41f089879a3d03e))


## v1.0.1 (2026-06-26)

### Bug Fixes

- Port release to dedicated workflow for PyPI OIDC
  ([`fd7672f`](https://github.com/butler54/sandboxctl/commit/fd7672f8a0a88fba69ee2a42b167bca6526d81e8))


## v1.0.0 (2026-06-26)

- Initial Release
