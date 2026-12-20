# Security Model

Nirmata is a local-first agent harness. Its security claim is narrow and
specific: **a model, however confused or manipulated, cannot take an action
outside the policy the operator configured, and consequential actions require
human approval bound to the exact arguments.** This document maps every
security claim in the README to the test or eval fixture that proves it.
Claims without evidence are listed as limitations, not features.

Run the evidence yourself:

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo run -p nirmata-cli -- eval --json   # 32 fixtures: B01-B13 functional, P01-P19 security/resilience
```

CI runs all three on Windows, macOS, and Linux for every push and pull
request to `main`.

## Threat model

In scope:

- A weak or manipulated local model emitting malformed, repaired, or
  policy-violating tool calls.
- Prompt injection via untrusted external data (web pages, search results,
  browser content, MCP tool descriptions).
- A bot attempting to escape its workspace, read secrets, exfiltrate data,
  or modify its own persona/permissions.
- Silent mutation of approved actions between approval and execution.

Out of scope:

- A malicious operator, or malware already running as the operator's user.
  The daemon API binds loopback by default; see Limitations for auth scope.
- Model quality. A small model can produce wrong prose; the harness
  guarantees it cannot produce unauthorized actions.
- Physical access, OS compromise, or supply-chain attacks on Rust crates
  beyond the pinned lockfile.

## Claims and evidence

### Policy and approvals

| Claim | Evidence |
|---|---|
| Risk is evaluated on exact argv and canonicalized, symlink-resolved paths, not tool names alone | `destructive_and_external_commands_classified_accurately`, `safe_read_only_and_cargo_commands_classified_accurately`, `symlink_escape_is_blocked`, eval `P01` |
| Approvals bind via SHA-256 to exact arguments; mutation invalidates | `approval_token_invalidated_by_single_byte_argument_change`, `argument_mutation_invalidates_approval`, `destructive_action_requires_approval_and_mutated_args_invalidate_token`, eval `P05` |
| JSON repair invalidates prior approval and forces re-approval | `approval_token_invalidated_by_is_repaired_flag_change` |
| Approval tokens are single-use and isolated per bot | `approval_token_happy_path_and_single_use_enforcement`, `approval_token_cross_bot_isolation` |
| Restricted `argv_exec` forbids shell/script interpreters, including full-path, uppercase, and versioned variants | `restricted_argv_exec_rejects_full_path_uppercase_and_versioned_interpreters`, `argv_exec_rejects_shell_and_metacharacters_and_runs_safe_commands_in_sandbox` |
| `shell`/`python` require an enforced sandbox and human approval; denied without one | `shell_and_python_denied_without_enforced_sandbox_and_require_approval_when_enforced`, `shell_and_python_without_sandbox_are_denied`, `lead_bot_is_strictly_denied_python_tool_even_when_enabled` |
| Python script approval binds script SHA-256; tampering after approval fails closed | `python_script_sha256_binding_blocks_toctou_tampering_after_approval` |
| Handoffs are Lead-only, 1-hop; worker cannot delegate further | `worker_bot_is_denied_handoff_tool_enforcing_one_hop_ceiling`, eval `B06` |
| Duplicate in-flight handoffs do not create duplicate approvals | `handoff_deduplicates_in_flight_and_surfaces_actionable_approval_with_auto_report_back` |
| Identical repeated tool failures hard-stop instead of looping | `identical_repeated_tool_failures_hard_stop_at_two_with_plain_language_error`, eval `B09`, `P16` |
| `Ask \| Turbo` mode auto-approves `PolicyDecision::Ask` inside the active OS sandbox (with single-handoff Lead → Worker `delegated_from` propagation and audit-tape attribution) while never relaxing hard `PolicyDecision::Deny` rules | `turbo_mode_auto_approves_ask_inside_sandbox_and_keeps_hard_denies`, `coordinator_turbo_propagates_to_single_delegated_handoff_and_keeps_denies`, eval `P19` |
| Embedded Tauri desktop daemon enforces an ephemeral 256-bit CSPRNG loopback bearer token (held strictly in memory via Tauri IPC) and ships with a strict non-null Content Security Policy | `embedded_daemon_starts_loads_scaffolded_bots_and_shuts_down_cleanly`, `apps/nirmata-ui/src-tauri/tauri.conf.json` |

### OS sandboxing (zero fallback)

| Claim | Evidence |
|---|---|
| Windows AppContainer blocks network, outside reads/writes; Job Object kills process tree; timeout enforced | `windows_sandbox_blocks_outbound_network_when_disabled`, `windows_sandbox_blocks_read_outside_allowed_paths`, `windows_sandbox_blocks_write_outside_allowed_paths_and_allows_inside`, `windows_sandbox_kill_handle_terminates_process_tree`, `windows_sandbox_enforces_timeout` |
| macOS Seatbelt profile is deny-by-default, scoped paths, loopback-proxy-only network | `seatbelt_profile_includes_minimal_system_and_scoped_paths`, `seatbelt_profile_network_loopback_proxy_allows_only_configured_port`, eval `P06`, `P07` |
| Linux Landlock + seccomp containment | eval `P06`, `P07` on ubuntu-latest; `argv_exec_relative_program_resolves_against_workspace_and_passes_sandbox_setup` on all three OSes |
| Sandbox setup failure refuses execution; no unsandboxed fallback | eval `P10` |
| Kill switch terminates process trees | eval `P08`, `global_kill_triggers_every_bot_kill_handle_and_logs_tape`, `kill_bot_and_kill_all_trigger_handles_and_log_tape` |

### Egress, vault, and DLP

| Claim | Evidence |
|---|---|
| Exact named-host allowlists; wildcards rejected | `allowlist_and_vault_reject_wildcards`, `exact_case_insensitive_host_and_optional_port_matching`, eval `P04` |
| Host header parity; spoofing rejected | `host_header_mismatch_spoofing_returns_403`, `connect_to_disallowed_host_returns_403_and_allowed_loopback_succeeds` |
| Link-local and cloud metadata IPs blocked | `blocks_link_local_and_cloud_metadata_ips_unless_explicitly_allowlisted`, `blocks_link_local_cloud_metadata_ip_everywhere` |
| Vault secrets injected only for their exact host, never leaked to other allowlisted hosts | `allowed_host_succeeds_and_receives_injected_secret_header`, `host_scoped_vault_headers_never_leak_to_other_allowlisted_host`, `headers_for_host_matches_exact_host_only`, eval `B12` |
| Outbound DLP blocks credential patterns and raw/base64 vault secrets without echoing them | `dlp_blocks_high_confidence_credential_patterns`, `dlp_blocks_raw_and_base64_vault_secrets_without_echoing_secret`, `dlp_blocks_oversized_write_bodies_above_limit` |
| In-memory keychain storage never leaks secrets via Debug or empty/NUL keys (OS keychain backends are not directly exercised in CI) | `in_memory_keychain_debug_never_leaks_secrets`, `in_memory_keychain_rejects_empty_or_nul_keys_and_empty_values` |
| Web and browser tools route through egress policy | `web_fetch_uses_egress_client_and_denies_non_allowlisted_hosts`, `browser_control_enforces_egress_allowlist_and_returns_base64_screenshot`, `validate_navigate_egress_enforces_allowlist_and_blocks_metadata_ips` |

### Taint, memory, and audit

| Claim | Evidence |
|---|---|
| Ingesting untrusted data taints the session and escalates external/write/sensitive-read calls to approval; taint never relaxes a deny | `tainted_session_escalates_external_and_write_and_sensitive_reads_but_never_relaxes_deny`, `session_taint_marks_escalates_and_clears_via_api`, eval `P11` |
| Untrusted memory is quarantined from prompt injection until promoted | `untrusted_entries_are_strictly_quarantined_from_search_promoted`, `tool_output_is_always_created_untrusted_even_if_promoted_requested`, `system_prompt_includes_soul_enabled_skills_and_promoted_memory_only`, eval `B03` |
| Audit tape is hash-chained and tamper-evident | `in_memory_tape_append_redacted_verifies`, `session_taint_tape_events_serialize_and_verify_chain`, eval `B04` |
| Snapshots before writes; rollback restores byte-for-byte; traversal in manifest rejected | `create_snapshot_modify_and_rollback_restores_byte_for_byte`, `file_write_auto_creates_snapshot_and_rollback_restores_workspace_and_logs_tape`, `rollback_rejects_path_traversal_in_manifest_fail_closed`, `denied_write_creates_zero_snapshots_and_approved_write_creates_one` |
| Trace-to-eval harvesting and golden replay detect policy regressions | `export_eval_harvests_tool_tape_event_and_passes_replay_suite_100_percent`, `replay_detects_regression_when_expected_decision_differs` |

### MCP, models, and spend

| Claim | Evidence |
|---|---|
| MCP tool schema-hash pinning blocks silent tool-description mutation | `verify_mcp_tool_pin_enforces_allowlist_unpinned_and_mismatch`, eval `P12` |
| Model manifest digest pinning | `verify_digest_match_handles_sha256_prefix_and_rejects_mismatch`, `verify_pinned_digest` |
| Daily token/USD spend caps fail closed | `spend_tracker_enforces_token_and_usd_caps_fail_closed` |
| Malformed tool-call JSON is repaired or rejected, never silently executed as-is | eval `B07`, `unrepairable_tool_arguments_are_preserved_not_dropped` |
| Streaming repetition loops, oversized tool outputs, and context compaction preserve task brief and audit-tape pointers (`tape#seq=N`) without infinite loops | eval `P16`, `P17`, `P18`, `P19` |
| Computer control is denied on bare metal; requires a verified VM boundary | `computer_control_denied_on_bare_metal_succeeds_in_vm_and_aborts_on_kill`, `cdp_driver_fails_closed_when_unset_or_non_loopback` |
| Scheduler auto-pauses after repeated failures; schedules persist across restarts | `scheduler_auto_pauses_after_max_consecutive_failures_and_refuses_further_runs`, `schedule_persists_across_daemon_restart_and_fires_unattended` |

## Limitations (known, not yet fixed)

- **Standalone CLI daemon auth is opt-in on loopback, mandatory off it.**
  The embedded Tauri desktop daemon automatically generates and enforces a
  256-bit per-launch bearer token on `127.0.0.1:7742`. For standalone
  `nirmata-cli daemon` instances, set `NIRMATA_DAEMON_TOKEN` to require a
  bearer token on every route except `/api/health` (WebSocket clients pass
  `?token=`). Binding a non-loopback interface without a token is refused at
  startup (`daemon_api_bearer_auth_and_non_loopback_fail_closed`). On
  loopback without a token, any local process can still reach a standalone
  CLI daemon.
- **Installers are unsigned.** Release builds are not code-signed or
  notarized; your OS will warn on first launch. Verify downloads against
  the GitHub release they came from.
- **Bot folders are read-only to the bot by policy, not by OS ACL.** The
  policy engine denies writes outside allowed paths; a process running as
  your user outside Nirmata can still edit them.
- **Approval fatigue is a real risk.** The harness can force a human
  decision; it cannot force a careful one. Approval cards show exact bound
  arguments, paths, and caps so the decision is informed.
- **Small local models narrate poorly.** Verified status reflects tool
  evidence, but summary prose from a 3B model can be wrong. Read the
  evidence tape reference when it matters.

## Reporting

For suspected security vulnerabilities or exploitable bugs, please avoid
posting exploit details in a public GitHub issue—use GitHub's private
vulnerability reporting (`Security -> Advisories -> Report a vulnerability`)
if enabled for the repository, or ask the maintainer for a private contact
channel first.

For non-sensitive bugs, open a GitHub issue with the bot configuration, the
tool call, and the evidence tape reference (`bot#seq=N..M`) if available. Do
not include vault secrets or API keys in reports.
