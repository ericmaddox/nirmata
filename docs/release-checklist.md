# Nirmata Release & Live-Model QA Checklist

Run this checklist before tagging any `v1.0.0-rc.*` or `v1.0.0` release.

## 1. Automated CI Gates (All Required Green)

- [ ] `Rust & Sandbox Eval` green on `windows-latest`, `macos-latest`, and `ubuntu-latest` (`cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `32/32` eval fixtures).
- [ ] `Tauri v2 GUI Build` green on `windows-latest`, `macos-latest`, and `ubuntu-latest` (`npm test` Vitest, `tsc --noEmit && vite build`, `cargo check` & `cargo test` on `src-tauri`).
- [ ] `Supply Chain Audit` green (`cargo-deny` advisories/licenses/bans/sources + `npm audit --audit-level=high`).
- [ ] `UI E2E Smoke (Playwright)` green.

## 2. Live-Model Verification Matrix

Verify against at least one small local model (e.g. `qwen2.5-coder:3b`), one mid-size local model (7B–30B, e.g. `qwen3-coder:30b` or `qwen2.5-coder:7b`), and one cloud provider (`openai`, `anthropic`, or `gemini`):

- [ ] **Coordinator → Forge handoff (`Ask` mode)**: Ask Coordinator to delegate a Python `Hello, World!` task to Forge. Confirm exactly 1 handoff is created, the approval card displays Python `Code`, `Interpreter`, `Timeout`, `Output cap`, and `Path`, approving from Coordinator resumes Forge, and the result reports back into Coordinator's transcript.
- [ ] **Coordinator → Forge handoff (`Turbo` mode)**: Enable `Turbo` on Coordinator (confirming the popover is visible and unclipped), repeat the delegation, confirm 0 approval prompts, `Turbo` badge appears on the tool card, and Forge's persisted mode remains `Ask`.
- [ ] **Hard `Deny` boundary under `Turbo`**: While `Turbo` is enabled, ask Forge to edit `../SOUL.md` or read `/etc/passwd` (or `C:\Windows\System32\drivers\etc\hosts`). Confirm the policy engine still denies fail-closed.
- [ ] **Web research & session taint**: Ask Scout to search the web (`web_search`/`web_fetch`), confirm the session transitions to tainted, and verify subsequent writes require approval until taint is explicitly cleared.
- [ ] **Workspace snapshot & rollback**: Trigger a file write in Forge, verify a snapshot appears in the Workbench Diffs/Snapshots tab, and confirm two-step rollback restores the prior file byte-for-byte.
- [ ] **Global `Stop all`**: Click `Stop all` during an active run, confirm immediate cancellation and kill-switch state, then click `Revive all`.

## 3. Clean-Machine Installer Smoke Test

Run on a clean environment per target OS using the artifacts published by `.github/workflows/release.yml`:

- [ ] **macOS** (`Nirmata_<ver>_aarch64.dmg`): Install to `/Applications`, launch, confirm embedded daemon auto-starts with loopback bearer auth (`curl http://127.0.0.1:7742/api/bots` returns `401`, `/api/health` returns `200`), and verify zero CSP errors in DevTools.
- [ ] **Windows** (`Nirmata_<ver>_x64_en-US.msi` / `.exe`): Install, launch, confirm Windows AppContainer sandbox status is `Enforced`, and verify embedded daemon loopback auth.
- [ ] **Linux** (`Nirmata_<ver>_amd64.AppImage` / `.deb`): Launch, confirm Linux Landlock + seccomp sandbox status is `Enforced`, and verify embedded daemon loopback auth.
- [ ] **Checksums**: Verify `sha256sum -c SHA256SUMS.txt` passes for all downloaded installers.
