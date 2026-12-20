# Releasing Nirmata

This guide documents how Nirmata releases are cut, verified, and optionally signed.

## 1. Standard Release Process

1. Complete [docs/release-checklist.md](release-checklist.md).
2. Open a release PR (`release/vX.Y.Z`) updating the version across all 6 manifests:
   - `Cargo.toml` & `Cargo.lock`
   - `apps/nirmata-ui/package.json` & `apps/nirmata-ui/package-lock.json`
   - `apps/nirmata-ui/src-tauri/Cargo.toml` & `apps/nirmata-ui/src-tauri/tauri.conf.json`
   - Plus `CHANGELOG.md`, `README.md`, and `llms.txt`.
3. Wait for all CI jobs (`Rust & Sandbox Eval`, `Tauri v2 GUI Build`, `Supply Chain Audit`, `UI E2E Smoke`) to pass green, then merge the PR into `main`.
4. Tag `main` and push the tag:
   ```bash
   git checkout main && git pull --ff-only origin main
   git tag -a vX.Y.Z -m "Release vX.Y.Z"
   git push origin vX.Y.Z
   ```
5. `.github/workflows/release.yml` automatically:
   - Builds and uploads macOS, Windows, and Linux Tauri v2 installers (marking pre-release tags like `v1.0.0-rc.1` as prereleases).
   - Runs `finalize-release` after all 3 OS builds complete to verify all expected platform artifacts exist, publish a single combined `SHA256SUMS.txt`, and attach GitHub Build Provenance Attestations (`actions/attest-build-provenance@v2`).

## 2. Optional Free Minisign In-App Auto-Updater (`tauri-plugin-updater`)

To enable signed in-app auto-updates without paid OS certificates:

1. Generate a free minisign keypair locally:
   ```bash
   cd apps/nirmata-ui
   npx @tauri-apps/cli signer generate -w ~/.tauri/nirmata.key
   ```
2. Add the private key contents and password to GitHub Repository Secrets:
   - `TAURI_SIGNING_PRIVATE_KEY`
   - `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`
3. Add the generated **public key** to `apps/nirmata-ui/src-tauri/tauri.conf.json` under `plugins.updater.pubkey` and set `bundle.createUpdaterArtifacts = true`. `.github/workflows/release.yml` already forwards `TAURI_SIGNING_PRIVATE_KEY*` to `tauri-apps/tauri-action@v0`.

## 3. Optional Paid OS Code Signing (macOS / Windows)

`.github/workflows/release.yml` already wires optional secret-gated environment variables for macOS Developer ID signing & notarization (`APPLE_CERTIFICATE`, `APPLE_CERTIFICATE_PASSWORD`, `APPLE_SIGNING_IDENTITY`, `APPLE_ID`, `APPLE_PASSWORD`, `APPLE_TEAM_ID`). Leaving these secrets unset cleanly produces unsigned builds with zero workflow errors.
