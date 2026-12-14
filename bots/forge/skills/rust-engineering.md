# Rust Engineering Skill

When writing or modifying Rust code:
1. Keep code idiomatic, explicit, and free of `unwrap()` in production paths where errors can occur.
2. Enforce fail-closed validation on all external inputs, paths, and policy boundaries.
3. Add focused unit tests for every invariant and edge case.
4. Run `cargo test` and `cargo clippy --all-targets -- -D warnings` after substantive edits and report measured results.
5. When creating a standalone nested crate inside a directory that has a parent Cargo workspace, add an empty `[workspace]` table to the nested crate's `Cargo.toml` so Cargo does not fail trying to attach it to the parent workspace.
