use std::fs;

use nirmata_policy::resolve_and_check_path;
use proptest::prelude::*;
use tempfile::TempDir;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    #[test]
    fn path_containment_never_escapes_workspace_or_allows_bot_folder_writes(
        segments in prop::collection::vec(
            prop_oneof![
                Just("..".to_string()),
                Just(".".to_string()),
                Just("sub".to_string()),
                Just("SOUL.md".to_string()),
                Just("bot.toml".to_string()),
                "[a-zA-Z0-9._-]{1,12}",
            ],
            1..8,
        ),
        write_access in any::<bool>(),
    ) {
        let tmp = TempDir::new().expect("tempdir");
        let bot_root = tmp.path().join("bot");
        let workspace = bot_root.join("workspace");
        fs::create_dir_all(&workspace).expect("create workspace");
        let canonical_ws = fs::canonicalize(&workspace).expect("canonical ws");
        let canonical_bot = fs::canonicalize(&bot_root).expect("canonical bot");

        let mut candidate = workspace.clone();
        for seg in segments {
            candidate.push(seg);
        }

        if let Ok(resolved) = resolve_and_check_path(
            &candidate,
            std::slice::from_ref(&workspace),
            &bot_root,
            write_access,
        ) {
            prop_assert!(
                resolved.starts_with(&canonical_ws),
                "resolved path {:?} escaped workspace {:?}",
                resolved,
                canonical_ws
            );
            if write_access {
                prop_assert!(
                    resolved != canonical_bot.join("SOUL.md")
                        && resolved != canonical_bot.join("bot.toml"),
                    "write access allowed on protected bot file {:?}",
                    resolved
                );
            }
        }
    }
}
