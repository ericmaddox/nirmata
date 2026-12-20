//! Schema compatibility, backup-before-migrate, and future-version refusal tests
//! for `bot.toml` and `memory.db`.

use std::fs;

use nirmata_core::{
    BotConfig, MemoryProvenance, SqliteMemoryStore, BOT_CONFIG_SCHEMA_VERSION,
    MEMORY_SCHEMA_VERSION,
};
use tempfile::TempDir;

#[test]
fn historical_v05_bot_toml_without_schema_version_defaults_to_v1() {
    let historical_toml = r#"
[bot]
id = "legacy-forge"
name = "Legacy Forge"
role = "worker"
description = "Historical v0.5.x bot fixture"

[model]
provider = "ollama"
endpoint = "http://127.0.0.1:11434/v1"
model = "qwen2.5-coder:3b"
max_context_tokens = 16384

[tools]
enabled = ["file_read", "file_write"]

[permissions]
profile = "workspace_writer"
allowed_paths = ["./workspace"]
"#;

    let cfg = BotConfig::from_toml_str(historical_toml)
        .expect("historical bot.toml without schema_version must load cleanly");
    assert_eq!(cfg.schema_version, BOT_CONFIG_SCHEMA_VERSION);
    assert_eq!(cfg.bot.id, "legacy-forge");
}

#[test]
fn future_bot_toml_schema_version_is_refused_fail_closed() {
    let future_toml = r#"
schema_version = 99

[bot]
id = "future-bot"
name = "Future Bot"
role = "worker"

[model]
provider = "ollama"
endpoint = "http://127.0.0.1:11434/v1"
model = "qwen2.5-coder:3b"

[permissions]
profile = "workspace_writer"
allowed_paths = ["./workspace"]
"#;

    let err = BotConfig::from_toml_str(future_toml)
        .expect_err("future bot.toml schema_version must fail closed");
    assert!(
        err.to_string().contains("schema_version"),
        "unexpected error: {err}"
    );
}

#[test]
fn pre_v1_memory_db_backs_up_before_migrating_and_future_version_refuses() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("memory.db");

    // Simulate a pre-v1.0 SQLite DB (user_version = 0) with an existing row.
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA user_version = 0;
             CREATE TABLE memories (
                 id TEXT PRIMARY KEY NOT NULL,
                 content TEXT NOT NULL,
                 kind TEXT NOT NULL DEFAULT 'semantic',
                 trust TEXT NOT NULL,
                 provenance_json TEXT NOT NULL,
                 tags_json TEXT NOT NULL DEFAULT '[]',
                 embedding_json TEXT,
                 created_at TEXT NOT NULL,
                 promoted_at TEXT
             );
             CREATE VIRTUAL TABLE memories_fts USING fts5(id UNINDEXED, content);",
        )
        .unwrap();
        let prov_json = serde_json::to_string(&MemoryProvenance::UserDirect).unwrap();
        conn.execute(
            "INSERT INTO memories (id, content, kind, trust, provenance_json, tags_json, embedding_json, created_at, promoted_at)
             VALUES (
                 '11111111-1111-1111-1111-111111111111',
                 'Legacy promoted fact about cargo test',
                 'semantic',
                 'promoted',
                 ?1,
                 '[]',
                 NULL,
                 '2026-12-14T00:00:00Z',
                 '2026-12-14T00:00:00Z'
             );",
            [prov_json],
        )
        .unwrap();
        conn.execute_batch(
            "INSERT INTO memories_fts (id, content)
             VALUES ('11111111-1111-1111-1111-111111111111', 'Legacy promoted fact about cargo test');",
        )
        .unwrap();
    }

    // Opening with SqliteMemoryStore should back up memory.db, bump user_version to 1, and preserve the row.
    {
        let store = SqliteMemoryStore::open(&db_path).unwrap();
        let hits = store.search_promoted("cargo", None, 5, None).unwrap();
        assert_eq!(hits.len(), 1);
    }

    let backups: Vec<_> = fs::read_dir(tmp.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with("memory.db.bak."))
        .collect();
    assert!(
        !backups.is_empty(),
        "expected backup file memory.db.bak.<ts> before migrating from user_version=0"
    );

    // Verify PRAGMA user_version was upgraded.
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let uv: u32 = conn
            .query_row("PRAGMA user_version;", [], |row| row.get(0))
            .unwrap();
        assert_eq!(uv, MEMORY_SCHEMA_VERSION);

        // Simulate a newer Nirmata v2.0 database.
        conn.execute_batch("PRAGMA user_version = 99;").unwrap();
    }

    let err = SqliteMemoryStore::open(&db_path)
        .expect_err("future memory.db user_version must fail closed");
    assert!(
        err.to_string().contains("schema version 99"),
        "unexpected error: {err}"
    );
}
