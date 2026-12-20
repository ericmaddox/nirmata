//! Schema compatibility, backup-before-migrate, and future-version refusal tests
//! for `session.json` and `schedules.json`.

use std::fs;

use nirmata_daemon::{
    load_session, scheduler::SCHEDULES_SCHEMA_VERSION, state::ApprovalMode, Scheduler,
    SESSION_SCHEMA_VERSION,
};
use serde_json::json;
use tempfile::TempDir;

#[test]
fn historical_v05_session_json_loads_with_default_ask_mode() {
    let tmp = TempDir::new().unwrap();
    let payload = json!({
        "schema_version": 1,
        "bot_id": "forge",
        "saved_at": "2026-12-17T00:00:00Z",
        "messages": [
            { "role": "user", "content": "hello" },
            { "role": "assistant", "content": "hi" }
        ],
        "tool_cards": [],
        "workbench": {
            "diffs": [],
            "terminal_lines": [],
            "browser_screenshot_b64": null,
            "prompt_tokens": 100,
            "completion_tokens": 20,
            "reasoning_tokens": 0,
            "max_context_tokens": 16384,
            "tokens_per_sec": 30.0
        },
        "skills": {},
        "daily_actions": 1,
        "taint_state": { "status": "clean" },
        "was_waiting_approval": false
    });
    fs::write(
        tmp.path().join("session.json"),
        serde_json::to_string_pretty(&payload).unwrap(),
    )
    .unwrap();

    let loaded = load_session(tmp.path())
        .expect("historical session.json must load cleanly")
        .expect("session must be Some");
    assert_eq!(loaded.schema_version, SESSION_SCHEMA_VERSION);
    assert_eq!(loaded.approval_mode, ApprovalMode::Ask);
    assert_eq!(loaded.messages.len(), 2);
}

#[test]
fn future_session_json_refuses_fail_closed_and_legacy_v0_backs_up() {
    let tmp = TempDir::new().unwrap();

    // Future version 99 must fail closed.
    let future = json!({
        "schema_version": 99,
        "bot_id": "forge",
        "saved_at": "2027-01-01T00:00:00Z",
        "messages": [],
        "tool_cards": [],
        "workbench": {
            "diffs": [],
            "terminal_lines": [],
            "browser_screenshot_b64": null,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "reasoning_tokens": 0,
            "max_context_tokens": 16384,
            "tokens_per_sec": 0.0
        },
        "skills": {},
        "daily_actions": 0,
        "taint_state": { "status": "clean" },
        "was_waiting_approval": false
    });
    fs::write(
        tmp.path().join("session.json"),
        serde_json::to_string_pretty(&future).unwrap(),
    )
    .unwrap();
    let err = load_session(tmp.path()).expect_err("future session_version must fail closed");
    assert!(err.to_string().contains("schema_version 99"));

    // Legacy version 0 backs up before normalizing to current version.
    let mut legacy = future;
    legacy["schema_version"] = json!(0);
    fs::write(
        tmp.path().join("session.json"),
        serde_json::to_string_pretty(&legacy).unwrap(),
    )
    .unwrap();
    let loaded = load_session(tmp.path()).unwrap().unwrap();
    assert_eq!(loaded.schema_version, SESSION_SCHEMA_VERSION);

    let backups: Vec<_> = fs::read_dir(tmp.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("session.json.bak.")
        })
        .collect();
    assert!(!backups.is_empty(), "expected session.json.bak.<ts> backup");
}

#[test]
fn future_schedules_json_refuses_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let sched_path = tmp.path().join("schedules.json");
    let future = json!({
        "schema_version": SCHEDULES_SCHEMA_VERSION + 10,
        "saved_at": "2027-01-01T00:00:00Z",
        "schedules": []
    });
    fs::write(&sched_path, serde_json::to_string_pretty(&future).unwrap()).unwrap();

    let scheduler = Scheduler::new();
    let err = scheduler
        .set_persist_path(sched_path)
        .expect_err("future schedules.json schema_version must fail closed");
    assert!(err.to_string().contains("schema_version"));
}
