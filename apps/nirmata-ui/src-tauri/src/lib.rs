//! Thin Tauri v2 desktop wrapper for the Nirmata React frontend.
//!
//! All policy enforcement, sandboxing, and model inference live strictly inside
//! `nirmata-daemon`; this crate only hosts the local webview shell.

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .run(tauri::generate_context!())
        .expect("error while running Nirmata desktop shell");
}
