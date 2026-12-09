//! LogMind desktop shell (Tauri 2). The WebView talks to the engine through exactly one IPC
//! command, `api`, which forwards to the versioned, allow-listed `Service::call` dispatcher.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use logmind_core::service::Service;
use serde_json::Value;
use std::sync::Arc;
use tauri::{Manager, State};

#[tauri::command]
async fn api(
    state: State<'_, Arc<Service>>,
    method: String,
    params: Value,
) -> Result<Value, String> {
    if method.len() > 64 || !method.starts_with("v1.") {
        return Err("unknown method".into());
    }
    let svc = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || svc.call(&method, params))
        .await
        .map_err(|_| "internal error".to_string())
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let dir = app.path().app_data_dir()?;
            let svc = Service::new(&dir)
                .map_err(|e| format!("cannot open data directory {}: {}", dir.display(), e))?;
            app.manage(Arc::new(svc));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![api])
        .build(tauri::generate_context!())
        .expect("failed to start LogMind")
        .run(|handle, event| {
            if let tauri::RunEvent::ExitRequested { .. } = event {
                if let Some(s) = handle.try_state::<Arc<Service>>() {
                    s.shutdown();
                }
            }
        });
}
