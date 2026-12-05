//! RTermus Tauri v2 Desktop Application Shell.

pub mod commands;

use std::time::Duration;

use tauri::{Emitter, Manager};

use crate::commands::AppState;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let state = AppState::open_default().expect("failed to initialize RTermus local vault store");

    tauri::Builder::default()
        .manage(state)
        .setup(|app| {
            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(30));
                loop {
                    interval.tick().await;
                    let state = handle.state::<AppState>();
                    if state.check_idle_autolock() {
                        let _ = handle.emit("vault:locked", ());
                    }
                }
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            // Phase 1: Vault, Folders, Sessions, KnownHosts, PTY, SSHv2
            commands::vault_status,
            commands::vault_init,
            commands::vault_unlock,
            commands::vault_lock,
            commands::vault_rotate_password,
            commands::set_vault_timeout_minutes,
            commands::get_app_settings,
            commands::save_app_settings,
            commands::list_folders,
            commands::create_folder,
            commands::delete_folder,
            commands::list_sessions,
            commands::search_sessions,
            commands::upsert_session,
            commands::delete_session,
            commands::clone_session,
            commands::move_session_to_folder,
            commands::list_known_hosts,
            commands::remove_known_host,
            commands::open_local_tab,
            commands::open_ssh_tab,
            commands::open_sftp_tab,
            commands::open_ftp_tab,
            commands::open_rsh_tab,
            commands::respond_host_key,
            commands::tab_write,
            commands::tab_broadcast,
            commands::tab_resize,
            commands::tab_close,
            // Phase 2: Multiplexed & Standalone SFTP + FTP Client + Local FS + Streaming Transfers
            commands::local_default_dirs,
            commands::local_list_dir,
            commands::sftp_list_dir,
            commands::sftp_read_text,
            commands::sftp_write_text,
            commands::sftp_mkdir,
            commands::sftp_rename,
            commands::sftp_delete_file,
            commands::sftp_delete_dir,
            commands::sftp_delete_dir_recursive,
            commands::sftp_chmod,
            commands::sftp_upload_file,
            commands::sftp_download_file,
            commands::sftp_upload_bytes,
            commands::ftp_list_dir,
            commands::ftp_read_text,
            commands::ftp_write_text,
            commands::ftp_mkdir,
            commands::ftp_rename,
            commands::ftp_delete_file,
            commands::ftp_delete_dir,
            commands::ftp_delete_dir_recursive,
            commands::ftp_chmod,
            commands::ftp_upload_file,
            commands::ftp_download_file,
            commands::ftp_upload_bytes,
            commands::ftp_raw_command,
            commands::cancel_file_transfer,
            // Phase 3: Serial, Telnet, Tunnels, Snippets
            commands::list_serial_ports,
            commands::open_serial_tab,
            commands::open_telnet_tab,
            commands::list_tunnels,
            commands::upsert_tunnel,
            commands::delete_tunnel,
            commands::start_tunnel,
            commands::stop_tunnel,
            commands::list_snippets,
            commands::upsert_snippet,
            commands::delete_snippet,
            commands::list_macros,
            commands::upsert_macro,
            commands::delete_macro,
            commands::run_macro_on_tabs,
            commands::cancel_macro_run,
            // Phase 4: Daemons, KeyGen, Subnet/Scanner, Diff, X11, Packages, Customizer
            commands::start_daemon,
            commands::stop_daemon,
            commands::generate_ssh_key,
            commands::calculate_subnet,
            commands::scan_subnet,
            commands::diff_text_cmd,
            commands::detect_x11,
            commands::detect_remote_client_cmd,
            commands::probe_remote_desktop,
            commands::launch_remote_desktop,
            commands::open_rdp_viewer,
            commands::open_vnc_viewer,
            commands::remote_viewer_mouse,
            commands::remote_viewer_key,
            commands::remote_viewer_special_key,
            commands::remote_viewer_type_text,
            commands::remote_viewer_release_modifiers,
            commands::remote_viewer_clipboard_push,
            commands::remote_viewer_set_auto_sync,
            commands::remote_viewer_disconnect,
            commands::list_packages,
            commands::export_profile_bundle,
            commands::export_profile_to_file,
            commands::import_profile_from_content,
            commands::import_profile_bundle,
        ])
        .run(tauri::generate_context!())
        .expect("error while running RTermus Tauri application");
}
