//! Diagnostic probe exercising `rustterm_core::ssh::connect_ssh` and `SftpClient::open_from_ssh`
//! against a live SSH server configured strictly via environment variables:
//!   SSH_HOST, SSH_PORT (default 22), SSH_USER, SSH_PASS

use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustterm_core::ssh::{connect_ssh, SshAuth, SshConnectParams, SshEvent};
use rustterm_core::store::Store;
use tokio::sync::mpsc;

#[tokio::main]
async fn main() {
    let host = std::env::var("SSH_HOST").expect("set SSH_HOST");
    let port: u16 = std::env::var("SSH_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(22);
    let username = std::env::var("SSH_USER").expect("set SSH_USER");
    let password = std::env::var("SSH_PASS").expect("set SSH_PASS");

    let store = Arc::new(Mutex::new(Store::open_in_memory().expect("in-memory store")));
    let (trust_tx, trust_rx) = mpsc::unbounded_channel();
    let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();

    // Auto-approve first-connect TOFU for this diagnostic probe while printing real SHA-256 fingerprint
    let trust_responder = trust_tx.clone();
    let collector = tokio::spawn(async move {
        let mut output = Vec::new();
        while let Some(ev) = ev_rx.recv().await {
            match ev {
                SshEvent::HostKeyPrompt {
                    host_port,
                    key_type,
                    fingerprint,
                    ..
                } => {
                    println!("[TOFU] Host={host_port} KeyType={key_type} Fingerprint={fingerprint}");
                    let _ = trust_responder.send(true);
                }
                SshEvent::HostKeyMismatch {
                    host_port,
                    expected,
                    actual,
                    ..
                } => {
                    eprintln!("[MITM] Host={host_port} Expected={expected} Actual={actual}");
                }
                SshEvent::Connected { host_port } => {
                    println!("[SSH] Connected to {host_port}");
                }
                SshEvent::Output(bytes) => {
                    let s = String::from_utf8_lossy(&bytes);
                    print!("{s}");
                    use std::io::Write;
                    let _ = std::io::stdout().flush();
                    output.extend_from_slice(&bytes);
                }
                SshEvent::Disconnected { reason } => {
                    println!("[SSH] Disconnected: {reason}");
                    break;
                }
            }
        }
        output
    });

    let legacy_compat = std::env::var("SSH_LEGACY").map(|v| v == "1" || v == "true").unwrap_or(false);
    let params = SshConnectParams {
        host: host.clone(),
        port,
        username: username.clone(),
        auth: SshAuth::Password(password),
        cols: 100,
        rows: 30,
        keepalive_secs: 15,
        legacy_compat,
        jump_hosts: vec![],
    };

    println!("[PROBE] Connecting to {username}@{host}:{port}...");
    let handle = match tokio::time::timeout(
        Duration::from_secs(15),
        connect_ssh(params, Arc::clone(&store), trust_rx, ev_tx),
    )
    .await
    {
        Ok(Ok(h)) => h,
        Ok(Err(e)) => {
            eprintln!("[ERROR] SSH connect failed: {e}");
            std::process::exit(1);
        }
        Err(_) => {
            eprintln!("[ERROR] SSH connect timed out after 15s");
            std::process::exit(2);
        }
    };

    tokio::time::sleep(Duration::from_secs(1)).await;
    println!("\n[PROBE] Sending 'show version\\r'...");
    let _ = handle.write_input(b"show version\r".to_vec());
    tokio::time::sleep(Duration::from_secs(3)).await;
    println!("\n[PROBE] Sending 'q'...");
    let _ = handle.write_input(b"q".to_vec());
    tokio::time::sleep(Duration::from_secs(1)).await;
    handle.disconnect();

    let _ = tokio::time::timeout(Duration::from_secs(2), collector).await;
    println!("\n[DONE]");

    // Verify TOFU saved the host key into SQLite known_hosts
    let kh = store.lock().unwrap().list_known_hosts().unwrap();
    println!("[KNOWN_HOSTS] {} record(s) persisted", kh.len());
}
