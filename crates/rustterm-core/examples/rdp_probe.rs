//! Diagnostic probe exercising `rustterm_core::remote_desktop::probe_rdp` and
//! `rustterm_core::remote_viewer::run_rdp_viewer` against a live RDP server
//! configured strictly via environment variables:
//!   RDP_HOST, RDP_PORT (default 3389), RDP_USER, RDP_PASS (optional), RDP_DOMAIN (optional)

use std::time::Duration;

use rustterm_core::remote_desktop::probe_rdp;
use rustterm_core::remote_viewer::{
    format_colon_fingerprint, run_rdp_viewer, RdpViewerParams, ViewerEvent, ViewerInputEvent,
};
use tokio::sync::mpsc;

async fn run_once(params: RdpViewerParams) -> (Option<String>, bool, usize, Option<String>) {
    let (in_tx, in_rx) = mpsc::channel::<ViewerInputEvent>(64);
    let (ev_tx, mut ev_rx) = mpsc::channel::<ViewerEvent>(64);

    let task = tokio::spawn(async move {
        run_rdp_viewer(params, in_rx, ev_tx).await;
    });

    let mut cert_hex: Option<String> = None;
    let mut connected = false;
    let mut frames = 0usize;
    let mut last_err: Option<String> = None;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            let _ = in_tx.send(ViewerInputEvent::Disconnect).await;
            break;
        }
        match tokio::time::timeout(deadline - now, ev_rx.recv()).await {
            Ok(Some(ev)) => match ev {
                ViewerEvent::Status(msg) => println!("  [STATUS] {msg}"),
                ViewerEvent::CertVerifyRequired {
                    host_port,
                    sha256_hex,
                } => {
                    println!(
                        "  [TOFU] First-connect TLS cert for {host_port}: {}",
                        format_colon_fingerprint(&sha256_hex)
                    );
                    cert_hex = Some(sha256_hex);
                }
                ViewerEvent::CertMismatch {
                    host_port,
                    expected,
                    actual,
                } => {
                    println!(
                        "  [CERT_MISMATCH] {host_port} expected={} actual={}",
                        format_colon_fingerprint(&expected),
                        format_colon_fingerprint(&actual)
                    );
                    last_err = Some("Certificate mismatch".into());
                }
                ViewerEvent::Connected { width, height } => {
                    println!("  [CONNECTED] Embedded RDP desktop ready: {width}x{height}");
                    connected = true;
                }
                ViewerEvent::Resized { width, height } => {
                    println!("  [RESIZED] {width}x{height}");
                }
                ViewerEvent::FrameUpdate {
                    x,
                    y,
                    width,
                    height,
                    rgba,
                } => {
                    frames += 1;
                    if frames <= 3 {
                        println!(
                            "  [FRAME #{frames}] rect=({x},{y} {width}x{height}) bytes={}",
                            rgba.len()
                        );
                    }
                    if frames >= 3 {
                        let _ = in_tx.send(ViewerInputEvent::Disconnect).await;
                        break;
                    }
                }
                ViewerEvent::FrameCopy {
                    src_x,
                    src_y,
                    dst_x,
                    dst_y,
                    width,
                    height,
                } => {
                    println!(
                        "  [FRAME_COPY] ({src_x},{src_y}) -> ({dst_x},{dst_y}) {width}x{height}"
                    );
                }
                ViewerEvent::ClipboardText(text) => {
                    println!("  [CLIPBOARD] received {} byte(s)", text.len());
                }
                ViewerEvent::Error(e) => {
                    println!("  [ERROR] {e}");
                    last_err = Some(e);
                }
                ViewerEvent::Disconnected => {
                    println!("  [DISCONNECTED]");
                    break;
                }
            },
            Ok(None) | Err(_) => {
                let _ = in_tx.send(ViewerInputEvent::Disconnect).await;
                break;
            }
        }
    }

    let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    (cert_hex, connected, frames, last_err)
}

#[tokio::main]
async fn main() {
    let host = std::env::var("RDP_HOST").expect("set RDP_HOST");
    let port: u16 = std::env::var("RDP_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(3389);
    let username = std::env::var("RDP_USER").expect("set RDP_USER");
    let password = std::env::var("RDP_PASS").unwrap_or_default();
    let domain = std::env::var("RDP_DOMAIN")
        .ok()
        .filter(|d| !d.trim().is_empty());

    println!("=== [1/3] RDP X.224 Handshake Probe ({host}:{port}) ===");
    match probe_rdp(&host, port, 4000).await {
        Ok(res) => {
            println!("  Reachable: {} (RTT: {}ms)", res.reachable, res.rtt_ms);
            println!("  Summary:   {}", res.summary);
            for d in res.details {
                println!("  Detail:    {d}");
            }
        }
        Err(e) => {
            eprintln!("  [FAIL] probe_rdp: {e}");
            std::process::exit(1);
        }
    }

    println!("\n=== [2/3] Embedded Viewer Phase 1: TLS TOFU Certificate Discovery ===");
    let (cert_hex, connected1, frames1, err1) = run_once(RdpViewerParams {
        host: host.clone(),
        port,
        username: username.clone(),
        password: password.clone(),
        domain: domain.clone(),
        width: 1280,
        height: 800,
        trusted_cert_sha256: None,
    })
    .await;

    let Some(trusted_hex) = cert_hex else {
        println!("  Result: connected={connected1} frames={frames1} err={err1:?}");
        return;
    };

    println!("\n=== [3/3] Embedded Viewer Phase 2: Pinning TLS Cert & Connecting ({username}@{host}:{port}) ===");
    let (_, connected2, frames2, err2) = run_once(RdpViewerParams {
        host,
        port,
        username,
        password,
        domain,
        width: 1280,
        height: 800,
        trusted_cert_sha256: Some(trusted_hex),
    })
    .await;

    println!("\n=== SUMMARY ===");
    println!("  Connected: {connected2}");
    println!("  Frames:    {frames2}");
    if let Some(e) = err2 {
        println!("  LastNote:  {e}");
    }
}
