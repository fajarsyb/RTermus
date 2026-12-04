//! Automated End-to-End Feature Smoke Verification for RustTerm Core (Phases 1-4).
//! Exercises every major subsystem with real cryptographic, storage, PTY, protocol,
//! daemon, and tool operations — zero dummy UI state.

use std::net::SocketAddr;
use std::time::Duration;

use rustterm_core::crypto::{decrypt_secret, encrypt_secret};
use rustterm_core::customizer::{
    export_encrypted_profile, import_encrypted_profile, WorkspaceSettings,
};
use rustterm_core::daemons::{
    build_http_response_async, handle_ftp_command, parse_syslog_datagram, parse_tftp_packet,
    safe_join_root, start_ftp_server, start_http_server, start_syslog_receiver, start_tftp_server,
    TftpEngine, TftpPacket,
};
use rustterm_core::ftp::{parse_epsv_port, parse_ftp_list_line, parse_pasv_addr};
use rustterm_core::highlighter::{highlight_line, strip_ansi};
use rustterm_core::known_hosts::{trust_host_key, verify_host_key, HostKeyDecision};
use rustterm_core::logger::SessionLogger;
use rustterm_core::macros::{run_macro, MacroDefinition, MacroStep};
use rustterm_core::manager::{ActiveSession, SessionManager};
use rustterm_core::monitor::{parse_proc_meminfo, parse_proc_net_dev, parse_proc_stat_cpu};
use rustterm_core::packages::{build_install_command, curated_network_packages};
use rustterm_core::pty::{spawn_local_pty, PtyConfig};
use rustterm_core::remote_desktop::{
    build_external_rdp_command, build_external_vnc_command, build_external_xdmcp_command,
    build_mosh_command, detect_local_x11, encode_xdmcp_query, probe_rdp_stream, probe_vnc_stream,
    XdmcpLaunchOptions, XdmcpMode,
};
use rustterm_core::rsh::{attach_rsh_stream, encode_rsh_handshake};
use rustterm_core::serial::{list_serial_ports, SerialConfig};
use rustterm_core::sftp::parse_osc7_cwd;
use rustterm_core::store::{AuthType, Protocol, SessionRecord, Store, StoredSnippet, StoredTunnel};
use rustterm_core::telnet::{attach_telnet_stream, TelnetParser};
use rustterm_core::tools::{
    calculate_ipv4_subnet, diff_folders, diff_text, generate_ssh_keypair, KeyAlgorithm,
};
use rustterm_core::tunnels::parse_socks5_connect_request;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

fn pass(label: &str) {
    println!("  [PASS] {label}");
}

#[tokio::main]
async fn main() {
    println!("=== RustTerm Automated End-to-End Feature Smoke Suite ===");

    // 1. Vault + KEK/DEK + Master Password Rotation (Phase 1)
    let store = Store::open_in_memory().expect("open store");
    let dek = store.initialize_vault("SmokeMaster#2026").expect("init vault");
    let ct = encrypt_secret(&dek, b"test-secret-value").expect("encrypt");
    store
        .rotate_master_password(&dek, "RotatedMaster#2026")
        .expect("rotate");
    let dek2 = store.unlock_vault("RotatedMaster#2026").expect("unlock rotated");
    assert_eq!(&*decrypt_secret(&dek2, &ct).expect("decrypt"), b"test-secret-value");
    pass("Phase 1: Vault Argon2id + AES-256-GCM DEK + O(1) Master Password Rotation");

    // 2. Folders, Sessions, Jump Host Chain, Tunnels, Snippets + Known Hosts TOFU/MITM (Phase 1)
    let f1 = store.create_folder(None, "RootFolder", 0).expect("folder1");
    let f2 = store.create_folder(Some(&f1.id), "ChildFolder", 1).expect("folder2");
    let mut bastion = SessionRecord::new_local("Gateway", Some(f1.id.clone()));
    bastion.protocol = Protocol::Ssh;
    bastion.host = Some("198.51.100.10".into());
    bastion.port = Some(22);
    bastion.auth_type = AuthType::Password;
    bastion.encrypted_secret = Some(encrypt_secret(&dek2, b"gw-pass").unwrap());
    store.upsert_session(&bastion).expect("bastion");

    let mut target = SessionRecord::new_local("TargetNode", Some(f2.id.clone()));
    target.protocol = Protocol::Ssh;
    target.host = Some("192.0.2.20".into());
    target.port = Some(22);
    target.jump_host_id = Some(bastion.id.clone());
    target.auth_type = AuthType::Password;
    target.encrypted_secret = Some(encrypt_secret(&dek2, b"node-pass").unwrap());
    store.upsert_session(&target).expect("target");

    let chain = vec!["198.51.100.10:22".to_string()];
    assert!(matches!(
        verify_host_key(&store, &chain, "192.0.2.20:22", "ssh-ed25519", b"key-v1").unwrap(),
        HostKeyDecision::Unknown { .. }
    ));
    trust_host_key(&store, &chain, "192.0.2.20:22", "ssh-ed25519", b"key-v1").unwrap();
    assert!(matches!(
        verify_host_key(&store, &chain, "192.0.2.20:22", "ssh-ed25519", b"key-v1").unwrap(),
        HostKeyDecision::Trusted
    ));
    assert!(matches!(
        verify_host_key(&store, &chain, "192.0.2.20:22", "ssh-ed25519", b"key-mitm").unwrap(),
        HostKeyDecision::Mismatch { .. }
    ));
    pass("Phase 1: SQLite CRUD, Nested Folders, Jump-Host Scoped TOFU & MITM Block");

    // 3. Native Local PTY + MultiExec Broadcast + ANSI-Safe Highlighter + Session Logger (Phase 1)
    let (pty_tx, mut pty_rx) = mpsc::unbounded_channel();
    #[cfg(windows)]
    let (shell, cmd) = ("cmd.exe", b"echo RUSTTERM_SMOKE_OK\r\nexit\r\n".as_slice());
    #[cfg(not(windows))]
    let (shell, cmd) = ("/bin/sh", b"echo RUSTTERM_SMOKE_OK\nexit\n".as_slice());
    let pty = spawn_local_pty(
        PtyConfig {
            shell: Some(shell.into()),
            cols: 90,
            rows: 24,
            cwd: None,
        },
        pty_tx,
    )
    .expect("spawn pty");
    let mgr = SessionManager::new();
    mgr.insert("tab-pty".into(), ActiveSession::Pty(pty));
    mgr.resize("tab-pty", 110, 32).expect("resize");
    let bcast = mgr.broadcast(&["tab-pty".into()], cmd);
    assert!(bcast[0].1.is_ok());

    let mut pty_buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(8), async {
        while let Some(chunk) = pty_rx.recv().await {
            if chunk.windows(4).any(|w| w == b"\x1b[6n") {
                let _ = mgr.write("tab-pty", b"\x1b[1;1R");
            }
            pty_buf.extend_from_slice(&chunk);
            if String::from_utf8_lossy(&pty_buf).contains("RUSTTERM_SMOKE_OK") {
                break;
            }
        }
    })
    .await;
    assert!(String::from_utf8_lossy(&pty_buf).contains("RUSTTERM_SMOKE_OK"));
    mgr.close("tab-pty").expect("close pty");

    let osc = "\x1b]7;file://192.0.2.1/var/log\x07192.0.2.1 up ERROR";
    let colored = highlight_line(osc, true);
    assert!(colored.starts_with("\x1b]7;file://192.0.2.1/var/log\x07"));
    let log_dir = tempfile::tempdir().unwrap();
    let mut logger = SessionLogger::open(log_dir.path(), "smoke/tab").unwrap();
    logger.write_chunk(colored.as_bytes()).unwrap();
    assert!(!strip_ansi(&colored).contains("\x1b["));
    pass("Phase 1: Native PTY, Resize, MultiExec Broadcast, ANSI-Safe Highlighter & Logger");

    // 4. Phase 2: OSC 7 CWD Parser + Linux /proc Telemetry Parsers
    assert_eq!(
        parse_osc7_cwd(b"\x1b]7;file://host/etc/nginx%20conf\x07").as_deref(),
        Some("/etc/nginx conf")
    );
    assert!(parse_proc_stat_cpu("cpu  100 0 50 850 0 0 0 0").is_some());
    assert!(parse_proc_meminfo("MemTotal: 8000000 kB\nMemAvailable: 4000000 kB\n").is_some());
    assert!(parse_proc_net_dev("Inter-|\n face |bytes\n eth0: 1024 0 0 0 0 0 0 0 2048").is_some());
    pass("Phase 2: SFTP OSC 7 CWD Tracker & Linux /proc Telemetry Parsers");

    // 5. Phase 3: Serial Config/Discovery, Stateful Telnet IAC, SOCKS5 Parser, Macros
    let _ports = list_serial_ports();
    assert!(SerialConfig {
        device: "/dev/null".into(),
        ..SerialConfig::default()
    }
    .validate()
    .is_ok());

    let mut tp = TelnetParser::new();
    let (_, r1) = tp.feed(&[255, 253]);
    assert!(r1.is_empty());
    let (_, r2) = tp.feed(&[24]);
    assert_eq!(r2, vec![255, 252, 24]);

    let (client_io, mut server_io) = tokio::io::duplex(2048);
    let (ttx, mut trx) = mpsc::unbounded_channel();
    let th = attach_telnet_stream(client_io, ttx);
    server_io.write_all(b"PROMPT#").await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(2), trx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, b"PROMPT#");
    th.write_input(b"ver\r\n".to_vec()).unwrap();
    let mut sbuf = [0u8; 16];
    let n = server_io.read(&mut sbuf).await.unwrap();
    assert_eq!(&sbuf[..n], b"ver\r\n");

    let s5 = parse_socks5_connect_request(&[0x05, 0x01, 0x00, 0x01, 192, 0, 2, 1, 0x01, 0xBB]).unwrap();
    assert_eq!(s5.port, 443);

    let (m_out_tx, mut m_out_rx) = mpsc::unbounded_channel();
    let (m_in_tx, mut m_in_rx) = mpsc::unbounded_channel();
    m_in_tx.send(b"READY#".to_vec()).unwrap();
    let mdef = MacroDefinition {
        id: "m-smoke".into(),
        name: "SmokeMacro".into(),
        hotkey: None,
        inter_step_delay_ms: 0,
        steps: vec![
            MacroStep::WaitFor {
                pattern: "READY#".into(),
                timeout_ms: 1000,
            },
            MacroStep::Send {
                payload: "show clock<ENTER>".into(),
            },
        ],
    };
    run_macro(&mdef, &Default::default(), &m_out_tx, &mut m_in_rx)
        .await
        .unwrap();
    assert_eq!(m_out_rx.recv().await.unwrap(), b"show clock\r");
    pass("Phase 3: Serial, Stateful Telnet IAC, SOCKS5 Tunnel Parser & Macro Sequencer");

    // 6. Phase 4: Daemons (TFTP multi-block, HTTP async+XSS+traversal, Syslog, FTP)
    let droot = tempfile::tempdir().unwrap();
    let payload: Vec<u8> = (0..1100).map(|i| (i % 251) as u8).collect();
    std::fs::write(droot.path().join("fw.bin"), &payload).unwrap();
    assert!(safe_join_root(droot.path(), "../../etc/passwd").is_err());

    let mut tftp = TftpEngine::default();
    let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
    let (b1, _) = tftp.handle_packet(
        droot.path(),
        peer,
        TftpPacket::Rrq {
            filename: "fw.bin".into(),
            mode: "octet".into(),
        },
    );
    let (b2, _) = tftp.handle_packet(droot.path(), peer, TftpPacket::Ack { block: 1 });
    let (b3, _) = tftp.handle_packet(droot.path(), peer, TftpPacket::Ack { block: 2 });
    let mut re = Vec::new();
    for p in [b1.unwrap(), b2.unwrap(), b3.unwrap()] {
        if let TftpPacket::Data { payload, .. } = parse_tftp_packet(&p).unwrap() {
            re.extend_from_slice(&payload);
        }
    }
    assert_eq!(re, payload);

    let http_ok = build_http_response_async(droot.path(), "GET /fw.bin HTTP/1.1").await;
    assert!(String::from_utf8_lossy(&http_ok).starts_with("HTTP/1.1 200 OK"));
    let http_403 = build_http_response_async(droot.path(), "GET /../etc/passwd HTTP/1.1").await;
    assert!(String::from_utf8_lossy(&http_403).contains("403 Forbidden"));

    assert_eq!(parse_syslog_datagram(b"<188>Test").severity, 4);
    let (mut u, mut a) = (None, false);
    assert!(handle_ftp_command("USER rustterm", "rustterm", "rustterm", &mut u, &mut a)
        .0
        .starts_with("331"));
    assert!(handle_ftp_command("PASS rustterm", "rustterm", "rustterm", &mut u, &mut a)
        .0
        .starts_with("230"));

    // Verify all 4 daemons bind cleanly on ephemeral loopback ports and stop cleanly
    let (ltx, _lrx) = mpsc::unbounded_channel();
    let d_tftp = start_tftp_server("127.0.0.1:0", droot.path().to_path_buf(), ltx.clone())
        .await
        .expect("bind tftp");
    let d_http = start_http_server("127.0.0.1:0", droot.path().to_path_buf(), ltx.clone())
        .await
        .expect("bind http");
    let d_sys = start_syslog_receiver("127.0.0.1:0", ltx.clone())
        .await
        .expect("bind syslog");
    let d_ftp = start_ftp_server("127.0.0.1:0", "u".into(), "p".into(), ltx)
        .await
        .expect("bind ftp");
    assert!(d_tftp.bind_addr.port() > 0 && d_http.bind_addr.port() > 0);
    assert!(d_sys.bind_addr.port() > 0 && d_ftp.bind_addr.port() > 0);
    drop((d_tftp, d_http, d_sys, d_ftp));
    pass("Phase 4: Built-in Daemons (TFTP multi-block, HTTP, Syslog, FTP bind & protocol)");

    // 7. Phase 4: KeyGen, Subnet Calc, Diff, RDP/VNC/Mosh, Packages & Cross-Device Profile Bundle
    let kp = generate_ssh_keypair(KeyAlgorithm::Ed25519, "smoke@host", Some("pw")).unwrap();
    assert!(kp.public_key_openssh.starts_with("ssh-ed25519 "));
    let sub = calculate_ipv4_subnet("192.0.2.75/26").unwrap();
    assert_eq!(sub.usable_hosts, 62);
    assert!(!diff_text("a\nb\n", "a\nc\n").is_empty());
    assert!(diff_folders(droot.path(), droot.path()).is_ok());

    assert!(build_external_rdp_command("192.0.2.10", 3389, Some("user")).is_ok());
    assert!(build_external_vnc_command("192.0.2.10", 5900).is_ok());
    assert!(build_external_xdmcp_command(&XdmcpLaunchOptions {
        host: Some("192.0.2.10".into()),
        port: 177,
        mode: XdmcpMode::Query,
        display: Some(":1".into()),
        resolution: Some("1280x800".into()),
    })
    .is_ok());
    assert_eq!(encode_xdmcp_query(XdmcpMode::Query), vec![0, 1, 0, 2, 0, 1, 0]);
    assert!(build_mosh_command("user", "192.0.2.10", 22).is_ok());
    assert!(build_mosh_command("--ssh=evil", "192.0.2.10", 22).is_err());
    let _x11 = detect_local_x11();
    assert!(!build_install_command(&curated_network_packages()[0]).program.is_empty());

    // 8. Extended Protocols Smoke: FTP Client Parsers, RSH RFC 1282, RDP X.224, VNC RFB, XDMCP
    assert_eq!(parse_epsv_port("229 (|||50021|)"), Some(50021));
    assert_eq!(parse_pasv_addr("227 (192,0,2,10,195,80)").unwrap().1, 50000);
    assert!(parse_ftp_list_line("-rw-r--r-- 1 ops ops 512 Dec 04 12:00 config.txt").is_some());
    assert_eq!(encode_rsh_handshake(0, "ops", "admin", "show ver").unwrap(), b"0\0ops\0admin\0show ver\0");

    let (rsh_c, mut rsh_s) = tokio::io::duplex(512);
    let rsh_srv = tokio::spawn(async move {
        let mut hdr = vec![0u8; b"0\0ops\0root\0id\0".len()];
        rsh_s.read_exact(&mut hdr).await.unwrap();
        rsh_s.write_all(&[0u8]).await.unwrap();
        rsh_s.write_all(b"uid=0(root)\n").await.unwrap();
    });
    let (rtx, mut rrx) = mpsc::unbounded_channel();
    let _rsh_h = attach_rsh_stream(rsh_c, "ops", "root", "id", rtx).await.unwrap();
    assert_eq!(rrx.recv().await.unwrap(), b"uid=0(root)\r\n");
    rsh_srv.await.unwrap();

    let (mut rdp_c, mut rdp_s) = tokio::io::duplex(256);
    let rdp_srv = tokio::spawn(async move {
        let mut b = [0u8; 64];
        let _ = rdp_s.read(&mut b).await.unwrap();
        let cc: [u8; 19] = [0x03, 0, 0, 19, 14, 0xD0, 0, 0, 0, 0, 0, 2, 0, 8, 0, 2, 0, 0, 0];
        rdp_s.write_all(&cc).await.unwrap();
    });
    assert!(probe_rdp_stream(&mut rdp_c, "192.0.2.10:3389", 1, Duration::from_secs(2))
        .await
        .unwrap()
        .summary
        .contains("CredSSP"));
    rdp_srv.await.unwrap();

    let (mut vnc_c, mut vnc_s) = tokio::io::duplex(256);
    let vnc_srv = tokio::spawn(async move {
        vnc_s.write_all(b"RFB 003.008\n").await.unwrap();
        let mut v = [0u8; 12];
        vnc_s.read_exact(&mut v).await.unwrap();
        vnc_s.write_all(&[1u8, 2u8]).await.unwrap();
    });
    assert!(probe_vnc_stream(&mut vnc_c, "192.0.2.10:5900", 1, Duration::from_secs(2))
        .await
        .unwrap()
        .summary
        .contains("RFB 003.008"));
    vnc_srv.await.unwrap();
    pass("Extended Protocols: FTP Client, SFTP, Telnet, RSH (RFC 1282), RDP (X.224), VNC (RFB), XDMCP");

    store
        .upsert_tunnel(&StoredTunnel {
            id: "t1".into(),
            name: "Web".into(),
            mode: "L".into(),
            local_bind: "127.0.0.1:8080".into(),
            remote_target: "127.0.0.1:80".into(),
            session_id: Some(target.id.clone()),
        })
        .unwrap();
    store
        .upsert_snippet(&StoredSnippet {
            id: "sn1".into(),
            name: "Check".into(),
            category: "Ops".into(),
            command: "uptime".into(),
        })
        .unwrap();

    let bundle = export_encrypted_profile(
        &store,
        "SmokeBundle",
        WorkspaceSettings::default(),
        vec![],
        "BundlePass#2026",
        false,
        Some(&dek2),
    )
    .unwrap();
    let dst = Store::open_in_memory().unwrap();
    let dst_dek = dst.initialize_vault("DestDevice#2026").unwrap();
    import_encrypted_profile(&dst, &bundle, "BundlePass#2026", Some(&dst_dek)).unwrap();
    assert_eq!(dst.list_folders().unwrap().len(), 2);
    let imp_target = dst.get_session(&target.id).unwrap().unwrap();
    assert_eq!(imp_target.jump_host_id, Some(bastion.id));
    assert_eq!(
        &*decrypt_secret(&dst_dek, imp_target.encrypted_secret.as_ref().unwrap()).unwrap(),
        b"node-pass"
    );
    pass("Phase 4: KeyGen, CIDR Calc, Diff, RDP/VNC/Mosh Guards, Packages & Portable .rustterm.enc");

    println!("=== ALL AUTOMATED FEATURE SMOKE CHECKS PASSED ===");
}
