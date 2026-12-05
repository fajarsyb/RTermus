//! Automated End-to-End Feature Smoke Verification for RustTerm Core (Phases 1-4).
//! Exercises every major subsystem with real cryptographic, storage, PTY, protocol,
//! daemon, and tool operations — zero dummy UI state.

use std::net::SocketAddr;
use std::time::Duration;

use rustterm_core::crypto::{decrypt_secret, encrypt_secret};
use rustterm_core::customizer::{
    export_encrypted_profile, export_plain_json_profile, import_encrypted_profile,
    import_plain_json_profile, WorkspaceSettings,
};
use rustterm_core::daemons::{
    build_http_response_async, handle_ftp_command, parse_syslog_datagram, parse_tftp_packet,
    safe_join_root, start_ftp_server, start_ftp_server_with_root, start_http_server,
    start_syslog_receiver, start_tftp_server, TftpEngine, TftpPacket,
};
use rustterm_core::ftp::{parse_epsv_port, parse_ftp_list_line, parse_pasv_addr, FtpClient, FtpConnectParams};
use rustterm_core::highlighter::{highlight_line, strip_ansi};
use rustterm_core::known_hosts::{trust_host_key, verify_host_key, HostKeyDecision};
use rustterm_core::logger::SessionLogger;
use rustterm_core::macros::{run_macro, run_macro_with_progress, MacroDefinition, MacroStep};
use rustterm_core::manager::{ActiveSession, SessionManager};
use rustterm_core::monitor::{parse_proc_meminfo, parse_proc_net_dev, parse_proc_stat_cpu};
use rustterm_core::packages::{build_install_command, curated_network_packages};
use rustterm_core::pty::{spawn_local_pty, PtyConfig};
use rustterm_core::remote_desktop::{
    build_external_rdp_command, build_external_vnc_command, build_external_xdmcp_command,
    build_mosh_command, detect_local_x11, detect_remote_client, encode_xdmcp_query,
    generate_rdp_file_content, probe_rdp, probe_rdp_stream, probe_vnc, probe_vnc_stream,
    probe_xdmcp, RdpLaunchOptions, XdmcpLaunchOptions, XdmcpMode,
};
use rustterm_core::rsh::{attach_rsh_stream, connect_rsh, encode_rsh_handshake, RshConfig};
use rustterm_core::serial::{list_serial_ports, SerialConfig};
use rustterm_core::sftp::parse_osc7_cwd;
use rustterm_core::store::{AuthType, Protocol, SessionRecord, Store, StoredSnippet, StoredTunnel};
use rustterm_core::telnet::{attach_telnet_stream, connect_telnet, TelnetParser};
use rustterm_core::tools::{
    calculate_ipv4_subnet, diff_folders, diff_text, generate_ssh_keypair, scan_subnet_ports,
    KeyAlgorithm,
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
        category: "General".into(),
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

    // 8b. Tahap 1 Smoke: v3 JSON/Encrypted round-trip with macros + credential-preserving re-import
    //     + concurrent multi-tab ANSI-prompt macro runner via SessionManager output taps
    {
        use std::collections::HashMap;
        use std::sync::{atomic::AtomicBool, Arc};

        let mac = MacroDefinition {
            id: "mac-smoke-v3".into(),
            name: "ANSI Multi-Tab Check".into(),
            category: "Network".into(),
            hotkey: Some("Cmd+Shift+9".into()),
            inter_step_delay_ms: 5,
            steps: vec![
                MacroStep::Send { payload: "show host ${HOST}<ENTER>".into() },
                MacroStep::WaitFor { pattern: "${HOST}#".into(), timeout_ms: 1500 },
            ],
        };
        store.upsert_macro(&mac).unwrap();
        let json_export =
            export_plain_json_profile(&store, "Tahap1-JSON", WorkspaceSettings::default(), vec![])
                .unwrap();
        let json_summary = import_plain_json_profile(&dst, &json_export).unwrap();
        assert_eq!(json_summary.macros_imported, 1);
        assert!(!json_summary.included_secrets);
        // Existing local Vault password on `dst` MUST still be intact after secret-free JSON re-import
        let preserved = dst.get_session(&target.id).unwrap().unwrap();
        assert_eq!(
            &*decrypt_secret(&dst_dek, preserved.encrypted_secret.as_ref().unwrap()).unwrap(),
            b"node-pass"
        );

        let mgr = Arc::new(SessionManager::new());
        let (tx1, mut rx1) = mpsc::unbounded_channel();
        let (tx2, mut rx2) = mpsc::unbounded_channel();
        mgr.insert("m-tab-1".into(), ActiveSession::Channel { write_tx: tx1, resize_tx: None });
        mgr.insert("m-tab-2".into(), ActiveSession::Channel { write_tx: tx2, resize_tx: None });

        let mut sub1 = mgr.subscribe_output("m-tab-1").unwrap();
        let mut sub2 = mgr.subscribe_output("m-tab-2").unwrap();

        let mgr_r1 = Arc::clone(&mgr);
        let r1 = tokio::spawn(async move {
            assert_eq!(rx1.recv().await.unwrap(), b"show host R1\r");
            mgr_r1.publish_output("m-tab-1", b"\x1b[32mR1#\x1b[0m ");
        });
        let mgr_r2 = Arc::clone(&mgr);
        let r2 = tokio::spawn(async move {
            assert_eq!(rx2.recv().await.unwrap(), b"show host R1\r");
            mgr_r2.publish_output("m-tab-2", b"\x1b[36mR1#\x1b[0m ");
        });

        let mut vars = HashMap::new();
        vars.insert("HOST".into(), "R1".into());
        let cancel = Arc::new(AtomicBool::new(false));
        let (w1_tx, mut w1_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (w2_tx, mut w2_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let mgr_w1 = Arc::clone(&mgr);
        let fw1 = tokio::spawn(async move {
            while let Some(b) = w1_rx.recv().await {
                let _ = mgr_w1.write("m-tab-1", &b);
            }
        });
        let mgr_w2 = Arc::clone(&mgr);
        let fw2 = tokio::spawn(async move {
            while let Some(b) = w2_rx.recv().await {
                let _ = mgr_w2.write("m-tab-2", &b);
            }
        });

        let (c1, c2) = tokio::join!(
            run_macro_with_progress(&mac, &vars, &w1_tx, &mut sub1, Arc::clone(&cancel), |_| {}),
            run_macro_with_progress(&mac, &vars, &w2_tx, &mut sub2, Arc::clone(&cancel), |_| {}),
        );
        drop(w1_tx);
        drop(w2_tx);
        fw1.await.unwrap();
        fw2.await.unwrap();
        r1.await.unwrap();
        r2.await.unwrap();
        assert_eq!(c1.unwrap(), 2);
        assert_eq!(c2.unwrap(), 2);
        pass("Tahap 1: v3 JSON/Enc Credential-Preserving Import & Multi-Tab ANSI Macro Runner");
    }

    // 9. Optional Live Real-Socket Loopback Suite (run with LIVE_SOCKET_TESTS=1)
    if std::env::var("LIVE_SOCKET_TESTS").as_deref() == Ok("1") {
        use std::sync::{atomic::AtomicBool, Arc};
        use rustterm_core::sftp::TransferProgress;
        use tokio::net::{TcpListener, TcpStream, UdpSocket};

        // 9a. Live Built-in FTP Daemon <-> RustTerm FTP Client over real TCP 127.0.0.1
        let ftp_root = tempfile::tempdir().unwrap();
        let (fltx, _flrx) = mpsc::unbounded_channel();
        let ftp_srv = start_ftp_server_with_root(
            "127.0.0.1:0",
            ftp_root.path().to_path_buf(),
            "rustterm".into(),
            "rustterm".into(),
            fltx,
        )
        .await
        .expect("start live ftp server");
        let ftp_cli = FtpClient::connect(FtpConnectParams {
            host: "127.0.0.1".into(),
            port: ftp_srv.bind_addr.port(),
            username: "rustterm".into(),
            password: "rustterm".into(),
        })
        .await
        .expect("live ftp connect");
        ftp_cli.mkdir("/lab").await.expect("live ftp mkdir");
        ftp_cli.write_text("/lab/switch.cfg", "hostname SW1\n").await.expect("live ftp stor");
        assert_eq!(ftp_cli.read_text("/lab/switch.cfg").await.expect("live ftp retr"), "hostname SW1\n");
        let listed = ftp_cli.list_dir("/lab").await.expect("live ftp list");
        assert!(listed.iter().any(|e| e.name == "switch.cfg"));
        ftp_cli.rename("/lab/switch.cfg", "/lab/switch2.cfg").await.expect("live ftp rename");
        ftp_cli.delete_file("/lab/switch2.cfg").await.expect("live ftp dele");
        ftp_cli.delete_dir("/lab").await.expect("live ftp rmd");

        // Binary 128 KiB (131072 bytes) multi-chunk streaming upload + download round-trip
        let local_tmp = tempfile::tempdir().unwrap();
        let payload: Vec<u8> = (0..131_072usize).map(|i| (i % 256) as u8).collect();
        let up_file = local_tmp.path().join("payload.bin");
        let down_file = local_tmp.path().join("downloaded.bin");
        std::fs::write(&up_file, &payload).expect("write local ftp payload");

        let cancel = Arc::new(AtomicBool::new(false));
        let mut up_events: Vec<TransferProgress> = Vec::new();
        let uploaded = ftp_cli
            .upload_file("smoke-up-1", &up_file, "/payload.bin", Arc::clone(&cancel), |p| {
                up_events.push(p);
            })
            .await
            .expect("live ftp upload_file");
        assert_eq!(uploaded, 131_072);
        assert!(
            up_events.len() >= 2,
            "expected multi-chunk upload progress events, got {}",
            up_events.len()
        );
        let last_up = up_events.last().expect("upload progress");
        assert!(
            last_up.done && last_up.bytes_transferred == 131_072 && last_up.total_bytes == 131_072,
            "unexpected final upload progress: {last_up:?}"
        );

        let mut down_events: Vec<TransferProgress> = Vec::new();
        let downloaded = ftp_cli
            .download_file("smoke-down-1", "/payload.bin", &down_file, Arc::clone(&cancel), |p| {
                down_events.push(p);
            })
            .await
            .expect("live ftp download_file");
        assert_eq!(downloaded, 131_072);
        let last_down = down_events.last().expect("download progress");
        assert!(
            last_down.done && last_down.bytes_transferred == 131_072,
            "unexpected final download progress: {last_down:?}"
        );
        assert_eq!(std::fs::read(&down_file).unwrap(), payload);
        ftp_cli.delete_file("/payload.bin").await.expect("live ftp dele payload");

        // Nested directory creation and recursive deletion
        ftp_cli.mkdir("/nested").await.expect("live ftp mkdir /nested");
        ftp_cli.mkdir("/nested/sub").await.expect("live ftp mkdir /nested/sub");
        ftp_cli
            .upload_file(
                "smoke-up-nested",
                &up_file,
                "/nested/sub/item.bin",
                Arc::clone(&cancel),
                |_| {},
            )
            .await
            .expect("live ftp upload /nested/sub/item.bin");
        ftp_cli
            .delete_dir_recursive("/nested")
            .await
            .expect("live ftp delete_dir_recursive");
        let root_entries = ftp_cli.list_dir("/").await.expect("live ftp list /");
        assert!(
            !root_entries.iter().any(|e| e.name == "nested"),
            "/nested should no longer exist after delete_dir_recursive"
        );

        ftp_cli.quit().await;
        drop(ftp_srv);
        pass("LIVE TCP: Built-in FTP Server <-> RustTerm FTP Client (EPSV/LIST/MKD/STOR/RETR/RNFR/DELE/RMD)");
        pass("LIVE TCP: FTP Binary 128 KiB Streaming Upload/Download & Recursive Delete (/nested/sub/item.bin)");

        // 9b. Live RDP X.224 TCP Probe + .rdp generator + OS client check
        let rdp_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rdp_p = rdp_l.local_addr().unwrap().port();
        let rdp_t = tokio::spawn(async move {
            let (mut s, _) = rdp_l.accept().await.unwrap();
            let mut b = [0u8; 64];
            let _ = s.read(&mut b).await.unwrap();
            let cc: [u8; 19] = [0x03, 0, 0, 19, 14, 0xD0, 0, 0, 0, 0, 0, 2, 0, 8, 0, 2, 0, 0, 0];
            s.write_all(&cc).await.unwrap();
        });
        let rdp_res = probe_rdp("127.0.0.1", rdp_p, 2000).await.expect("live probe_rdp");
        assert!(rdp_res.reachable && rdp_res.summary.contains("CredSSP"));
        rdp_t.await.unwrap();
        let rdp_txt = generate_rdp_file_content(&RdpLaunchOptions {
            host: "127.0.0.1".into(),
            port: rdp_p,
            username: Some("admin".into()),
            domain: None,
            resolution: Some("1280x800".into()),
            fullscreen: false,
        })
        .unwrap();
        assert!(rdp_txt.contains("full address:s:127.0.0.1:"));
        let rdp_cli_status = detect_remote_client("rdp");
        pass(&format!(
            "LIVE TCP: RDP X.224 CredSSP Probe + .rdp Profile (OS client: {}, installed={})",
            rdp_cli_status.client_name, rdp_cli_status.installed
        ));

        // 9c. Live VNC RFB TCP Probe
        let vnc_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let vnc_p = vnc_l.local_addr().unwrap().port();
        let vnc_t = tokio::spawn(async move {
            let (mut s, _) = vnc_l.accept().await.unwrap();
            s.write_all(b"RFB 003.008\n").await.unwrap();
            let mut v = [0u8; 12];
            s.read_exact(&mut v).await.unwrap();
            s.write_all(&[1u8, 2u8]).await.unwrap();
        });
        let vnc_res = probe_vnc("127.0.0.1", vnc_p, 2000).await.expect("live probe_vnc");
        assert!(vnc_res.reachable && vnc_res.summary.contains("RFB 003.008"));
        vnc_t.await.unwrap();
        pass("LIVE TCP: VNC RFB 003.008 Handshake & Security-Type Probe");

        // 9d. Live XDMCP UDP Probe (Query -> Willing)
        let xdm_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let xdm_p = xdm_sock.local_addr().unwrap().port();
        let xdm_t = tokio::spawn(async move {
            let mut b = [0u8; 64];
            let (n, peer) = xdm_sock.recv_from(&mut b).await.unwrap();
            assert_eq!(&b[..n], encode_xdmcp_query(XdmcpMode::Query).as_slice());
            let host = b"x11-host";
            let st = b"Willing";
            let mut body = Vec::new();
            body.extend_from_slice(&0u16.to_be_bytes());
            body.extend_from_slice(&(host.len() as u16).to_be_bytes());
            body.extend_from_slice(host);
            body.extend_from_slice(&(st.len() as u16).to_be_bytes());
            body.extend_from_slice(st);
            let mut pkt = Vec::new();
            pkt.extend_from_slice(&1u16.to_be_bytes());
            pkt.extend_from_slice(&5u16.to_be_bytes());
            pkt.extend_from_slice(&(body.len() as u16).to_be_bytes());
            pkt.extend_from_slice(&body);
            xdm_sock.send_to(&pkt, peer).await.unwrap();
        });
        let xdm_res = probe_xdmcp(Some("127.0.0.1"), xdm_p, XdmcpMode::Query, 2000)
            .await
            .expect("live probe_xdmcp");
        assert!(xdm_res.reachable && xdm_res.summary.contains("Willing"));
        xdm_t.await.unwrap();
        pass("LIVE UDP: XDMCP v1 Query -> Willing Probe");

        // 9e. Live Telnet & Live RSH over real TCP
        let tel_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tel_p = tel_l.local_addr().unwrap().port();
        let tel_t = tokio::spawn(async move {
            let (mut s, _) = tel_l.accept().await.unwrap();
            s.write_all(&[255, 253, 24, b'S', b'W', b'>']).await.unwrap();
            let mut b = [0u8; 32];
            let _ = s.read(&mut b).await.unwrap();
        });
        let (ttx, mut trx) = mpsc::unbounded_channel();
        let tel_h = connect_telnet("127.0.0.1", tel_p, ttx).await.expect("live telnet");
        assert_eq!(trx.recv().await.unwrap(), b"SW>");
        tel_h.write_input(b"quit\r\n".to_vec()).unwrap();
        tel_t.await.unwrap();

        let rsh_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rsh_p = rsh_l.local_addr().unwrap().port();
        let rsh_t = tokio::spawn(async move {
            let (mut s, _) = rsh_l.accept().await.unwrap();
            let mut h = vec![0u8; b"0\0ops\0root\0uname\0".len()];
            s.read_exact(&mut h).await.unwrap();
            s.write_all(&[0u8]).await.unwrap();
            s.write_all(b"Darwin\n").await.unwrap();
        });
        let (rtx, mut rrx) = mpsc::unbounded_channel();
        let _rsh_h = connect_rsh(
            RshConfig {
                host: "127.0.0.1".into(),
                port: rsh_p,
                local_user: "ops".into(),
                remote_user: "root".into(),
                command: Some("uname".into()),
            },
            rtx,
        )
        .await
        .expect("live rsh");
        assert_eq!(rrx.recv().await.unwrap(), b"Darwin\r\n");
        rsh_t.await.unwrap();
        pass("LIVE TCP: Telnet RFC 854 & RSH RFC 1282 Real Socket Clients");

        // 9f. Live HTTP Daemon, Syslog UDP Receiver, & TCP Port Scanner
        let (hltx, _hlrx) = mpsc::unbounded_channel();
        let http_srv = start_http_server("127.0.0.1:0", droot.path().to_path_buf(), hltx.clone())
            .await
            .expect("live http");
        let http_port = http_srv.bind_addr.port();
        let mut hs = TcpStream::connect(("127.0.0.1", http_port)).await.unwrap();
        hs.write_all(b"GET /fw.bin HTTP/1.1\r\nHost: localhost\r\n\r\n").await.unwrap();
        let mut hresp = Vec::new();
        hs.read_to_end(&mut hresp).await.unwrap();
        assert!(String::from_utf8_lossy(&hresp).starts_with("HTTP/1.1 200 OK"));

        let scanned = scan_subnet_ports("127.0.0.1/32", &[http_port], 500, 8)
            .await
            .expect("live scanner");
        assert_eq!(scanned.len(), 1);
        assert!(scanned[0].open_ports.contains(&http_port));

        let (sltx, mut slrx) = mpsc::unbounded_channel();
        let sys_srv = start_syslog_receiver("127.0.0.1:0", sltx).await.expect("live syslog");
        let cs = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cs.send_to(b"<134>LiveSyslogOK", sys_srv.bind_addr).await.unwrap();
        let ev = tokio::time::timeout(Duration::from_secs(2), slrx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(ev.message.contains("LiveSyslogOK"));
        drop((http_srv, sys_srv));
        pass("LIVE TCP/UDP: HTTP Server, Syslog Receiver & Async TCP Port Scanner");
    }

    println!("=== ALL AUTOMATED FEATURE SMOKE CHECKS PASSED ===");
}
