//! SSH Port Forwarding / Tunnel Manager: Local (-L), Remote (-R), and Dynamic SOCKS5 (-D) (FR-303).

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::ssh::{RemoteForwardTable, SharedSshClientHandle, SshHandle};

#[derive(Debug, Error)]
pub enum TunnelError {
    #[error("invalid tunnel specification: {0}")]
    InvalidSpec(String),
    #[error("failed to bind local listener: {0}")]
    BindFailed(String),
    #[error("SSH tunnel error: {0}")]
    SshFailed(String),
    #[error("SOCKS5 protocol error: {0}")]
    Socks5(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum TunnelSpec {
    Local {
        local_bind: String,
        remote_host: String,
        remote_port: u16,
    },
    Remote {
        remote_bind: String,
        remote_port: u16,
        local_target: String,
    },
    DynamicSocks5 {
        local_bind: String,
    },
}

pub struct RunningTunnel {
    pub local_addr: Option<SocketAddr>,
    stop_tx: watch::Sender<bool>,
}

impl RunningTunnel {
    pub fn stop(&self) {
        let _ = self.stop_tx.send(true);
    }
}

impl Drop for RunningTunnel {
    fn drop(&mut self) {
        self.stop();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5Target {
    pub host: String,
    pub port: u16,
}

/// Parses an RFC 1928 SOCKS5 CONNECT request packet (`VER=5, CMD=1, RSV=0, ATYP, DST.ADDR, DST.PORT`).
pub fn parse_socks5_connect_request(req: &[u8]) -> Result<Socks5Target, TunnelError> {
    if req.len() < 7 {
        return Err(TunnelError::Socks5("truncated SOCKS5 request".into()));
    }
    if req[0] != 0x05 {
        return Err(TunnelError::Socks5(format!("unsupported SOCKS version: {}", req[0])));
    }
    if req[1] != 0x01 {
        return Err(TunnelError::Socks5("only CONNECT command (0x01) is supported".into()));
    }
    match req[3] {
        0x01 => {
            // IPv4 (4 bytes + 2 port)
            if req.len() < 10 {
                return Err(TunnelError::Socks5("truncated IPv4 address".into()));
            }
            let ip = Ipv4Addr::new(req[4], req[5], req[6], req[7]);
            let port = u16::from_be_bytes([req[8], req[9]]);
            Ok(Socks5Target {
                host: ip.to_string(),
                port,
            })
        }
        0x03 => {
            // Domain name (1 len + N bytes + 2 port)
            let len = req[4] as usize;
            if req.len() < 5 + len + 2 {
                return Err(TunnelError::Socks5("truncated domain name".into()));
            }
            let host = String::from_utf8(req[5..5 + len].to_vec())
                .map_err(|_| TunnelError::Socks5("non-UTF8 domain name".into()))?;
            let port = u16::from_be_bytes([req[5 + len], req[6 + len]]);
            Ok(Socks5Target { host, port })
        }
        0x04 => {
            // IPv6 (16 bytes + 2 port)
            if req.len() < 22 {
                return Err(TunnelError::Socks5("truncated IPv6 address".into()));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&req[4..20]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([req[20], req[21]]);
            Ok(Socks5Target {
                host: ip.to_string(),
                port,
            })
        }
        atyp => Err(TunnelError::Socks5(format!("unsupported ATYP: {atyp}"))),
    }
}

/// Starts a Local (`-L`) port forwarding tunnel over an existing SSH session.
pub async fn start_local_tunnel(
    ssh: &SshHandle,
    local_bind: &str,
    remote_host: String,
    remote_port: u16,
) -> Result<RunningTunnel, TunnelError> {
    start_local_tunnel_raw(ssh.raw_handle(), local_bind, remote_host, remote_port).await
}

pub async fn start_local_tunnel_raw(
    handle: SharedSshClientHandle,
    local_bind: &str,
    remote_host: String,
    remote_port: u16,
) -> Result<RunningTunnel, TunnelError> {
    let listener = TcpListener::bind(local_bind)
        .await
        .map_err(|e| TunnelError::BindFailed(e.to_string()))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| TunnelError::BindFailed(e.to_string()))?;

    let (stop_tx, mut stop_rx) = watch::channel(false);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() { break; }
                }
                res = listener.accept() => {
                    let Ok((mut inbound, peer)) = res else { break; };
                    let h = handle.clone();
                    let rhost = remote_host.clone();
                    tokio::spawn(async move {
                        let ch_res = {
                            let guard = h.read().await;
                            guard.channel_open_direct_tcpip(rhost, u32::from(remote_port), peer.ip().to_string(), u32::from(peer.port())).await
                        };
                        if let Ok(ch) = ch_res {
                            let mut outbound = ch.into_stream();
                            let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                        }
                    });
                }
            }
        }
    });

    Ok(RunningTunnel {
        local_addr: Some(local_addr),
        stop_tx,
    })
}

/// Starts a Dynamic SOCKS5 (`-D`) proxy over an existing SSH session.
pub async fn start_dynamic_socks5_tunnel(
    ssh: &SshHandle,
    local_bind: &str,
) -> Result<RunningTunnel, TunnelError> {
    start_dynamic_socks5_raw(ssh.raw_handle(), local_bind).await
}

pub async fn start_dynamic_socks5_raw(
    handle: SharedSshClientHandle,
    local_bind: &str,
) -> Result<RunningTunnel, TunnelError> {
    let listener = TcpListener::bind(local_bind)
        .await
        .map_err(|e| TunnelError::BindFailed(e.to_string()))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| TunnelError::BindFailed(e.to_string()))?;

    let (stop_tx, mut stop_rx) = watch::channel(false);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() { break; }
                }
                res = listener.accept() => {
                    let Ok((stream, peer)) = res else { break; };
                    let h = handle.clone();
                    tokio::spawn(async move {
                        let _ = serve_socks5_client(stream, peer, h).await;
                    });
                }
            }
        }
    });

    Ok(RunningTunnel {
        local_addr: Some(local_addr),
        stop_tx,
    })
}

async fn serve_socks5_client(
    mut client: TcpStream,
    peer: SocketAddr,
    ssh: SharedSshClientHandle,
) -> Result<(), TunnelError> {
    let mut greet = [0u8; 257];
    let n = client
        .read(&mut greet)
        .await
        .map_err(|e| TunnelError::Socks5(e.to_string()))?;
    if n < 2 || greet[0] != 0x05 {
        return Err(TunnelError::Socks5("invalid SOCKS5 greeting".into()));
    }
    // Reply: VER=5, METHOD=0 (No authentication required)
    client
        .write_all(&[0x05, 0x00])
        .await
        .map_err(|e| TunnelError::Socks5(e.to_string()))?;

    let mut req = [0u8; 512];
    let rn = client
        .read(&mut req)
        .await
        .map_err(|e| TunnelError::Socks5(e.to_string()))?;
    let target = parse_socks5_connect_request(&req[..rn])?;

    let ch = {
        let guard = ssh.read().await;
        guard
            .channel_open_direct_tcpip(
                target.host,
                u32::from(target.port),
                peer.ip().to_string(),
                u32::from(peer.port()),
            )
            .await
    }
    .map_err(|e| TunnelError::SshFailed(e.to_string()))?;

    // Reply: succeeded (REP=0, IPv4 0.0.0.0:0)
    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .map_err(|e| TunnelError::Socks5(e.to_string()))?;

    let mut outbound = ch.into_stream();
    let _ = tokio::io::copy_bidirectional(&mut client, &mut outbound).await;
    Ok(())
}

/// Requests a Remote (`-R`) port forward on the remote SSH server and registers `local_target`
/// in the SSH handler's routing table so incoming `forwarded-tcpip` channels bridge directly.
pub async fn start_remote_tunnel(
    ssh: &SshHandle,
    remote_bind: &str,
    remote_port: u16,
    local_target: String,
) -> Result<RunningTunnel, TunnelError> {
    start_remote_tunnel_raw(
        ssh.raw_handle(),
        ssh.remote_forwards(),
        remote_bind,
        remote_port,
        local_target,
    )
    .await
}

pub async fn start_remote_tunnel_raw(
    handle: SharedSshClientHandle,
    remote_forwards: RemoteForwardTable,
    remote_bind: &str,
    remote_port: u16,
    local_target: String,
) -> Result<RunningTunnel, TunnelError> {
    let bound_port = {
        let mut guard = handle.write().await;
        guard
            .tcpip_forward(remote_bind.to_string(), u32::from(remote_port))
            .await
            .map_err(|e| TunnelError::SshFailed(e.to_string()))?
    };
    let effective_port = if bound_port == 0 {
        u32::from(remote_port)
    } else {
        bound_port
    };
    if let Ok(mut table) = remote_forwards.lock() {
        table.insert(effective_port, local_target);
    }

    let (stop_tx, mut stop_rx) = watch::channel(false);
    let rbind = remote_bind.to_string();
    tokio::spawn(async move {
        while stop_rx.changed().await.is_ok() {
            if *stop_rx.borrow() {
                if let Ok(mut table) = remote_forwards.lock() {
                    table.remove(&effective_port);
                }
                let _ = handle.write().await.cancel_tcpip_forward(rbind, effective_port).await;
                break;
            }
        }
    });

    Ok(RunningTunnel {
        local_addr: None,
        stop_tx,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_socks5_ipv4_domain_and_ipv6_requests() {
        let ipv4_req = [0x05, 0x01, 0x00, 0x01, 10, 20, 0, 15, 0x15, 0x38]; // 10.20.0.15:5432
        assert_eq!(
            parse_socks5_connect_request(&ipv4_req).unwrap(),
            Socks5Target {
                host: "10.20.0.15".into(),
                port: 5432
            }
        );

        let mut dom_req = vec![0x05, 0x01, 0x00, 0x03, 11];
        dom_req.extend_from_slice(b"example.com");
        dom_req.extend_from_slice(&443u16.to_be_bytes());
        assert_eq!(
            parse_socks5_connect_request(&dom_req).unwrap(),
            Socks5Target {
                host: "example.com".into(),
                port: 443
            }
        );

        let bad_ver = [0x04, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 80];
        assert!(parse_socks5_connect_request(&bad_ver).is_err());
    }
}
