//! Pure-Rust async Telnet client with RFC 854 IAC option negotiation (FR-302).

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

const IAC: u8 = 255;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const SB: u8 = 250;
const SE: u8 = 240;

#[derive(Debug, Error)]
pub enum TelnetError {
    #[error("telnet connection failed: {0}")]
    ConnectFailed(String),
    #[error("telnet channel closed")]
    Closed,
}

/// Strips RFC 854 Telnet IAC commands from incoming bytes and generates polite
/// WONT/DONT replies so network devices proceed cleanly to the login prompt.
pub fn process_telnet_bytes(input: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut clean = Vec::with_capacity(input.len());
    let mut replies = Vec::new();
    let mut i = 0;

    while i < input.len() {
        if input[i] == IAC {
            if i + 1 >= input.len() {
                break;
            }
            let cmd = input[i + 1];
            match cmd {
                IAC => {
                    clean.push(IAC);
                    i += 2;
                }
                DO | DONT | WILL | WONT => {
                    if i + 2 >= input.len() {
                        break;
                    }
                    let opt = input[i + 2];
                    if cmd == DO {
                        replies.extend_from_slice(&[IAC, WONT, opt]);
                    } else if cmd == WILL {
                        replies.extend_from_slice(&[IAC, DONT, opt]);
                    }
                    i += 3;
                }
                SB => {
                    // Skip subnegotiation until IAC SE
                    i += 2;
                    while i + 1 < input.len() {
                        if input[i] == IAC && input[i + 1] == SE {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                }
                _ => {
                    i += 2;
                }
            }
        } else {
            clean.push(input[i]);
            i += 1;
        }
    }

    (clean, replies)
}

pub struct TelnetHandle {
    write_tx: mpsc::UnboundedSender<Vec<u8>>,
}

impl TelnetHandle {
    pub fn write_input(&self, data: Vec<u8>) -> Result<(), TelnetError> {
        self.write_tx.send(data).map_err(|_| TelnetError::Closed)
    }

    pub fn into_channel(self) -> mpsc::UnboundedSender<Vec<u8>> {
        self.write_tx
    }
}

pub fn attach_telnet_stream<S>(
    stream: S,
    on_output: mpsc::UnboundedSender<Vec<u8>>,
) -> TelnetHandle
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (write_tx, mut write_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let reply_tx = write_tx.clone();

    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            tokio::select! {
                Some(out) = write_rx.recv() => {
                    if writer.write_all(&out).await.is_err() {
                        break;
                    }
                }
                res = reader.read(&mut buf) => {
                    match res {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let (clean, replies) = process_telnet_bytes(&buf[..n]);
                            if !replies.is_empty() {
                                let _ = reply_tx.send(replies);
                            }
                            if !clean.is_empty() && on_output.send(clean).is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        }
    });

    TelnetHandle { write_tx }
}

pub async fn connect_telnet(
    host: &str,
    port: u16,
    on_output: mpsc::UnboundedSender<Vec<u8>>,
) -> Result<TelnetHandle, TelnetError> {
    let stream = TcpStream::connect((host, port))
        .await
        .map_err(|e| TelnetError::ConnectFailed(e.to_string()))?;
    Ok(attach_telnet_stream(stream, on_output))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::{timeout, Duration};

    #[test]
    fn strips_iac_and_generates_refusal_replies() {
        let raw = [IAC, DO, 24, IAC, WILL, 1, b'R', b'1', b'#'];
        let (clean, replies) = process_telnet_bytes(&raw);
        assert_eq!(clean, b"R1#");
        assert_eq!(replies, vec![IAC, WONT, 24, IAC, DONT, 1]);
    }

    #[tokio::test]
    async fn duplex_telnet_negotiates_and_exchanges_text() {
        let (client_io, mut server_io) = tokio::io::duplex(4096);

        let server = tokio::spawn(async move {
            server_io.write_all(&[IAC, DO, 31, b'S', b'W', b'>']).await.unwrap();
            let mut buf = [0u8; 64];
            let n = server_io.read(&mut buf).await.unwrap();
            assert!(buf[..n].windows(3).any(|w| w == [IAC, WONT, 31]));
        });

        let (tx, mut rx) = mpsc::unbounded_channel();
        let _handle = attach_telnet_stream(client_io, tx);
        let got = timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, b"SW>");
        server.await.unwrap();
    }
}
