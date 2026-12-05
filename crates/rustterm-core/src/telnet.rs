//! Pure-Rust async Telnet client with stateful RFC 854 IAC option negotiation (FR-302).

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParserState {
    Normal,
    Iac,
    IacOption(u8),
    Subneg,
    SubnegIac,
}

/// Stateful RFC 854 Telnet stream parser that cleanly preserves IAC sequences split
/// across arbitrary TCP packet boundaries.
#[derive(Debug, Clone)]
pub struct TelnetParser {
    state: ParserState,
}

impl Default for TelnetParser {
    fn default() -> Self {
        Self::new()
    }
}

impl TelnetParser {
    pub fn new() -> Self {
        Self {
            state: ParserState::Normal,
        }
    }

    pub fn feed(&mut self, input: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut clean = Vec::with_capacity(input.len());
        let mut replies = Vec::new();

        for &b in input {
            match self.state {
                ParserState::Normal => {
                    if b == IAC {
                        self.state = ParserState::Iac;
                    } else {
                        clean.push(b);
                    }
                }
                ParserState::Iac => match b {
                    IAC => {
                        clean.push(IAC);
                        self.state = ParserState::Normal;
                    }
                    DO | DONT | WILL | WONT => {
                        self.state = ParserState::IacOption(b);
                    }
                    SB => {
                        self.state = ParserState::Subneg;
                    }
                    _ => {
                        self.state = ParserState::Normal;
                    }
                },
                ParserState::IacOption(cmd) => {
                    if cmd == DO {
                        replies.extend_from_slice(&[IAC, WONT, b]);
                    } else if cmd == WILL {
                        replies.extend_from_slice(&[IAC, DONT, b]);
                    }
                    self.state = ParserState::Normal;
                }
                ParserState::Subneg => {
                    if b == IAC {
                        self.state = ParserState::SubnegIac;
                    }
                }
                ParserState::SubnegIac => {
                    if b == SE {
                        self.state = ParserState::Normal;
                    } else if b != IAC {
                        self.state = ParserState::Subneg;
                    }
                }
            }
        }

        (clean, replies)
    }
}

/// Stateless convenience wrapper for single-buffer IAC parsing.
pub fn process_telnet_bytes(input: &[u8]) -> (Vec<u8>, Vec<u8>) {
    TelnetParser::new().feed(input)
}

/// Escapes literal `0xFF` bytes in user payload as RFC 854 `IAC IAC`.
pub fn escape_telnet_outgoing(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for &b in data {
        out.push(b);
        if b == IAC {
            out.push(IAC);
        }
    }
    out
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
    let (raw_reply_tx, mut raw_reply_rx) = mpsc::unbounded_channel::<Vec<u8>>();

    tokio::spawn(async move {
        let mut parser = TelnetParser::new();
        let mut buf = [0u8; 4096];
        loop {
            tokio::select! {
                maybe_user = write_rx.recv() => {
                    let Some(user_data) = maybe_user else {
                        break;
                    };
                    let escaped = escape_telnet_outgoing(&user_data);
                    if writer.write_all(&escaped).await.is_err() {
                        break;
                    }
                }
                Some(reply) = raw_reply_rx.recv() => {
                    if writer.write_all(&reply).await.is_err() {
                        break;
                    }
                }
                res = reader.read(&mut buf) => {
                    match res {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let (clean, replies) = parser.feed(&buf[..n]);
                            if !replies.is_empty() {
                                let _ = raw_reply_tx.send(replies);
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

    #[test]
    fn stateful_parser_handles_fragmented_iac_and_subnegotiation_across_chunks() {
        let mut p = TelnetParser::new();
        let (c1, r1) = p.feed(&[b'A', IAC, DO]);
        assert_eq!(c1, b"A");
        assert!(r1.is_empty());

        let (c2, r2) = p.feed(&[24, IAC, SB, 24, 1]);
        assert!(c2.is_empty());
        assert_eq!(r2, vec![IAC, WONT, 24]);

        let (c3, r3) = p.feed(&[IAC, SE, b'B']);
        assert_eq!(c3, b"B");
        assert!(r3.is_empty());

        assert_eq!(escape_telnet_outgoing(&[1, IAC, 2]), vec![1, IAC, IAC, 2]);
    }

    #[tokio::test]
    async fn duplex_telnet_negotiates_and_exchanges_text() {
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            server_io.write_all(&[IAC, DO, 24]).await.unwrap();
            server_io.write_all(b"Router>").await.unwrap();
            let mut got = Vec::new();
            let mut buf = [0u8; 64];
            while !got.windows(6).any(|w| w == b"enable") {
                let n = server_io.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            got
        });

        let (tx, mut rx) = mpsc::unbounded_channel();
        let handle = attach_telnet_stream(client_io, tx);

        let received = timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, b"Router>");

        handle.write_input(b"enable\r\n".to_vec()).unwrap();
        let server_got = timeout(Duration::from_secs(2), server).await.unwrap().unwrap();
        assert!(server_got.starts_with(&[IAC, WONT, 24]));
        assert!(server_got.windows(6).any(|w| w == b"enable"));
    }

    #[tokio::test]
    async fn dropping_telnet_handle_terminates_task_and_closes_stream() {
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let (tx, _rx) = mpsc::unbounded_channel();
        let handle = attach_telnet_stream(client_io, tx);
        drop(handle);

        let mut buf = [0u8; 16];
        let n = timeout(Duration::from_millis(250), server_io.read(&mut buf))
            .await
            .expect("telnet task leaked: server stream did not close on handle drop")
            .unwrap();
        assert_eq!(n, 0);
    }
}
