//! Embedded Pure-Rust RDP (`ironrdp`) & VNC (`vnc-rs`) Interactive Remote Viewer Engine
//! with TOFU TLS certificate verification, bidirectional clipboard sync (RDP CLIPRDR +
//! VNC CutText), cross-remote clipboard bridging, special key combos, and type-as-keystrokes.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use ironrdp::cliprdr::backend::{ClipboardMessage, CliprdrBackend};
use ironrdp::cliprdr::pdu::{
    ClipboardFormat, ClipboardFormatId, ClipboardGeneralCapabilityFlags, FileContentsRequest,
    FileContentsResponse, FormatDataRequest, FormatDataResponse, LockDataId,
};
use ironrdp::cliprdr::CliprdrClient;
use ironrdp::connector::connection_activation::{
    ConnectionActivationSequence, ConnectionActivationState,
};
use ironrdp::connector::credssp::CredsspSequence;
use ironrdp::connector::{self, ClientConnector, Config, Credentials, DesktopSize, Sequence};
use ironrdp::core::AsAny;
use ironrdp::pdu::input::fast_path::{FastPathInputEvent, KeyboardFlags};
use ironrdp::pdu::input::mouse::PointerFlags;
use ironrdp::pdu::input::MousePdu;
use ironrdp::pdu::{Action, PduHint};
use ironrdp::session::fast_path;
use ironrdp::session::image::DecodedImage;
use ironrdp::session::{ActiveStageBuilder, ActiveStageOutput};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

pub const MAX_VIEWER_WIDTH: u16 = 7680;
pub const MAX_VIEWER_HEIGHT: u16 = 4320;
pub const MAX_VIEWER_PIXELS: usize = (MAX_VIEWER_WIDTH as usize) * (MAX_VIEWER_HEIGHT as usize);

/// Validates server-reported RDP/VNC framebuffer dimensions against strict bounds to prevent OOM allocations.
pub fn validate_framebuffer_dims(width: u16, height: u16) -> Result<(u16, u16), String> {
    if width == 0 || height == 0 {
        return Err(format!("invalid remote desktop dimensions: {width}x{height}"));
    }
    if width > MAX_VIEWER_WIDTH || height > MAX_VIEWER_HEIGHT {
        return Err(format!(
            "remote desktop dimensions {width}x{height} exceed safety limit {MAX_VIEWER_WIDTH}x{MAX_VIEWER_HEIGHT}"
        ));
    }
    let pixels = usize::from(width)
        .checked_mul(usize::from(height))
        .ok_or_else(|| "remote desktop pixel count overflow".to_string())?;
    let bytes = pixels
        .checked_mul(4)
        .ok_or_else(|| "remote desktop framebuffer byte size overflow".to_string())?;
    if pixels > MAX_VIEWER_PIXELS || bytes > MAX_VIEWER_PIXELS * 4 {
        return Err(format!(
            "remote desktop pixel area {width}x{height} exceeds safety limit"
        ));
    }
    Ok((width, height))
}

/// Validates a server-supplied dirty-rect RGBA frame update against the active framebuffer dimensions.
pub fn validate_frame_update(
    fb_w: u16,
    fb_h: u16,
    x: u32,
    y: u32,
    w: u32,
    h: u32,
    rgba_len: usize,
) -> Result<(), String> {
    if w == 0 || h == 0 {
        return Err("empty frame update rectangle".into());
    }
    let right = x
        .checked_add(w)
        .ok_or_else(|| "frame update x+width overflow".to_string())?;
    let bottom = y
        .checked_add(h)
        .ok_or_else(|| "frame update y+height overflow".to_string())?;
    if right > u32::from(fb_w) || bottom > u32::from(fb_h) {
        return Err(format!(
            "frame update rect ({x},{y} {w}x{h}) exceeds framebuffer {fb_w}x{fb_h}"
        ));
    }
    let expected = usize::try_from(w)
        .ok()
        .and_then(|wu| usize::try_from(h).ok().and_then(|hu| wu.checked_mul(hu)))
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| "frame update byte size overflow".to_string())?;
    if rgba_len != expected {
        return Err(format!(
            "frame update RGBA byte length {rgba_len} does not match expected {expected}"
        ));
    }
    Ok(())
}

/// Validates a server-supplied VNC CopyRect against the active framebuffer dimensions.
#[allow(clippy::too_many_arguments)]
pub fn validate_frame_copy(
    fb_w: u16,
    fb_h: u16,
    src_x: u32,
    src_y: u32,
    dst_x: u32,
    dst_y: u32,
    w: u32,
    h: u32,
) -> Result<(), String> {
    if fb_w == 0 || fb_h == 0 {
        return Err("frame copy received before framebuffer resolution was negotiated".into());
    }
    if w == 0 || h == 0 {
        return Err("empty frame copy rectangle".into());
    }
    let src_right = src_x
        .checked_add(w)
        .ok_or_else(|| "frame copy src_x+width overflow".to_string())?;
    let src_bottom = src_y
        .checked_add(h)
        .ok_or_else(|| "frame copy src_y+height overflow".to_string())?;
    let dst_right = dst_x
        .checked_add(w)
        .ok_or_else(|| "frame copy dst_x+width overflow".to_string())?;
    let dst_bottom = dst_y
        .checked_add(h)
        .ok_or_else(|| "frame copy dst_y+height overflow".to_string())?;
    if src_right > u32::from(fb_w)
        || src_bottom > u32::from(fb_h)
        || dst_right > u32::from(fb_w)
        || dst_bottom > u32::from(fb_h)
    {
        return Err(format!(
            "frame copy rect src=({src_x},{src_y}) dst=({dst_x},{dst_y}) {w}x{h} exceeds framebuffer {fb_w}x{fb_h}"
        ));
    }
    Ok(())
}

/// Authoritative RGBA backing framebuffer for VNC sessions.
///
/// Composites incoming ZRLE 64x64 tiles, Raw rectangles (forcing opaque alpha=255),
/// and overlapping CopyRect operations in Rust, tracking a single dirty bounding box
/// so bursts of hundreds of tiles coalesce into one clean `ViewerEvent::FrameUpdate`.
#[derive(Default)]
struct VncFramebuffer {
    width: u16,
    height: u16,
    pixels: Vec<u8>,
    dirty: Option<(u32, u32, u32, u32)>,
}

impl VncFramebuffer {
    fn resize(&mut self, width: u16, height: u16) -> Result<(u16, u16), String> {
        let (w, h) = validate_framebuffer_dims(width, height)?;
        let len = usize::from(w) * usize::from(h) * 4;
        self.width = w;
        self.height = h;
        self.pixels.clear();
        self.pixels.resize(len, 0);
        for px in self.pixels.as_chunks_mut::<4>().0 {
            px[3] = 255;
        }
        self.dirty = None;
        Ok((w, h))
    }

    fn mark_dirty(&mut self, x: u32, y: u32, w: u32, h: u32) {
        let x2 = x + w;
        let y2 = y + h;
        self.dirty = Some(match self.dirty {
            Some((min_x, min_y, max_x, max_y)) => {
                (min_x.min(x), min_y.min(y), max_x.max(x2), max_y.max(y2))
            }
            None => (x, y, x2, y2),
        });
    }

    fn apply_raw_image(
        &mut self,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
        rgba: &[u8],
    ) -> Result<(), String> {
        if self.width == 0 || self.height == 0 {
            return Err(
                "VNC frame update received before framebuffer resolution was negotiated".into(),
            );
        }
        validate_frame_update(self.width, self.height, x, y, w, h, rgba.len())?;

        let fb_stride = usize::from(self.width) * 4;
        let row_bytes = w as usize * 4;
        for row in 0..(h as usize) {
            let src_off = row * row_bytes;
            let dst_off = (y as usize + row) * fb_stride + x as usize * 4;
            let dst_row = &mut self.pixels[dst_off..dst_off + row_bytes];
            dst_row.copy_from_slice(&rgba[src_off..src_off + row_bytes]);
            // RFC 6143 32bpp/depth-24 padding byte may be 0 on Raw frames; force opaque alpha=255.
            for px in dst_row.as_chunks_mut::<4>().0 {
                px[3] = 255;
            }
        }
        self.mark_dirty(x, y, w, h);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_copy_rect(
        &mut self,
        src_x: u32,
        src_y: u32,
        dst_x: u32,
        dst_y: u32,
        w: u32,
        h: u32,
    ) -> Result<(), String> {
        validate_frame_copy(self.width, self.height, src_x, src_y, dst_x, dst_y, w, h)?;

        let fb_stride = usize::from(self.width) * 4;
        let row_bytes = w as usize * 4;
        let copy_row = |pixels: &mut [u8], row: usize| {
            let src_start = (src_y as usize + row) * fb_stride + src_x as usize * 4;
            let dst_start = (dst_y as usize + row) * fb_stride + dst_x as usize * 4;
            pixels.copy_within(src_start..src_start + row_bytes, dst_start);
        };
        if dst_y > src_y {
            for row in (0..(h as usize)).rev() {
                copy_row(&mut self.pixels, row);
            }
        } else {
            for row in 0..(h as usize) {
                copy_row(&mut self.pixels, row);
            }
        }
        self.mark_dirty(dst_x, dst_y, w, h);
        Ok(())
    }

    fn has_dirty(&self) -> bool {
        self.dirty.is_some()
    }

    fn take_dirty_update(&mut self) -> Option<(u32, u32, u32, u32, Vec<u8>)> {
        let (x, y, x2, y2) = self.dirty.take()?;
        let w = x2.saturating_sub(x);
        let h = y2.saturating_sub(y);
        if w == 0 || h == 0 {
            return None;
        }
        let fb_stride = usize::from(self.width) * 4;
        let row_bytes = w as usize * 4;
        let mut out = Vec::with_capacity(row_bytes * h as usize);
        for row in 0..(h as usize) {
            let off = (y as usize + row) * fb_stride + x as usize * 4;
            out.extend_from_slice(&self.pixels[off..off + row_bytes]);
        }
        Some((x, y, w, h, out))
    }
}
use tokio_rustls::TlsConnector;
use vnc::{PixelFormat, VncConnector, VncEncoding, VncEvent, X11Event};
use zeroize::Zeroize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ViewerMouseButton {
    Left,
    Middle,
    Right,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewerKeyCode {
    Char(char),
    Enter,
    Escape,
    Backspace,
    Tab,
    Space,
    Left,
    Up,
    Right,
    Down,
    Home,
    End,
    PageUp,
    PageDown,
    Insert,
    Delete,
    LeftShift,
    RightShift,
    LeftControl,
    RightControl,
    LeftAlt,
    RightAlt,
    LeftSuper,
    RightSuper,
    CapsLock,
    NumLock,
    ScrollLock,
    PrintScreen,
    Pause,
    Menu,
    IntlBackslash,
    F(u8),
}

#[derive(Debug, Clone)]
pub enum ViewerInputEvent {
    PointerMove {
        x: u16,
        y: u16,
    },
    PointerButton {
        x: u16,
        y: u16,
        button: ViewerMouseButton,
        pressed: bool,
    },
    Scroll {
        x: u16,
        y: u16,
        delta_x: i16,
        delta_y: i16,
    },
    Key {
        code: ViewerKeyCode,
        pressed: bool,
    },
    KeyCombo(Vec<ViewerKeyCode>),
    TypeText(String),
    ClipboardText(String),
    ReleaseAllModifiers,
    Disconnect,
}

#[derive(Debug, Clone)]
pub enum ViewerEvent {
    Status(String),
    CertVerifyRequired {
        host_port: String,
        sha256_hex: String,
    },
    CertMismatch {
        host_port: String,
        expected: String,
        actual: String,
    },
    Connected {
        width: u32,
        height: u32,
    },
    Resized {
        width: u32,
        height: u32,
    },
    FrameUpdate {
        x: u32,
        y: u32,
        width: u32,
        height: u32,
        rgba: Vec<u8>,
    },
    FrameCopy {
        src_x: u32,
        src_y: u32,
        dst_x: u32,
        dst_y: u32,
        width: u32,
        height: u32,
    },
    ClipboardText(String),
    Error(String),
    Disconnected,
}

#[derive(Clone)]
pub struct RdpViewerParams {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub domain: Option<String>,
    pub width: u16,
    pub height: u16,
    pub trusted_cert_sha256: Option<String>,
}

impl std::fmt::Debug for RdpViewerParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RdpViewerParams")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("domain", &self.domain)
            .field("password", &"[REDACTED]")
            .field("width", &self.width)
            .field("height", &self.height)
            .finish()
    }
}

impl Drop for RdpViewerParams {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

#[derive(Clone)]
pub struct VncViewerParams {
    pub host: String,
    pub port: u16,
    pub password: String,
}

impl std::fmt::Debug for VncViewerParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VncViewerParams")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

impl Drop for VncViewerParams {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

// =========================================================================
// Key Mapping: DOM KeyboardEvent.code / key -> RDP Scancodes & X11 Keysyms
// =========================================================================

pub fn parse_dom_key(code: &str, key: &str) -> Option<ViewerKeyCode> {
    match code {
        "Escape" => return Some(ViewerKeyCode::Escape),
        "Enter" | "NumpadEnter" => return Some(ViewerKeyCode::Enter),
        "Backspace" => return Some(ViewerKeyCode::Backspace),
        "Tab" => return Some(ViewerKeyCode::Tab),
        "Space" => return Some(ViewerKeyCode::Space),
        "ArrowLeft" => return Some(ViewerKeyCode::Left),
        "ArrowUp" => return Some(ViewerKeyCode::Up),
        "ArrowRight" => return Some(ViewerKeyCode::Right),
        "ArrowDown" => return Some(ViewerKeyCode::Down),
        "Home" => return Some(ViewerKeyCode::Home),
        "End" => return Some(ViewerKeyCode::End),
        "PageUp" => return Some(ViewerKeyCode::PageUp),
        "PageDown" => return Some(ViewerKeyCode::PageDown),
        "Insert" => return Some(ViewerKeyCode::Insert),
        "Delete" => return Some(ViewerKeyCode::Delete),
        "ShiftLeft" => return Some(ViewerKeyCode::LeftShift),
        "ShiftRight" => return Some(ViewerKeyCode::RightShift),
        "ControlLeft" => return Some(ViewerKeyCode::LeftControl),
        "ControlRight" => return Some(ViewerKeyCode::RightControl),
        "AltLeft" => return Some(ViewerKeyCode::LeftAlt),
        "AltRight" => return Some(ViewerKeyCode::RightAlt),
        "MetaLeft" => return Some(ViewerKeyCode::LeftSuper),
        "MetaRight" => return Some(ViewerKeyCode::RightSuper),
        "CapsLock" => return Some(ViewerKeyCode::CapsLock),
        "NumLock" => return Some(ViewerKeyCode::NumLock),
        "ScrollLock" => return Some(ViewerKeyCode::ScrollLock),
        "PrintScreen" => return Some(ViewerKeyCode::PrintScreen),
        "Pause" => return Some(ViewerKeyCode::Pause),
        "ContextMenu" => return Some(ViewerKeyCode::Menu),
        "IntlBackslash" => return Some(ViewerKeyCode::IntlBackslash),
        "Minus" => return Some(ViewerKeyCode::Char('-')),
        "Equal" => return Some(ViewerKeyCode::Char('=')),
        "BracketLeft" => return Some(ViewerKeyCode::Char('[')),
        "BracketRight" => return Some(ViewerKeyCode::Char(']')),
        "Backslash" => return Some(ViewerKeyCode::Char('\\')),
        "Semicolon" => return Some(ViewerKeyCode::Char(';')),
        "Quote" => return Some(ViewerKeyCode::Char('\'')),
        "Backquote" => return Some(ViewerKeyCode::Char('`')),
        "Comma" => return Some(ViewerKeyCode::Char(',')),
        "Period" => return Some(ViewerKeyCode::Char('.')),
        "Slash" => return Some(ViewerKeyCode::Char('/')),
        _ => {}
    }

    if let Some(rest) = code.strip_prefix("Key") {
        if let Some(ch) = rest.chars().next() {
            if ch.is_ascii_alphabetic() {
                return Some(ViewerKeyCode::Char(ch.to_ascii_lowercase()));
            }
        }
    }
    if let Some(rest) = code.strip_prefix("Digit") {
        if let Some(ch) = rest.chars().next() {
            if ch.is_ascii_digit() {
                return Some(ViewerKeyCode::Char(ch));
            }
        }
    }
    if let Some(rest) = code.strip_prefix('F') {
        if let Ok(n) = rest.parse::<u8>() {
            if (1..=24).contains(&n) {
                return Some(ViewerKeyCode::F(n));
            }
        }
    }
    let mut chars = key.chars();
    if let (Some(c), None) = (chars.next(), chars.next()) {
        return Some(ViewerKeyCode::Char(c));
    }
    None
}

/// Resolves named special key combinations for Remote Viewer toolbar actions.
pub fn parse_special_combo(name: &str) -> Option<Vec<ViewerKeyCode>> {
    match name.to_lowercase().as_str() {
        "ctrl_alt_del" => Some(vec![
            ViewerKeyCode::LeftControl,
            ViewerKeyCode::LeftAlt,
            ViewerKeyCode::Delete,
        ]),
        "alt_tab" => Some(vec![ViewerKeyCode::LeftAlt, ViewerKeyCode::Tab]),
        "alt_f4" => Some(vec![ViewerKeyCode::LeftAlt, ViewerKeyCode::F(4)]),
        "win" | "super" => Some(vec![ViewerKeyCode::LeftSuper]),
        "win_r" => Some(vec![ViewerKeyCode::LeftSuper, ViewerKeyCode::Char('r')]),
        "win_l" => Some(vec![ViewerKeyCode::LeftSuper, ViewerKeyCode::Char('l')]),
        "win_d" => Some(vec![ViewerKeyCode::LeftSuper, ViewerKeyCode::Char('d')]),
        "ctrl_shift_esc" => Some(vec![
            ViewerKeyCode::LeftControl,
            ViewerKeyCode::LeftShift,
            ViewerKeyCode::Escape,
        ]),
        "print_screen" => Some(vec![ViewerKeyCode::PrintScreen]),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RdpScancode {
    pub code: u8,
    pub extended: bool,
}

impl RdpScancode {
    const fn std(code: u8) -> Self {
        Self {
            code,
            extended: false,
        }
    }
    const fn ext(code: u8) -> Self {
        Self {
            code,
            extended: true,
        }
    }
}

pub fn keycode_to_rdp_scancode(code: ViewerKeyCode) -> Option<RdpScancode> {
    Some(match code {
        ViewerKeyCode::Escape => RdpScancode::std(0x01),
        ViewerKeyCode::Char('1' | '!') => RdpScancode::std(0x02),
        ViewerKeyCode::Char('2' | '@') => RdpScancode::std(0x03),
        ViewerKeyCode::Char('3' | '#') => RdpScancode::std(0x04),
        ViewerKeyCode::Char('4' | '$') => RdpScancode::std(0x05),
        ViewerKeyCode::Char('5' | '%') => RdpScancode::std(0x06),
        ViewerKeyCode::Char('6' | '^') => RdpScancode::std(0x07),
        ViewerKeyCode::Char('7' | '&') => RdpScancode::std(0x08),
        ViewerKeyCode::Char('8' | '*') => RdpScancode::std(0x09),
        ViewerKeyCode::Char('9' | '(') => RdpScancode::std(0x0A),
        ViewerKeyCode::Char('0' | ')') => RdpScancode::std(0x0B),
        ViewerKeyCode::Char('-' | '_') => RdpScancode::std(0x0C),
        ViewerKeyCode::Char('=' | '+') => RdpScancode::std(0x0D),
        ViewerKeyCode::Backspace => RdpScancode::std(0x0E),
        ViewerKeyCode::Tab => RdpScancode::std(0x0F),
        ViewerKeyCode::Char('q' | 'Q') => RdpScancode::std(0x10),
        ViewerKeyCode::Char('w' | 'W') => RdpScancode::std(0x11),
        ViewerKeyCode::Char('e' | 'E') => RdpScancode::std(0x12),
        ViewerKeyCode::Char('r' | 'R') => RdpScancode::std(0x13),
        ViewerKeyCode::Char('t' | 'T') => RdpScancode::std(0x14),
        ViewerKeyCode::Char('y' | 'Y') => RdpScancode::std(0x15),
        ViewerKeyCode::Char('u' | 'U') => RdpScancode::std(0x16),
        ViewerKeyCode::Char('i' | 'I') => RdpScancode::std(0x17),
        ViewerKeyCode::Char('o' | 'O') => RdpScancode::std(0x18),
        ViewerKeyCode::Char('p' | 'P') => RdpScancode::std(0x19),
        ViewerKeyCode::Char('[' | '{') => RdpScancode::std(0x1A),
        ViewerKeyCode::Char(']' | '}') => RdpScancode::std(0x1B),
        ViewerKeyCode::Enter => RdpScancode::std(0x1C),
        ViewerKeyCode::LeftControl => RdpScancode::std(0x1D),
        ViewerKeyCode::RightControl => RdpScancode::ext(0x1D),
        ViewerKeyCode::Char('a' | 'A') => RdpScancode::std(0x1E),
        ViewerKeyCode::Char('s' | 'S') => RdpScancode::std(0x1F),
        ViewerKeyCode::Char('d' | 'D') => RdpScancode::std(0x20),
        ViewerKeyCode::Char('f' | 'F') => RdpScancode::std(0x21),
        ViewerKeyCode::Char('g' | 'G') => RdpScancode::std(0x22),
        ViewerKeyCode::Char('h' | 'H') => RdpScancode::std(0x23),
        ViewerKeyCode::Char('j' | 'J') => RdpScancode::std(0x24),
        ViewerKeyCode::Char('k' | 'K') => RdpScancode::std(0x25),
        ViewerKeyCode::Char('l' | 'L') => RdpScancode::std(0x26),
        ViewerKeyCode::Char(';' | ':') => RdpScancode::std(0x27),
        ViewerKeyCode::Char('\'' | '"') => RdpScancode::std(0x28),
        ViewerKeyCode::Char('`' | '~') => RdpScancode::std(0x29),
        ViewerKeyCode::LeftShift => RdpScancode::std(0x2A),
        ViewerKeyCode::Char('\\' | '|') => RdpScancode::std(0x2B),
        ViewerKeyCode::Char('z' | 'Z') => RdpScancode::std(0x2C),
        ViewerKeyCode::Char('x' | 'X') => RdpScancode::std(0x2D),
        ViewerKeyCode::Char('c' | 'C') => RdpScancode::std(0x2E),
        ViewerKeyCode::Char('v' | 'V') => RdpScancode::std(0x2F),
        ViewerKeyCode::Char('b' | 'B') => RdpScancode::std(0x30),
        ViewerKeyCode::Char('n' | 'N') => RdpScancode::std(0x31),
        ViewerKeyCode::Char('m' | 'M') => RdpScancode::std(0x32),
        ViewerKeyCode::Char(',' | '<') => RdpScancode::std(0x33),
        ViewerKeyCode::Char('.' | '>') => RdpScancode::std(0x34),
        ViewerKeyCode::Char('/' | '?') => RdpScancode::std(0x35),
        ViewerKeyCode::RightShift => RdpScancode::std(0x36),
        ViewerKeyCode::LeftAlt => RdpScancode::std(0x38),
        ViewerKeyCode::RightAlt => RdpScancode::ext(0x38),
        ViewerKeyCode::Space => RdpScancode::std(0x39),
        ViewerKeyCode::F(n @ 1..=10) => RdpScancode::std(0x3A + n),
        ViewerKeyCode::F(11) => RdpScancode::std(0x57),
        ViewerKeyCode::F(12) => RdpScancode::std(0x58),
        ViewerKeyCode::F(n @ 13..=23) => RdpScancode::std(0x64 + (n - 13)),
        ViewerKeyCode::F(24) => RdpScancode::std(0x76),
        ViewerKeyCode::IntlBackslash => RdpScancode::std(0x56),
        ViewerKeyCode::Home => RdpScancode::ext(0x47),
        ViewerKeyCode::Up => RdpScancode::ext(0x48),
        ViewerKeyCode::PageUp => RdpScancode::ext(0x49),
        ViewerKeyCode::Left => RdpScancode::ext(0x4B),
        ViewerKeyCode::Right => RdpScancode::ext(0x4D),
        ViewerKeyCode::End => RdpScancode::ext(0x4F),
        ViewerKeyCode::Down => RdpScancode::ext(0x50),
        ViewerKeyCode::PageDown => RdpScancode::ext(0x51),
        ViewerKeyCode::Insert => RdpScancode::ext(0x52),
        ViewerKeyCode::Delete => RdpScancode::ext(0x53),
        ViewerKeyCode::LeftSuper => RdpScancode::ext(0x5B),
        ViewerKeyCode::RightSuper => RdpScancode::ext(0x5C),
        ViewerKeyCode::Menu => RdpScancode::ext(0x5D),
        ViewerKeyCode::CapsLock => RdpScancode::std(0x3A),
        ViewerKeyCode::NumLock => RdpScancode::std(0x45),
        ViewerKeyCode::ScrollLock => RdpScancode::std(0x46),
        ViewerKeyCode::PrintScreen => RdpScancode::ext(0x37),
        ViewerKeyCode::Pause => RdpScancode::ext(0x45),
        _ => return None,
    })
}

const RDP_MODIFIERS: [RdpScancode; 8] = [
    RdpScancode::std(0x2A),
    RdpScancode::std(0x36),
    RdpScancode::std(0x1D),
    RdpScancode::ext(0x1D),
    RdpScancode::std(0x38),
    RdpScancode::ext(0x38),
    RdpScancode::ext(0x5B),
    RdpScancode::ext(0x5C),
];

pub fn keycode_to_x11_keysym(code: ViewerKeyCode) -> Option<u32> {
    Some(match code {
        ViewerKeyCode::Char(c) => {
            let cp = c as u32;
            if cp <= 0xFF {
                cp
            } else {
                0x0100_0000 | cp
            }
        }
        ViewerKeyCode::Enter => 0xFF0D,
        ViewerKeyCode::Escape => 0xFF1B,
        ViewerKeyCode::Backspace => 0xFF08,
        ViewerKeyCode::Tab => 0xFF09,
        ViewerKeyCode::Space => 0x0020,
        ViewerKeyCode::Left => 0xFF51,
        ViewerKeyCode::Up => 0xFF52,
        ViewerKeyCode::Right => 0xFF53,
        ViewerKeyCode::Down => 0xFF54,
        ViewerKeyCode::Home => 0xFF50,
        ViewerKeyCode::End => 0xFF57,
        ViewerKeyCode::PageUp => 0xFF55,
        ViewerKeyCode::PageDown => 0xFF56,
        ViewerKeyCode::Insert => 0xFF63,
        ViewerKeyCode::Delete => 0xFFFF,
        ViewerKeyCode::LeftShift => 0xFFE1,
        ViewerKeyCode::RightShift => 0xFFE2,
        ViewerKeyCode::LeftControl => 0xFFE3,
        ViewerKeyCode::RightControl => 0xFFE4,
        ViewerKeyCode::LeftAlt => 0xFFE9,
        ViewerKeyCode::RightAlt => 0xFFEA,
        ViewerKeyCode::LeftSuper => 0xFFEB,
        ViewerKeyCode::RightSuper => 0xFFEC,
        ViewerKeyCode::CapsLock => 0xFFE5,
        ViewerKeyCode::NumLock => 0xFF7F,
        ViewerKeyCode::ScrollLock => 0xFF14,
        ViewerKeyCode::PrintScreen => 0xFF61,
        ViewerKeyCode::Pause => 0xFF13,
        ViewerKeyCode::Menu => 0xFF67,
        ViewerKeyCode::IntlBackslash => 0x003C,
        ViewerKeyCode::F(n @ 1..=24) => 0xFFBD + u32::from(n),
        ViewerKeyCode::F(_) => return None,
    })
}

fn shift_char(c: char) -> char {
    match c {
        'a'..='z' => c.to_ascii_uppercase(),
        '`' => '~',
        '1' => '!',
        '2' => '@',
        '3' => '#',
        '4' => '$',
        '5' => '%',
        '6' => '^',
        '7' => '&',
        '8' => '*',
        '9' => '(',
        '0' => ')',
        '-' => '_',
        '=' => '+',
        '[' => '{',
        ']' => '}',
        '\\' => '|',
        ';' => ':',
        '\'' => '"',
        ',' => '<',
        '.' => '>',
        '/' => '?',
        _ => c,
    }
}

const VNC_MODIFIERS: [u32; 8] = [
    0xFFE1, 0xFFE2, 0xFFE3, 0xFFE4, 0xFFE9, 0xFFEA, 0xFFEB, 0xFFEC,
];

// =========================================================================
// RDP CLIPRDR Backend (Bidirectional UTF-16LE / ASCII Clipboard)
// =========================================================================

#[derive(Debug)]
struct RdpClipboardBackend {
    temp_dir: String,
    event_tx: mpsc::Sender<ViewerEvent>,
    cmd_tx: mpsc::UnboundedSender<ClipboardMessage>,
    local_text: String,
    last_requested_format: Option<u32>,
}

impl RdpClipboardBackend {
    fn new(
        event_tx: mpsc::Sender<ViewerEvent>,
        cmd_tx: mpsc::UnboundedSender<ClipboardMessage>,
    ) -> Self {
        Self {
            temp_dir: std::env::temp_dir().to_string_lossy().into_owned(),
            event_tx,
            cmd_tx,
            local_text: String::new(),
            last_requested_format: None,
        }
    }

    fn set_local_text(&mut self, text: String) {
        self.local_text = text;
    }
}

impl AsAny for RdpClipboardBackend {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }
}

impl CliprdrBackend for RdpClipboardBackend {
    fn temporary_directory(&self) -> &str {
        &self.temp_dir
    }

    fn client_capabilities(&self) -> ClipboardGeneralCapabilityFlags {
        ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES
    }

    fn on_ready(&mut self) {}
    fn on_request_format_list(&mut self) {}
    fn on_process_negotiated_capabilities(&mut self, _caps: ClipboardGeneralCapabilityFlags) {}

    fn on_remote_copy(&mut self, available_formats: &[ClipboardFormat]) {
        if let Some(fmt) = available_formats
            .iter()
            .find(|f| f.id == ClipboardFormatId::new(13))
            .or_else(|| {
                available_formats
                    .iter()
                    .find(|f| f.id == ClipboardFormatId::new(1))
            })
        {
            self.last_requested_format = Some(fmt.id.value());
            let _ = self.cmd_tx.send(ClipboardMessage::SendInitiatePaste(fmt.id));
        }
    }

    fn on_format_data_request(&mut self, request: FormatDataRequest) {
        let resp = if request.format == ClipboardFormatId::new(13) {
            let utf16: Vec<u8> = self
                .local_text
                .encode_utf16()
                .chain(std::iter::once(0))
                .flat_map(u16::to_le_bytes)
                .collect();
            FormatDataResponse::new_data(utf16)
        } else if request.format == ClipboardFormatId::new(1) {
            let mut ascii: Vec<u8> = self.local_text.bytes().collect();
            ascii.push(0);
            FormatDataResponse::new_data(ascii)
        } else {
            FormatDataResponse::new_error()
        };
        let _ = self.cmd_tx.send(ClipboardMessage::SendFormatData(resp));
    }

    fn on_format_data_response(&mut self, response: FormatDataResponse<'_>) {
        if response.is_error() {
            return;
        }
        let data = response.data();
        let text = if self.last_requested_format == Some(1) {
            let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
            String::from_utf8_lossy(&data[..end]).into_owned()
        } else {
            let u16s: Vec<u16> = data
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_le_bytes(c))
                .take_while(|&v| v != 0)
                .collect();
            String::from_utf16_lossy(&u16s)
        };
        if !text.is_empty() {
            let _ = self.event_tx.try_send(ViewerEvent::ClipboardText(text));
        }
    }

    fn on_file_contents_request(&mut self, _request: FileContentsRequest) {}
    fn on_file_contents_response(&mut self, _response: FileContentsResponse<'_>) {}
    fn on_lock(&mut self, _data_id: LockDataId) {}
    fn on_unlock(&mut self, _data_id: LockDataId) {}
}

// =========================================================================
// RDP TLS TOFU Certificate Verifier (Ring Crypto Provider — Zero CMake/NASM)
// =========================================================================

#[derive(Debug)]
struct TofuRdpCertVerifier {
    pinned_sha256: Option<String>,
    observed_sha256: Arc<Mutex<Option<String>>>,
    algs: WebPkiSupportedAlgorithms,
}

impl TofuRdpCertVerifier {
    fn new(pinned_sha256: Option<String>, observed_sha256: Arc<Mutex<Option<String>>>) -> Self {
        Self {
            pinned_sha256: pinned_sha256.map(|s| s.replace(':', "").to_ascii_lowercase()),
            observed_sha256,
            algs: rustls::crypto::ring::default_provider().signature_verification_algorithms,
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn format_colon_fingerprint(hex: &str) -> String {
    let norm: String = hex
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect::<String>()
        .to_ascii_uppercase();
    norm.as_bytes()
        .chunks(2)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join(":")
}

impl ServerCertVerifier for TofuRdpCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let actual_hex = sha256_hex(end_entity.as_ref());
        if let Ok(mut guard) = self.observed_sha256.lock() {
            *guard = Some(actual_hex.clone());
        }
        match self.pinned_sha256.as_deref() {
            Some(expected) if expected == actual_hex => Ok(ServerCertVerified::assertion()),
            Some(_) => Err(rustls::Error::General(format!(
                "RDP_CERT_MISMATCH:{actual_hex}"
            ))),
            None => Err(rustls::Error::General(format!(
                "RDP_CERT_UNTRUSTED:{actual_hex}"
            ))),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

pub fn take_next_rdp_pdu(buf: &mut Vec<u8>) -> Option<(Action, Vec<u8>)> {
    let info = ironrdp::pdu::find_size(buf).ok().flatten()?;
    if buf.len() < info.length {
        return None;
    }
    let frame: Vec<u8> = buf.drain(..info.length).collect();
    Some((info.action, frame))
}

/// Extracts the raw X.509 `SubjectPublicKeyInfo.subjectPublicKey` BIT STRING payload
/// required by MS-CSSP Section 2.2.1.2 (`pubKeyAuth`) during CredSSP/NLA authentication.
pub fn extract_tls_server_public_key(cert_der: &[u8]) -> Result<Vec<u8>, String> {
    use x509_cert::der::Decode as _;
    let cert = x509_cert::Certificate::from_der(cert_der)
        .map_err(|e| format!("Failed to parse RDP server X.509 certificate: {e}"))?;
    let bytes = cert
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .raw_bytes();
    if bytes.is_empty() {
        return Err("RDP server X.509 certificate has empty SubjectPublicKey".into());
    }
    Ok(bytes.to_vec())
}

async fn read_next_hinted_pdu<S>(
    stream: &mut S,
    incoming: &mut Vec<u8>,
    read_buf: &mut [u8],
    hint: &dyn PduHint,
    eof_msg: &str,
) -> Result<Vec<u8>, String>
where
    S: AsyncReadExt + Unpin,
{
    loop {
        if let Some((_, size)) = hint.find_size(incoming).map_err(|e| e.to_string())? {
            if incoming.len() >= size {
                return Ok(incoming.drain(..size).collect());
            }
        }
        let n = stream
            .read(read_buf)
            .await
            .map_err(|e| format!("{eof_msg}: {e}"))?;
        if n == 0 {
            return Err(eof_msg.to_string());
        }
        incoming.extend_from_slice(&read_buf[..n]);
    }
}

async fn drive_sequence_until<S, Seq, F>(
    stream: &mut S,
    incoming: &mut Vec<u8>,
    read_buf: &mut [u8],
    buf: &mut ironrdp::core::WriteBuf,
    seq: &mut Seq,
    eof_msg: &str,
    mut stop: F,
) -> Result<(), String>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
    Seq: Sequence,
    F: FnMut(&Seq) -> bool,
{
    while !stop(seq) && !seq.state().is_terminal() {
        buf.clear();
        let written = if let Some(hint) = seq.next_pdu_hint() {
            let pdu = read_next_hinted_pdu(stream, incoming, read_buf, hint, eof_msg).await?;
            seq.step(&pdu, buf).map_err(|e| e.to_string())?
        } else {
            seq.step_no_input(buf).map_err(|e| e.to_string())?
        };
        if let Some(size) = written.size() {
            stream
                .write_all(&buf[..size])
                .await
                .map_err(|e| format!("RDP write failed: {e}"))?;
            let _ = stream.flush().await;
        }
    }
    Ok(())
}

pub fn build_rdp_connector_config(params: &RdpViewerParams) -> Result<Config, String> {
    let username = params.username.trim();
    if username.is_empty() {
        return Err("RDP username is required".to_string());
    }
    let width = params.width.clamp(640, 3840);
    let height = params.height.clamp(480, 2160);

    Ok(Config {
        desktop_size: DesktopSize { width, height },
        desktop_scale_factor: 100,
        enable_tls: true,
        enable_credssp: true,
        credentials: Credentials::UsernamePassword {
            username: username.to_string(),
            password: params.password.clone(),
        },
        domain: params
            .domain
            .as_deref()
            .map(str::trim)
            .filter(|d| !d.is_empty())
            .map(str::to_string),
        client_build: 0,
        client_name: "rustterm".into(),
        keyboard_type: ironrdp::pdu::gcc::KeyboardType::IbmEnhanced,
        keyboard_subtype: 0,
        keyboard_functional_keys_count: 12,
        keyboard_layout: 0x0409,
        ime_file_name: String::new(),
        bitmap: None,
        dig_product_id: String::new(),
        client_dir: String::new(),
        alternate_shell: String::new(),
        work_dir: String::new(),
        platform: ironrdp::pdu::rdp::capability_sets::MajorPlatformType::UNSPECIFIED,
        hardware_id: None,
        request_data: None,
        autologon: true,
        enable_audio_playback: false,
        performance_flags: ironrdp::pdu::rdp::client_info::PerformanceFlags::default(),
        license_cache: None,
        timezone_info: Default::default(),
        compression_type: None,
        enable_server_pointer: true,
        pointer_software_rendering: false,
        multitransport_flags: None,
    })
}

fn rdp_key_events_for_code(code: ViewerKeyCode, pressed: bool) -> Vec<FastPathInputEvent> {
    if let Some(sc) = keycode_to_rdp_scancode(code) {
        let mut flags = if pressed {
            KeyboardFlags::empty()
        } else {
            KeyboardFlags::RELEASE
        };
        if sc.extended {
            flags |= KeyboardFlags::EXTENDED;
        }
        vec![FastPathInputEvent::KeyboardEvent(flags, sc.code)]
    } else if let ViewerKeyCode::Char(ch) = code {
        let flags = if pressed {
            KeyboardFlags::empty()
        } else {
            KeyboardFlags::RELEASE
        };
        let mut buf16 = [0u16; 2];
        ch.encode_utf16(&mut buf16)
            .iter()
            .map(|&u| FastPathInputEvent::UnicodeKeyboardEvent(flags, u))
            .collect()
    } else {
        Vec::new()
    }
}

fn rdp_unicode_text_events(text: &str) -> Vec<FastPathInputEvent> {
    let mut events = Vec::new();
    for ch in text.chars() {
        if ch == '\n' || ch == '\r' {
            events.push(FastPathInputEvent::KeyboardEvent(
                KeyboardFlags::empty(),
                0x1C,
            ));
            events.push(FastPathInputEvent::KeyboardEvent(
                KeyboardFlags::RELEASE,
                0x1C,
            ));
            continue;
        }
        let mut buf16 = [0u16; 2];
        for u in ch.encode_utf16(&mut buf16).iter().copied() {
            events.push(FastPathInputEvent::UnicodeKeyboardEvent(
                KeyboardFlags::empty(),
                u,
            ));
            events.push(FastPathInputEvent::UnicodeKeyboardEvent(
                KeyboardFlags::RELEASE,
                u,
            ));
        }
    }
    events
}

// =========================================================================
// Embedded RDP Session Runner
// =========================================================================

pub async fn run_rdp_viewer(
    params: RdpViewerParams,
    mut input_rx: mpsc::Receiver<ViewerInputEvent>,
    event_tx: mpsc::Sender<ViewerEvent>,
) {
    let host_port = format!("{}:{}", params.host, params.port);
    let config = match build_rdp_connector_config(&params) {
        Ok(c) => c,
        Err(e) => {
            let _ = event_tx.send(ViewerEvent::Error(e)).await;
            let _ = event_tx.send(ViewerEvent::Disconnected).await;
            return;
        }
    };

    let _ = event_tx
        .send(ViewerEvent::Status(format!(
            "Connecting to RDP {host_port}..."
        )))
        .await;

    let mut tcp = match tokio::time::timeout(
        Duration::from_secs(12),
        TcpStream::connect((params.host.as_str(), params.port)),
    )
    .await
    {
        Ok(Ok(s)) => {
            let _ = s.set_nodelay(true);
            s
        }
        Ok(Err(e)) => {
            let _ = event_tx
                .send(ViewerEvent::Error(format!("TCP connect failed: {e}")))
                .await;
            let _ = event_tx.send(ViewerEvent::Disconnected).await;
            return;
        }
        Err(_) => {
            let _ = event_tx
                .send(ViewerEvent::Error(format!(
                    "Timed out connecting to {host_port}"
                )))
                .await;
            let _ = event_tx.send(ViewerEvent::Disconnected).await;
            return;
        }
    };

    let addr = match tcp.peer_addr() {
        Ok(a) => a,
        Err(e) => {
            let _ = event_tx.send(ViewerEvent::Error(e.to_string())).await;
            let _ = event_tx.send(ViewerEvent::Disconnected).await;
            return;
        }
    };

    let (clip_tx, mut clip_rx) = mpsc::unbounded_channel();
    let mut connector = ClientConnector::new(config.clone(), addr);
    connector.attach_static_channel(CliprdrClient::new(Box::new(RdpClipboardBackend::new(
        event_tx.clone(),
        clip_tx,
    ))));

    let mut buf = ironrdp::core::WriteBuf::new();
    let mut read_buf = vec![0u8; 32 * 1024];
    let mut incoming = Vec::new();

    if let Err(e) = drive_sequence_until(
        &mut tcp,
        &mut incoming,
        &mut read_buf,
        &mut buf,
        &mut connector,
        "RDP X.224 handshake closed by server",
        |c| c.should_perform_security_upgrade(),
    )
    .await
    {
        let _ = event_tx.send(ViewerEvent::Error(e)).await;
        let _ = event_tx.send(ViewerEvent::Disconnected).await;
        return;
    }

    let observed_cert = Arc::new(Mutex::new(None));
    let verifier = Arc::new(TofuRdpCertVerifier::new(
        params.trusted_cert_sha256.clone(),
        Arc::clone(&observed_cert),
    ));
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls_cfg = match rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
    {
        Ok(b) => b
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth(),
        Err(e) => {
            let _ = event_tx
                .send(ViewerEvent::Error(format!("TLS config error: {e}")))
                .await;
            let _ = event_tx.send(ViewerEvent::Disconnected).await;
            return;
        }
    };

    let tls_connector = TlsConnector::from(Arc::new(tls_cfg));
    let Ok(server_name) = ServerName::try_from(params.host.clone()) else {
        let _ = event_tx
            .send(ViewerEvent::Error("Invalid RDP hostname or IP".into()))
            .await;
        let _ = event_tx.send(ViewerEvent::Disconnected).await;
        return;
    };

    let mut tls_stream = match tls_connector.connect(server_name, tcp).await {
        Ok(s) => s,
        Err(e) => {
            let observed = observed_cert.lock().ok().and_then(|g| g.clone());
            if let Some(actual_hex) = observed {
                if let Some(ref expected) = params.trusted_cert_sha256 {
                    let _ = event_tx
                        .send(ViewerEvent::CertMismatch {
                            host_port: host_port.clone(),
                            expected: expected.clone(),
                            actual: actual_hex,
                        })
                        .await;
                } else {
                    let _ = event_tx
                        .send(ViewerEvent::CertVerifyRequired {
                            host_port: host_port.clone(),
                            sha256_hex: actual_hex,
                        })
                        .await;
                }
            } else {
                let _ = event_tx
                    .send(ViewerEvent::Error(format!("RDP TLS handshake failed: {e}")))
                    .await;
            }
            let _ = event_tx.send(ViewerEvent::Disconnected).await;
            return;
        }
    };

    let server_cert_der = tls_stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .map(|c| c.as_ref());
    let server_pubkey = match server_cert_der
        .ok_or_else(|| "RDP server presented no TLS certificate".to_string())
        .and_then(extract_tls_server_public_key)
    {
        Ok(pk) => pk,
        Err(e) => {
            let _ = event_tx.send(ViewerEvent::Error(e)).await;
            let _ = event_tx.send(ViewerEvent::Disconnected).await;
            return;
        }
    };
    connector.mark_security_upgrade_as_done();

    if connector.should_perform_credssp() {
        let _ = event_tx
            .send(ViewerEvent::Status("Authenticating via CredSSP / NLA...".into()))
            .await;
        let selected_protocol = match connector.state {
            connector::ClientConnectorState::Credssp {
                selected_protocol, ..
            } => selected_protocol,
            _ => ironrdp::pdu::nego::SecurityProtocol::HYBRID,
        };
        let Ok((mut credssp, mut ts_req)) = CredsspSequence::init(
            config.credentials.clone(),
            config.domain.as_deref(),
            selected_protocol,
            connector::ServerName::new(params.host.clone()),
            server_pubkey,
            None,
        ) else {
            let _ = event_tx
                .send(ViewerEvent::Error("CredSSP initialization failed".into()))
                .await;
            let _ = event_tx.send(ViewerEvent::Disconnected).await;
            return;
        };

        let mut cred_buf = ironrdp::core::WriteBuf::new();
        loop {
            cred_buf.clear();
            let result = {
                let mut gen = credssp.process_ts_request(ts_req);
                match gen.resolve_to_result() {
                    Ok(res) => res,
                    Err(e) => {
                        let _ = event_tx
                            .send(ViewerEvent::Error(format!("CredSSP authentication failed: {e}")))
                            .await;
                        let _ = event_tx.send(ViewerEvent::Disconnected).await;
                        return;
                    }
                }
            };
            if let Ok(written) = credssp.handle_process_result(result, &mut cred_buf) {
                if let Some(sz) = written.size() {
                    if tls_stream.write_all(&cred_buf[..sz]).await.is_err() {
                        let _ = event_tx.send(ViewerEvent::Disconnected).await;
                        return;
                    }
                    let _ = tls_stream.flush().await;
                }
            } else {
                let _ = event_tx.send(ViewerEvent::Disconnected).await;
                return;
            }
            let Some(hint) = credssp.next_pdu_hint() else {
                break;
            };
            let pdu = loop {
                if let Some((_, size)) = hint.find_size(&incoming).ok().flatten() {
                    if incoming.len() >= size {
                        break incoming.drain(..size).collect::<Vec<u8>>();
                    }
                }
                let n = match tls_stream.read(&mut read_buf).await {
                    Ok(0) => {
                        let _ = event_tx
                            .send(ViewerEvent::Error(
                                "Server closed connection during NLA login (verify username, domain, and password)"
                                    .into(),
                            ))
                            .await;
                        let _ = event_tx.send(ViewerEvent::Disconnected).await;
                        return;
                    }
                    Err(e) => {
                        let _ = event_tx
                            .send(ViewerEvent::Error(format!(
                                "NLA TLS read error: {e} (verify credentials or server NLA policy)"
                            )))
                            .await;
                        let _ = event_tx.send(ViewerEvent::Disconnected).await;
                        return;
                    }
                    Ok(n) => n,
                };
                incoming.extend_from_slice(&read_buf[..n]);
            };
            match credssp.decode_server_message(&pdu) {
                Ok(Some(next_req)) => ts_req = next_req,
                Ok(None) => break,
                Err(e) => {
                    let _ = event_tx
                        .send(ViewerEvent::Error(format!("CredSSP rejected credentials: {e}")))
                        .await;
                    let _ = event_tx.send(ViewerEvent::Disconnected).await;
                    return;
                }
            }
        }
        connector.mark_credssp_as_done();
    }

    let _ = event_tx
        .send(ViewerEvent::Status(
            "Negotiating RDP channels & display capabilities...".into(),
        ))
        .await;
    if let Err(e) = drive_sequence_until(
        &mut tls_stream,
        &mut incoming,
        &mut read_buf,
        &mut buf,
        &mut connector,
        "RDP session closed during setup",
        |_| false,
    )
    .await
    {
        let _ = event_tx.send(ViewerEvent::Error(e)).await;
        let _ = event_tx.send(ViewerEvent::Disconnected).await;
        return;
    }

    let conn_result = match connector.state {
        connector::ClientConnectorState::Connected { result } => result,
        _ => {
            let _ = event_tx
                .send(ViewerEvent::Error("RDP capability negotiation failed".into()))
                .await;
            let _ = event_tx.send(ViewerEvent::Disconnected).await;
            return;
        }
    };

    let io_channel_id = conn_result.io_channel_id;
    let user_channel_id = conn_result.user_channel_id;
    let (width, height) = match validate_framebuffer_dims(
        conn_result.desktop_size.width,
        conn_result.desktop_size.height,
    ) {
        Ok(dims) => dims,
        Err(msg) => {
            let _ = event_tx.send(ViewerEvent::Error(msg)).await;
            let _ = event_tx.send(ViewerEvent::Disconnected).await;
            return;
        }
    };
    let _ = event_tx
        .send(ViewerEvent::Connected {
            width: u32::from(width),
            height: u32::from(height),
        })
        .await;

    let mut image = DecodedImage::new(
        ironrdp::graphics::image_processing::PixelFormat::RgbA32,
        width,
        height,
    );
    let mut active = ActiveStageBuilder {
        static_channels: conn_result.static_channels,
        user_channel_id,
        io_channel_id,
        message_channel_id: conn_result.message_channel_id,
        share_id: conn_result.share_id,
        compression_type: conn_result.compression_type,
        enable_server_pointer: conn_result.enable_server_pointer,
        pointer_software_rendering: conn_result.pointer_software_rendering,
    }
    .build();

    'session: loop {
        while let Some((action, pdu)) = take_next_rdp_pdu(&mut incoming) {
            let outputs = match active.process(&mut image, action, &pdu) {
                Ok(o) => o,
                Err(e) => {
                    let _ = event_tx.send(ViewerEvent::Error(e.to_string())).await;
                    break 'session;
                }
            };
            for out in outputs {
                match out {
                    ActiveStageOutput::ResponseFrame(frame) => {
                        if !frame.is_empty() && tls_stream.write_all(&frame).await.is_err() {
                            break 'session;
                        }
                    }
                    ActiveStageOutput::GraphicsUpdate(rect) => {
                        let img_w = usize::from(image.width());
                        let img_h = usize::from(image.height());
                        let x = usize::from(rect.left).min(img_w);
                        let y = usize::from(rect.top).min(img_h);
                        let right = (usize::from(rect.right) + 1).min(img_w);
                        let bottom = (usize::from(rect.bottom) + 1).min(img_h);
                        let w = right.saturating_sub(x);
                        let h = bottom.saturating_sub(y);
                        if w > 0 && h > 0 {
                            let src = image.data();
                            let src_stride = img_w * 4;
                            let row_bytes = w * 4;
                            let mut rgba = Vec::with_capacity(row_bytes * h);
                            for row in y..bottom {
                                let off = row * src_stride + x * 4;
                                rgba.extend_from_slice(&src[off..off + row_bytes]);
                            }
                            let _ = event_tx
                                .send(ViewerEvent::FrameUpdate {
                                    x: x as u32,
                                    y: y as u32,
                                    width: w as u32,
                                    height: h as u32,
                                    rgba,
                                })
                                .await;
                        }
                    }
                    ActiveStageOutput::DeactivateAll => {
                        let mut activation = ConnectionActivationSequence::new(
                            config.clone(),
                            io_channel_id,
                            user_channel_id,
                        );
                        if let Err(e) = drive_sequence_until(
                            &mut tls_stream,
                            &mut incoming,
                            &mut read_buf,
                            &mut buf,
                            &mut activation,
                            "RDP session closed during reactivation",
                            |_| false,
                        )
                        .await
                        {
                            let _ = event_tx.send(ViewerEvent::Error(e)).await;
                            break 'session;
                        }
                        if let ConnectionActivationState::Finalized {
                            desktop_size,
                            share_id,
                            enable_server_pointer,
                            pointer_software_rendering,
                        } = activation.connection_activation_state()
                        {
                            active.set_share_id(share_id);
                            active.set_enable_server_pointer(enable_server_pointer);
                            active.set_fastpath_processor(
                                fast_path::ProcessorBuilder {
                                    io_channel_id,
                                    user_channel_id,
                                    share_id,
                                    enable_server_pointer,
                                    pointer_software_rendering,
                                    bulk_decompressor: None,
                                }
                                .build(),
                            );
                            if desktop_size.width != image.width()
                                || desktop_size.height != image.height()
                            {
                                let (new_w, new_h) = match validate_framebuffer_dims(
                                    desktop_size.width,
                                    desktop_size.height,
                                ) {
                                    Ok(dims) => dims,
                                    Err(msg) => {
                                        let _ = event_tx.send(ViewerEvent::Error(msg)).await;
                                        break 'session;
                                    }
                                };
                                image = DecodedImage::new(
                                    ironrdp::graphics::image_processing::PixelFormat::RgbA32,
                                    new_w,
                                    new_h,
                                );
                                let _ = event_tx
                                    .send(ViewerEvent::Resized {
                                        width: u32::from(new_w),
                                        height: u32::from(new_h),
                                    })
                                    .await;
                            }
                        }
                    }
                    ActiveStageOutput::Terminate(_) => break 'session,
                    _ => {}
                }
            }
        }

        tokio::select! {
            read_res = tls_stream.read(&mut read_buf) => {
                let n = match read_res {
                    Ok(0) | Err(_) => break 'session,
                    Ok(n) => n,
                };
                incoming.extend_from_slice(&read_buf[..n]);
            }
            Some(clip_msg) = clip_rx.recv() => {
                if let Some(cliprdr) = active.get_svc_processor_mut::<CliprdrClient>() {
                    if let Ok(svc_msgs) = match clip_msg {
                        ClipboardMessage::SendInitiatePaste(id) => cliprdr.initiate_paste(id),
                        ClipboardMessage::SendFormatData(resp) => cliprdr.submit_format_data(resp),
                        ClipboardMessage::SendInitiateCopy(fmts) => cliprdr.initiate_copy(&fmts),
                        _ => Ok(Vec::new().into()),
                    } {
                        if let Ok(frame) = active.process_svc_processor_messages(svc_msgs) {
                            if tls_stream.write_all(&frame).await.is_err() {
                                break 'session;
                            }
                        }
                    }
                }
            }
            maybe_input = input_rx.recv() => {
                let Some(input) = maybe_input else { break 'session; };
                if let ViewerInputEvent::ClipboardText(text) = input {
                    if let Some(cliprdr) = active.get_svc_processor_mut::<CliprdrClient>() {
                        if let Some(backend) = cliprdr.downcast_backend_mut::<RdpClipboardBackend>() {
                            backend.set_local_text(text);
                        }
                        if let Ok(svc_msgs) = cliprdr.initiate_copy(&[
                            ClipboardFormat::new(ClipboardFormatId::new(13)),
                            ClipboardFormat::new(ClipboardFormatId::new(1)),
                        ]) {
                            if let Ok(frame) = active.process_svc_processor_messages(svc_msgs) {
                                let _ = tls_stream.write_all(&frame).await;
                            }
                        }
                    }
                    continue;
                }
                let fp_events: Vec<FastPathInputEvent> = match input {
                    ViewerInputEvent::PointerMove { x, y } => vec![FastPathInputEvent::MouseEvent(MousePdu {
                        flags: PointerFlags::MOVE,
                        number_of_wheel_rotation_units: 0,
                        x_position: x,
                        y_position: y,
                    })],
                    ViewerInputEvent::PointerButton { x, y, button, pressed } => {
                        let mut flags = match button {
                            ViewerMouseButton::Left => PointerFlags::LEFT_BUTTON,
                            ViewerMouseButton::Right => PointerFlags::RIGHT_BUTTON,
                            ViewerMouseButton::Middle => PointerFlags::MIDDLE_BUTTON_OR_WHEEL,
                        };
                        if pressed {
                            flags |= PointerFlags::DOWN;
                        }
                        vec![FastPathInputEvent::MouseEvent(MousePdu {
                            flags,
                            number_of_wheel_rotation_units: 0,
                            x_position: x,
                            y_position: y,
                        })]
                    }
                    ViewerInputEvent::Scroll { x, y, delta_y, .. } => {
                        let units: i16 = if delta_y > 0 {
                            -120
                        } else if delta_y < 0 {
                            120
                        } else {
                            0
                        };
                        if units == 0 {
                            Vec::new()
                        } else {
                            vec![FastPathInputEvent::MouseEvent(MousePdu {
                                flags: PointerFlags::VERTICAL_WHEEL,
                                number_of_wheel_rotation_units: units,
                                x_position: x,
                                y_position: y,
                            })]
                        }
                    }
                    ViewerInputEvent::Key { code, pressed } => rdp_key_events_for_code(code, pressed),
                    ViewerInputEvent::KeyCombo(codes) => {
                        let mut seq = Vec::new();
                        for &c in &codes {
                            seq.extend(rdp_key_events_for_code(c, true));
                        }
                        for &c in codes.iter().rev() {
                            seq.extend(rdp_key_events_for_code(c, false));
                        }
                        seq
                    }
                    ViewerInputEvent::TypeText(text) => rdp_unicode_text_events(&text),
                    ViewerInputEvent::ReleaseAllModifiers => RDP_MODIFIERS
                        .iter()
                        .map(|sc| {
                            let mut flags = KeyboardFlags::RELEASE;
                            if sc.extended {
                                flags |= KeyboardFlags::EXTENDED;
                            }
                            FastPathInputEvent::KeyboardEvent(flags, sc.code)
                        })
                        .collect(),
                    ViewerInputEvent::Disconnect => break 'session,
                    ViewerInputEvent::ClipboardText(_) => Vec::new(),
                };
                if !fp_events.is_empty() {
                    if let Ok(outputs) = active.process_fastpath_input(&mut image, &fp_events) {
                        for out in outputs {
                            if let ActiveStageOutput::ResponseFrame(frame) = out {
                                let _ = tls_stream.write_all(&frame).await;
                            }
                        }
                    }
                }
            }
        }
    }

    let _ = event_tx.send(ViewerEvent::Disconnected).await;
}

// =========================================================================
// Embedded VNC Session Runner (`vnc-rs`)
// =========================================================================

pub async fn run_vnc_viewer(
    params: VncViewerParams,
    mut input_rx: mpsc::Receiver<ViewerInputEvent>,
    event_tx: mpsc::Sender<ViewerEvent>,
) {
    let host_port = format!("{}:{}", params.host, params.port);
    let _ = event_tx
        .send(ViewerEvent::Status(format!(
            "Connecting to VNC {host_port}..."
        )))
        .await;

    let stream = match tokio::time::timeout(
        Duration::from_secs(12),
        TcpStream::connect((params.host.as_str(), params.port)),
    )
    .await
    {
        Ok(Ok(s)) => {
            let _ = s.set_nodelay(true);
            s
        }
        Ok(Err(e)) => {
            let _ = event_tx
                .send(ViewerEvent::Error(format!("VNC TCP connect failed: {e}")))
                .await;
            let _ = event_tx.send(ViewerEvent::Disconnected).await;
            return;
        }
        Err(_) => {
            let _ = event_tx
                .send(ViewerEvent::Error(format!(
                    "Timed out connecting to VNC {host_port}"
                )))
                .await;
            let _ = event_tx.send(ViewerEvent::Disconnected).await;
            return;
        }
    };

    let pw = params.password.clone();
    let connector = match VncConnector::new(stream)
        .set_auth_method(async move { Ok(pw) })
        .add_encoding(VncEncoding::Zrle)
        .add_encoding(VncEncoding::CopyRect)
        .add_encoding(VncEncoding::Raw)
        .allow_shared(true)
        .set_pixel_format(PixelFormat::rgba())
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            let _ = event_tx.send(ViewerEvent::Error(e.to_string())).await;
            let _ = event_tx.send(ViewerEvent::Disconnected).await;
            return;
        }
    };

    let client = match connector.try_start().await.and_then(|s| s.finish()) {
        Ok(c) => c,
        Err(e) => {
            let _ = event_tx
                .send(ViewerEvent::Error(format!("VNC handshake/auth failed: {e}")))
                .await;
            let _ = event_tx.send(ViewerEvent::Disconnected).await;
            return;
        }
    };

    let mut sent_connected = false;
    let mut fb = VncFramebuffer::default();
    let mut button_mask: u8 = 0;
    let mut shift_down = false;
    let mut refresh = tokio::time::interval(Duration::from_millis(33));
    refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut flush_tick = tokio::time::interval(Duration::from_millis(16));
    flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    async fn apply_vnc_event(
        ev: VncEvent,
        fb: &mut VncFramebuffer,
        sent_connected: &mut bool,
        event_tx: &mpsc::Sender<ViewerEvent>,
    ) -> bool {
        match ev {
            VncEvent::SetResolution(screen) => {
                let (w, h) = match fb.resize(screen.width, screen.height) {
                    Ok(dims) => dims,
                    Err(msg) => {
                        let _ = event_tx.send(ViewerEvent::Error(msg)).await;
                        return false;
                    }
                };
                let msg = if !*sent_connected {
                    *sent_connected = true;
                    ViewerEvent::Connected {
                        width: u32::from(w),
                        height: u32::from(h),
                    }
                } else {
                    ViewerEvent::Resized {
                        width: u32::from(w),
                        height: u32::from(h),
                    }
                };
                let _ = event_tx.send(msg).await;
                true
            }
            VncEvent::RawImage(rect, rgba) => {
                if let Err(msg) = fb.apply_raw_image(
                    u32::from(rect.x),
                    u32::from(rect.y),
                    u32::from(rect.width),
                    u32::from(rect.height),
                    &rgba,
                ) {
                    let _ = event_tx.send(ViewerEvent::Error(msg)).await;
                    return false;
                }
                true
            }
            VncEvent::Copy(dst, src) => {
                if let Err(msg) = fb.apply_copy_rect(
                    u32::from(src.x),
                    u32::from(src.y),
                    u32::from(dst.x),
                    u32::from(dst.y),
                    u32::from(dst.width),
                    u32::from(dst.height),
                ) {
                    let _ = event_tx.send(ViewerEvent::Error(msg)).await;
                    return false;
                }
                true
            }
            VncEvent::Text(text) => {
                if !text.is_empty() {
                    let _ = event_tx.send(ViewerEvent::ClipboardText(text)).await;
                }
                true
            }
            VncEvent::Error(msg) => {
                let _ = event_tx.send(ViewerEvent::Error(msg)).await;
                false
            }
            _ => true,
        }
    }

    loop {
        tokio::select! {
            _ = flush_tick.tick(), if fb.has_dirty() => {
                if let Some((x, y, width, height, rgba)) = fb.take_dirty_update() {
                    let _ = event_tx
                        .send(ViewerEvent::FrameUpdate {
                            x,
                            y,
                            width,
                            height,
                            rgba,
                        })
                        .await;
                }
            }
            _ = refresh.tick() => {
                if client.input(X11Event::Refresh).await.is_err() {
                    break;
                }
            }
            ev_res = client.recv_event() => {
                match ev_res {
                    Ok(ev) => {
                        if !apply_vnc_event(ev, &mut fb, &mut sent_connected, &event_tx).await {
                            break;
                        }
                        // Drain immediately-available tiles in the same burst so all 64x64 ZRLE
                        // tiles composite into `fb` before the next 16ms flush.
                        let mut session_ok = true;
                        for _ in 0..512 {
                            match client.poll_event().await {
                                Ok(Some(next_ev)) => {
                                    if !apply_vnc_event(next_ev, &mut fb, &mut sent_connected, &event_tx).await {
                                        session_ok = false;
                                        break;
                                    }
                                }
                                Ok(None) => break,
                                Err(e) => {
                                    let _ = event_tx.send(ViewerEvent::Error(e.to_string())).await;
                                    session_ok = false;
                                    break;
                                }
                            }
                        }
                        if !session_ok {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = event_tx.send(ViewerEvent::Error(e.to_string())).await;
                        break;
                    }
                }
            }
            maybe_input = input_rx.recv() => {
                let Some(input) = maybe_input else { break; };
                match input {
                    ViewerInputEvent::PointerMove { x, y } => {
                        let _ = client.input(X11Event::PointerEvent((x, y, button_mask).into())).await;
                    }
                    ViewerInputEvent::PointerButton { x, y, button, pressed } => {
                        let bit = match button {
                            ViewerMouseButton::Left => 1 << 0,
                            ViewerMouseButton::Middle => 1 << 1,
                            ViewerMouseButton::Right => 1 << 2,
                        };
                        if pressed {
                            button_mask |= bit;
                        } else {
                            button_mask &= !bit;
                        }
                        let _ = client.input(X11Event::PointerEvent((x, y, button_mask).into())).await;
                    }
                    ViewerInputEvent::Scroll { x, y, delta_x, delta_y } => {
                        let mut bit = 0u8;
                        if delta_y < 0 { bit |= 1 << 3; } else if delta_y > 0 { bit |= 1 << 4; }
                        if delta_x < 0 { bit |= 1 << 5; } else if delta_x > 0 { bit |= 1 << 6; }
                        if bit != 0 {
                            let _ = client.input(X11Event::PointerEvent((x, y, button_mask | bit).into())).await;
                            let _ = client.input(X11Event::PointerEvent((x, y, button_mask).into())).await;
                        }
                    }
                    ViewerInputEvent::Key { code, pressed } => {
                        if matches!(code, ViewerKeyCode::LeftShift | ViewerKeyCode::RightShift) {
                            shift_down = pressed;
                        }
                        let mapped = match code {
                            ViewerKeyCode::Char(c) if shift_down => ViewerKeyCode::Char(shift_char(c)),
                            other => other,
                        };
                        if let Some(sym) = keycode_to_x11_keysym(mapped) {
                            let _ = client.input(X11Event::KeyEvent((sym, pressed).into())).await;
                        }
                    }
                    ViewerInputEvent::KeyCombo(codes) => {
                        for &c in &codes {
                            if let Some(sym) = keycode_to_x11_keysym(c) {
                                let _ = client.input(X11Event::KeyEvent((sym, true).into())).await;
                            }
                        }
                        for &c in codes.iter().rev() {
                            if let Some(sym) = keycode_to_x11_keysym(c) {
                                let _ = client.input(X11Event::KeyEvent((sym, false).into())).await;
                            }
                        }
                    }
                    ViewerInputEvent::TypeText(text) => {
                        for ch in text.chars() {
                            let kc = if ch == '\n' || ch == '\r' {
                                ViewerKeyCode::Enter
                            } else {
                                ViewerKeyCode::Char(ch)
                            };
                            if let Some(sym) = keycode_to_x11_keysym(kc) {
                                let _ = client.input(X11Event::KeyEvent((sym, true).into())).await;
                                let _ = client.input(X11Event::KeyEvent((sym, false).into())).await;
                            }
                        }
                    }
                    ViewerInputEvent::ClipboardText(text) => {
                        let _ = client.input(X11Event::CopyText(text)).await;
                    }
                    ViewerInputEvent::ReleaseAllModifiers => {
                        shift_down = false;
                        for &sym in &VNC_MODIFIERS {
                            let _ = client.input(X11Event::KeyEvent((sym, false).into())).await;
                        }
                    }
                    ViewerInputEvent::Disconnect => break,
                }
            }
        }
    }

    let _ = client.close().await;
    let _ = event_tx.send(ViewerEvent::Disconnected).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_dom_keys_special_combos_rdp_scancodes_and_x11_keysyms() {
        assert_eq!(parse_dom_key("KeyA", "a"), Some(ViewerKeyCode::Char('a')));
        assert_eq!(parse_dom_key("Digit5", "5"), Some(ViewerKeyCode::Char('5')));
        assert_eq!(parse_dom_key("ArrowUp", "ArrowUp"), Some(ViewerKeyCode::Up));
        assert_eq!(parse_dom_key("F12", "F12"), Some(ViewerKeyCode::F(12)));

        let cad = parse_special_combo("ctrl_alt_del").unwrap();
        assert_eq!(
            cad,
            vec![
                ViewerKeyCode::LeftControl,
                ViewerKeyCode::LeftAlt,
                ViewerKeyCode::Delete
            ]
        );
        assert_eq!(
            keycode_to_rdp_scancode(ViewerKeyCode::Delete),
            Some(RdpScancode {
                code: 0x53,
                extended: true
            })
        );
        assert_eq!(keycode_to_x11_keysym(ViewerKeyCode::Delete), Some(0xFFFF));
        assert_eq!(keycode_to_x11_keysym(ViewerKeyCode::Enter), Some(0xFF0D));
    }

    #[test]
    fn validates_rdp_config_and_pdu_framing_and_cert_format() {
        let bad = RdpViewerParams {
            host: "192.0.2.10".into(),
            port: 3389,
            username: "  ".into(),
            password: "pw".into(),
            domain: None,
            width: 1280,
            height: 800,
            trusted_cert_sha256: None,
        };
        assert!(build_rdp_connector_config(&bad).is_err());

        let good = RdpViewerParams {
            host: bad.host.clone(),
            port: bad.port,
            username: "admin".into(),
            password: bad.password.clone(),
            domain: Some("CORP".into()),
            width: bad.width,
            height: bad.height,
            trusted_cert_sha256: bad.trusted_cert_sha256.clone(),
        };
        let cfg = build_rdp_connector_config(&good).unwrap();
        assert_eq!(cfg.domain.as_deref(), Some("CORP"));
        assert_eq!(cfg.desktop_size.width, 1280);

        assert_eq!(format_colon_fingerprint("aabbcc"), "AA:BB:CC");

        let mut buf = vec![0x03, 0x00, 0x00, 0x05, 0xAA, 0x03, 0x00, 0x00, 0x04, 0xBB];
        assert_eq!(take_next_rdp_pdu(&mut buf).unwrap().1.len(), 5);
        assert_eq!(take_next_rdp_pdu(&mut buf).unwrap().1.len(), 4);
        assert!(take_next_rdp_pdu(&mut buf).is_none());

        assert!(extract_tls_server_public_key(b"not-a-der-cert").is_err());
    }

    #[test]
    fn rejects_zero_oversized_and_mismatched_framebuffer_dimensions() {
        assert!(validate_framebuffer_dims(0, 1080).is_err());
        assert!(validate_framebuffer_dims(1920, 0).is_err());
        assert!(validate_framebuffer_dims(65535, 65535).is_err());
        assert!(validate_framebuffer_dims(MAX_VIEWER_WIDTH + 1, 100).is_err());
        assert!(validate_framebuffer_dims(100, MAX_VIEWER_HEIGHT + 1).is_err());
        assert_eq!(validate_framebuffer_dims(3840, 2160).unwrap(), (3840, 2160));

        assert!(validate_frame_update(1920, 1080, 0, 0, 100, 10, 100 * 10 * 4).is_ok());
        assert!(validate_frame_update(1920, 1080, 1900, 0, 100, 10, 100 * 10 * 4).is_err());
        assert!(validate_frame_update(1920, 1080, 0, 0, 100, 10, 100 * 10 * 4 - 1).is_err());
    }

    #[test]
    fn rejects_invalid_vnc_copy_rects_and_uninitialized_framebuffer() {
        assert!(validate_frame_copy(1920, 1080, 0, 0, 100, 100, 200, 150).is_ok());
        assert!(validate_frame_copy(0, 0, 0, 0, 0, 0, 10, 10).is_err());
        assert!(validate_frame_copy(1920, 1080, 0, 0, 0, 0, 0, 10).is_err());
        assert!(validate_frame_copy(1920, 1080, 1900, 0, 0, 0, 100, 10).is_err());
        assert!(validate_frame_copy(1920, 1080, 0, 0, 1900, 0, 100, 10).is_err());
        assert!(validate_frame_copy(1920, 1080, u32::MAX, 0, 0, 0, 10, 10).is_err());
    }

    #[test]
    fn vnc_framebuffer_coalesces_zrle_tiles_forces_opaque_alpha_and_copies_overlapping_rects() {
        let mut fb = VncFramebuffer::default();
        fb.resize(1920, 1080).unwrap();

        // Simulate a full 1920x1080 ZRLE/Raw initial frame split into 510 64x64 tiles
        // with alpha=0 on the wire (as sent by many Raw-encoding VNC servers).
        let mut tile_count = 0usize;
        let mut y = 0u32;
        while y < 1080 {
            let h = (1080 - y).min(64);
            let mut x = 0u32;
            while x < 1920 {
                let w = (1920 - x).min(64);
                let mut tile = vec![0u8; (w * h * 4) as usize];
                let r = ((x / 64) as u8).wrapping_mul(7);
                let g = ((y / 64) as u8).wrapping_mul(13);
                let b = 0x5A;
                for px in tile.as_chunks_mut::<4>().0 {
                    px[0] = r;
                    px[1] = g;
                    px[2] = b;
                    px[3] = 0; // transparent wire padding byte must be forced to 255
                }
                fb.apply_raw_image(x, y, w, h, &tile).unwrap();
                tile_count += 1;
                x += 64;
            }
            y += 64;
        }
        assert_eq!(tile_count, 510);
        assert!(fb.has_dirty());

        // All 510 tiles coalesce into ONE single full-screen update with opaque alpha=255
        let (dx, dy, dw, dh, rgba) = fb.take_dirty_update().expect("expected coalesced update");
        assert_eq!((dx, dy, dw, dh), (0, 0, 1920, 1080));
        assert_eq!(rgba.len(), 1920 * 1080 * 4);
        assert!(!fb.has_dirty());
        assert!(fb.take_dirty_update().is_none());

        // Verify top-left, center, and bottom-right pixels have exact RGB + alpha=255
        let sample = |px_x: usize, px_y: usize| {
            let off = (px_y * 1920 + px_x) * 4;
            [rgba[off], rgba[off + 1], rgba[off + 2], rgba[off + 3]]
        };
        assert_eq!(sample(0, 0), [0, 0, 0x5A, 255]);
        assert_eq!(sample(64 * 10 + 5, 64 * 8 + 3), [70, 104, 0x5A, 255]);
        assert_eq!(sample(1919, 1079), [29 * 7, 16 * 13, 0x5A, 255]);

        // Verify overlapping CopyRect (downward & rightward scroll overlap) preserves source pixels
        let mut small = VncFramebuffer::default();
        small.resize(4, 4).unwrap();
        let mut init = Vec::with_capacity(4 * 4 * 4);
        for row in 0..4u8 {
            for col in 0..4u8 {
                init.extend_from_slice(&[row * 10 + col, 1, 2, 0]);
            }
        }
        small.apply_raw_image(0, 0, 4, 4, &init).unwrap();
        let _ = small.take_dirty_update();

        // Copy 3x3 from (0,0) to (1,1) (overlapping both right and down)
        small.apply_copy_rect(0, 0, 1, 1, 3, 3).unwrap();
        let (cx, cy, cw, ch, copied) = small.take_dirty_update().unwrap();
        assert_eq!((cx, cy, cw, ch), (1, 1, 3, 3));
        // Row 0 of copied rect == original row 0 cols 0..3 -> [0, 1, 2]
        assert_eq!([copied[0], copied[4], copied[8]], [0, 1, 2]);
        // Row 2 of copied rect == original row 2 cols 0..3 -> [20, 21, 22]
        let row2 = 2 * 3 * 4;
        assert_eq!([copied[row2], copied[row2 + 4], copied[row2 + 8]], [20, 21, 22]);
        assert_eq!(copied[row2 + 3], 255);
    }
}
