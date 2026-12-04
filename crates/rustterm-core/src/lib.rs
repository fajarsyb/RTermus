//! RustTerm Core — headless, cross-platform remote computing & network toolbox engine.

pub mod crypto;
pub mod customizer;
pub mod daemons;
pub mod ftp;
pub mod highlighter;
pub mod known_hosts;
pub mod local_fs;
pub mod logger;
pub mod macros;
pub mod manager;
pub mod monitor;
pub mod packages;
pub mod platform;
pub mod pty;
pub mod remote_desktop;
pub mod remote_viewer;
pub mod rsh;
pub mod serial;
pub mod sftp;
pub mod ssh;
pub mod store;
pub mod telnet;
pub mod tools;
pub mod tunnels;

pub fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_crate_version() {
        assert_eq!(crate_version(), "0.1.0");
    }
}
