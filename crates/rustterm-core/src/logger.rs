//! Sanitized, ANSI-stripped session file logger (FR-108).

use std::fs::{create_dir_all, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use chrono::Utc;

use crate::highlighter::strip_ansi;
use crate::platform::{set_private_dir_perms, set_private_file_perms};

/// Replaces path separators, colons, spaces, and unsafe characters with `_`
/// so session names like `Core/SW-01:mgmt` produce safe cross-platform filenames.
pub fn sanitize_log_filename(session_name: &str) -> String {
    let cleaned: String = session_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        "session".to_string()
    } else {
        trimmed.to_string()
    }
}

pub struct SessionLogger {
    path: PathBuf,
    file: File,
}

impl SessionLogger {
    pub fn open(dir: &Path, session_name: &str) -> io::Result<Self> {
        create_dir_all(dir)?;
        set_private_dir_perms(dir)?;
        let safe = sanitize_log_filename(session_name);
        let stamp = Utc::now().format("%Y%m%d_%H%M%S");
        let path = dir.join(format!("{safe}_{stamp}.log"));
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&path)?;
        set_private_file_perms(&path)?;
        Ok(Self { path, file })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Writes terminal output bytes after stripping ANSI escape codes.
    pub fn write_chunk(&mut self, bytes: &[u8]) -> io::Result<()> {
        let lossy = String::from_utf8_lossy(bytes);
        let clean = strip_ansi(&lossy);
        self.file.write_all(clean.as_bytes())?;
        self.file.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_special_chars_and_writes_ansi_free_log() {
        assert_eq!(sanitize_log_filename("Core/SW-01:mgmt"), "Core_SW-01_mgmt");
        assert_eq!(sanitize_log_filename("///:::"), "session");

        let tmp = tempfile::tempdir().unwrap();
        let mut logger = SessionLogger::open(tmp.path(), "Core/SW-01:mgmt").unwrap();
        assert!(logger
            .path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("Core_SW-01_mgmt_"));

        logger
            .write_chunk(b"\x1b[36m10.0.0.1\x1b[0m \x1b[1;32mup\x1b[0m\n")
            .unwrap();
        let contents = std::fs::read_to_string(logger.path()).unwrap();
        assert_eq!(contents, "10.0.0.1 up\n");
    }

    #[test]
    fn logger_sets_private_file_permissions() {
        let tmp = tempfile::tempdir().unwrap();
        let log_dir = tmp.path().join("private-logs");
        let logger = SessionLogger::open(&log_dir, "Core-SW").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::metadata(&log_dir).unwrap().permissions().mode() & 0o777;
            let file_mode = std::fs::metadata(logger.path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }
        let _ = logger;
    }
}
