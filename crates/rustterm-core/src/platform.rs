//! Cross-platform OS path and shell abstractions (NFR-004, FR-102, FR-108).

use std::path::{Path, PathBuf};

use directories::ProjectDirs;

/// Restricts directory permissions to owner-only (`0700`) on Unix platforms.
pub fn set_private_dir_perms(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Restricts file permissions to owner read/write (`0600`) on Unix platforms.
pub fn set_private_file_perms(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostOs {
    MacOs,
    Windows,
    Linux,
    Other,
}

pub fn current_os() -> HostOs {
    if cfg!(target_os = "macos") {
        HostOs::MacOs
    } else if cfg!(target_os = "windows") {
        HostOs::Windows
    } else if cfg!(target_os = "linux") {
        HostOs::Linux
    } else {
        HostOs::Other
    }
}

/// Returns the OS-standard application data directory:
/// - macOS: ~/Library/Application Support/io.rustterm.RustTerm
/// - Windows: %APPDATA%\rustterm\RustTerm\data
/// - Linux: ~/.local/share/rustterm
pub fn app_data_dir() -> PathBuf {
    if let Some(proj) = ProjectDirs::from("io", "rustterm", "RustTerm") {
        proj.data_dir().to_path_buf()
    } else {
        std::env::temp_dir().join("rustterm")
    }
}

pub fn vault_db_path() -> PathBuf {
    app_data_dir().join("rustterm.db")
}

pub fn default_logs_dir() -> PathBuf {
    app_data_dir().join("logs")
}

/// Resolves the preferred interactive local shell for the current OS.
pub fn default_local_shell() -> String {
    #[cfg(windows)]
    {
        std::env::var("COMSPEC").unwrap_or_else(|_| "powershell.exe".to_string())
    }
    #[cfg(not(windows))]
    {
        std::env::var("SHELL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "/bin/sh".to_string())
    }
}

/// Returns the primary native package manager command for the current OS (FR-408).
pub fn native_package_manager() -> &'static str {
    match current_os() {
        HostOs::MacOs => "brew",
        HostOs::Windows => "winget",
        HostOs::Linux => "apt",
        HostOs::Other => "sh",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_non_empty_paths_and_shell() {
        assert!(!default_local_shell().is_empty());
        assert!(vault_db_path().ends_with("rustterm.db"));
        assert!(default_logs_dir().ends_with("logs"));
    }
}
