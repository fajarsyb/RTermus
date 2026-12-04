//! Local filesystem browsing and safe download path helpers for the dual-pane file manager.

use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefaultLocalDirs {
    pub home_dir: String,
    pub downloads_dir: String,
}

/// Returns the user's home and downloads directories, falling back cleanly if unavailable.
pub fn default_local_dirs() -> DefaultLocalDirs {
    if let Some(dirs) = directories::UserDirs::new() {
        let home_dir = dirs.home_dir().to_string_lossy().into_owned();
        let downloads_dir = dirs
            .download_dir()
            .filter(|p| p.is_dir())
            .unwrap_or_else(|| dirs.home_dir())
            .to_string_lossy()
            .into_owned();
        DefaultLocalDirs {
            home_dir,
            downloads_dir,
        }
    } else {
        let fallback = std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .to_string_lossy()
            .into_owned();
        DefaultLocalDirs {
            home_dir: fallback.clone(),
            downloads_dir: fallback,
        }
    }
}

/// Lists entries in a local directory, sorted directories-first then case-insensitive name.
pub fn list_local_dir(path: &str) -> Result<Vec<LocalEntry>, String> {
    let read_dir =
        std::fs::read_dir(path).map_err(|e| format!("Failed to read directory '{path}': {e}"))?;
    let mut entries = Vec::new();
    for entry in read_dir {
        let entry = entry.map_err(|e| format!("Failed to read entry in '{path}': {e}"))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let entry_path = entry.path();
        let (is_dir, size) = match std::fs::metadata(&entry_path).or_else(|_| entry.metadata()) {
            Ok(meta) => {
                let dir = meta.is_dir();
                (dir, if dir { 0 } else { meta.len() })
            }
            Err(_) => (false, 0),
        };
        entries.push(LocalEntry {
            name,
            path: entry_path.to_string_lossy().into_owned(),
            is_dir,
            size,
        });
    }
    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(entries)
}

/// Validates a remote filename/path and returns a traversal-safe target path inside `local_dir`.
pub fn safe_download_target(local_dir: &Path, remote_name: &str) -> Result<PathBuf, String> {
    if remote_name.is_empty() {
        return Err("Remote filename must not be empty".to_string());
    }
    if remote_name.contains('\0') {
        return Err("Remote filename must not contain NUL bytes".to_string());
    }
    if remote_name.ends_with('/') || remote_name.ends_with('\\') {
        return Err("Remote filename must not end with a path separator".to_string());
    }
    let mut last_segment = "";
    for segment in remote_name.split(['/', '\\']) {
        if segment == ".." {
            return Err("Remote filename must not contain '..' path traversal".to_string());
        }
        last_segment = segment;
    }
    if last_segment.is_empty() || last_segment == "." {
        return Err(format!("Invalid remote filename: '{remote_name}'"));
    }
    let mut components = Path::new(last_segment).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => Ok(local_dir.join(last_segment)),
        _ => Err(format!("Unsafe remote filename: '{remote_name}'")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_local_dir_and_blocks_download_path_traversal() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir(tmp.path().join("alpha dir")).unwrap();
        std::fs::create_dir(tmp.path().join("Zulu dir")).unwrap();
        std::fs::write(tmp.path().join("firmware 1.bin"), b"\x00\xff\x01\x02").unwrap();
        std::fs::write(tmp.path().join("café ☕.cfg"), b"ok").unwrap();

        let entries = list_local_dir(tmp.path().to_str().unwrap()).unwrap();
        assert_eq!(entries.len(), 4);
        assert!(entries[0].is_dir);
        assert_eq!(entries[0].name, "alpha dir");
        assert!(entries[1].is_dir);
        assert_eq!(entries[1].name, "Zulu dir");
        assert!(!entries[2].is_dir);
        assert_eq!(entries[2].name, "café ☕.cfg");
        assert_eq!(entries[2].size, 2);
        assert!(!entries[3].is_dir);
        assert_eq!(entries[3].name, "firmware 1.bin");
        assert_eq!(entries[3].size, 4);
        assert_eq!(
            entries[3].path,
            tmp.path().join("firmware 1.bin").to_string_lossy()
        );

        assert!(safe_download_target(tmp.path(), "../evil.sh").is_err());
        assert!(safe_download_target(tmp.path(), "..\\evil.exe").is_err());
        assert!(safe_download_target(tmp.path(), "sub/../evil.sh").is_err());
        assert!(safe_download_target(tmp.path(), "..").is_err());
        assert!(safe_download_target(tmp.path(), ".").is_err());
        assert!(safe_download_target(tmp.path(), "sub/.").is_err());
        assert!(safe_download_target(tmp.path(), "").is_err());
        assert!(safe_download_target(tmp.path(), "/").is_err());
        assert!(safe_download_target(tmp.path(), "///").is_err());
        assert!(safe_download_target(tmp.path(), "dir/").is_err());
        assert!(safe_download_target(tmp.path(), "dir\\").is_err());
        assert!(safe_download_target(tmp.path(), "evil\0.bin").is_err());

        let ok = safe_download_target(tmp.path(), "/etc/nginx/my config.conf").unwrap();
        assert_eq!(ok, tmp.path().join("my config.conf"));

        let win_ok = safe_download_target(tmp.path(), "C:\\configs\\café ☕.cfg").unwrap();
        assert_eq!(win_ok, tmp.path().join("café ☕.cfg"));
    }

    #[test]
    fn returns_default_local_dirs() {
        let dirs = default_local_dirs();
        assert!(!dirs.home_dir.is_empty());
        assert!(!dirs.downloads_dir.is_empty());
    }
}
