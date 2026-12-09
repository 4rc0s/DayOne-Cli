//! TUI layout kept between runs in `{config_dir}/tui-state.toml`.
//!
//! This is app-written state, not configuration: it lives apart from
//! `config.toml` so saving it never rewrites a file the user edits by hand.
//! It is only a convenience, so a missing or unreadable file means the
//! default layout rather than an error.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

const FILE_NAME: &str = "tui-state.toml";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct TuiState {
    /// The Journals pane was hidden (Ctrl+B) when the TUI last changed it.
    pub sidebar_hidden: bool,
}

impl TuiState {
    fn path(config_dir: &Path) -> PathBuf {
        config_dir.join(FILE_NAME)
    }

    /// The saved layout, or the default when there is none or it can't be read.
    pub fn load(config_dir: &Path) -> Self {
        fs::read_to_string(Self::path(config_dir))
            .ok()
            .and_then(|contents| toml::from_str(&contents).ok())
            .unwrap_or_default()
    }

    /// Write the layout via a temp file and rename, so a crash mid-write
    /// leaves the previous file rather than a truncated one.
    pub fn save(&self, config_dir: &Path) -> Result<()> {
        fs::create_dir_all(config_dir)
            .with_context(|| format!("creating {}", config_dir.display()))?;
        let path = Self::path(config_dir);
        let tmp = config_dir.join(format!(".{FILE_NAME}.{}.tmp", std::process::id()));
        let contents = toml::to_string(self).context("serializing TUI state")?;
        fs::write(&tmp, contents).with_context(|| format!("writing {}", tmp.display()))?;
        if let Err(e) = fs::rename(&tmp, &path) {
            let _ = fs::remove_file(&tmp);
            return Err(e).with_context(|| format!("replacing {}", path.display()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_file_loads_default() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert_eq!(TuiState::load(dir.path()), TuiState::default());
    }

    #[test]
    fn save_then_load_round_trips() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state = TuiState {
            sidebar_hidden: true,
        };
        state.save(dir.path()).expect("save");
        assert_eq!(TuiState::load(dir.path()), state);
        // No temp file is left behind.
        let names: Vec<_> = fs::read_dir(dir.path())
            .expect("read dir")
            .map(|e| e.expect("entry").file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from(FILE_NAME)]);
    }

    #[test]
    fn corrupt_file_loads_default() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::write(dir.path().join(FILE_NAME), "sidebar_hidden = \"maybe\"\n[[").expect("write");
        assert_eq!(TuiState::load(dir.path()), TuiState::default());
    }

    #[test]
    fn unknown_and_missing_keys_are_tolerated() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::write(dir.path().join(FILE_NAME), "future_key = 3\n").expect("write");
        assert_eq!(TuiState::load(dir.path()), TuiState::default());
    }

    #[test]
    fn save_creates_missing_config_dir() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nested = dir.path().join("cfg");
        TuiState {
            sidebar_hidden: true,
        }
        .save(&nested)
        .expect("save");
        assert!(TuiState::load(&nested).sidebar_hidden);
    }
}
