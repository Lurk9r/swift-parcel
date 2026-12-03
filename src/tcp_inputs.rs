use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use swiftparcel::normalize_tcp_address;

#[derive(Clone, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
pub(crate) struct TcpInputs {
    pub address: String,
    pub port: Option<u16>,
}

pub(crate) fn settings_path() -> Option<PathBuf> {
    let local = PathBuf::from(std::env::var_os("LOCALAPPDATA")?);
    local
        .is_absolute()
        .then(|| local.join("SwiftParcel").join("tcp-inputs.json"))
}

impl TcpInputs {
    pub(crate) fn load(path: &Path) -> Self {
        let Ok(file) = fs::File::open(path) else {
            return Self::default();
        };
        let Ok(saved) = serde_json::from_reader::<_, Self>(std::io::BufReader::new(file)) else {
            return Self::default();
        };
        Self::default().with_edits(
            &saved.address,
            &saved.port.map_or_else(String::new, |p| p.to_string()),
        )
    }

    pub(crate) fn with_edits(&self, address: &str, port: &str) -> Self {
        let address = address.trim();
        let port = port.trim();
        let address = if address.is_empty() || normalize_tcp_address(address).is_ok() {
            address.to_owned()
        } else {
            self.address.clone()
        };
        let port = if port.is_empty() {
            None
        } else {
            port.parse::<u16>().ok().filter(|&p| p > 0).or(self.port)
        };
        Self { address, port }
    }

    pub(crate) fn save_changes(&self, previous: &Self, path: &Path) -> Result<()> {
        if self == previous {
            return Ok(());
        }
        // Retain edits made by a second window since this window loaded its inputs.
        let mut saved = Self::load(path);
        if self.address != previous.address {
            saved.address.clone_from(&self.address);
        }
        if self.port != previous.port {
            saved.port = self.port;
        }
        let folder = path
            .parent()
            .context("입력값 저장 폴더를 찾을 수 없습니다.")?;
        fs::create_dir_all(folder)?;
        let mut temporary = tempfile::NamedTempFile::new_in(folder)?;
        serde_json::to_writer(temporary.as_file_mut(), &saved)?;
        temporary.as_file().sync_all()?;
        temporary.persist(path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remembers_inputs_and_merges_changes_from_another_window() {
        let folder = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let path = folder.path().join("SwiftParcel").join("tcp-inputs.json");
        let defaults = TcpInputs::load(&path);
        let first = defaults.with_edits(" [2001:db8::42] ", "45123");
        first.save_changes(&defaults, &path).unwrap();
        let reopened = TcpInputs::load(&path);
        assert_eq!(reopened.address, "[2001:db8::42]");
        assert_eq!(reopened.port, Some(45123));

        let another = first.with_edits(&first.address, "65535");
        another.save_changes(&first, &path).unwrap();
        let from_first = first.with_edits("peer.example", "45123");
        from_first.save_changes(&first, &path).unwrap();
        let reopened = TcpInputs::load(&path);
        assert_eq!(reopened.address, "peer.example");
        assert_eq!(reopened.port, Some(65535));
    }

    #[test]
    fn retains_valid_inputs_after_bad_edits_and_respects_clearing() {
        let valid = TcpInputs::default().with_edits("192.0.2.33", "51000");
        let bad = valid.with_edits("https://peer.example", "70000");
        assert_eq!(bad.address, valid.address);
        assert_eq!(bad.port, valid.port);
        let blank = bad.with_edits("", "");
        assert!(blank.address.is_empty());
        assert_eq!(blank.port, None);
    }
}
