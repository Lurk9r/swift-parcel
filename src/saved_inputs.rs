use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use swiftparcel::normalize_tcp_address;

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub(crate) struct SavedInputs {
    pub address: String,
    pub port: Option<u16>,
    #[serde(with = "windows_path")]
    pub source: Option<PathBuf>,
    #[serde(with = "windows_path")]
    pub receive_folder: Option<PathBuf>,
}

pub(crate) fn settings_path() -> Option<PathBuf> {
    let local = PathBuf::from(std::env::var_os("LOCALAPPDATA")?);
    local
        .is_absolute()
        .then(|| local.join("SwiftParcel").join("tcp-inputs.json"))
}

impl SavedInputs {
    pub(crate) fn load(path: &Path) -> Self {
        let Ok(file) = fs::File::open(path) else {
            return Self::default();
        };
        let Ok(saved) = serde_json::from_reader::<_, Self>(std::io::BufReader::new(file)) else {
            return Self::default();
        };
        let address = saved.address.trim();
        Self {
            address: if normalize_tcp_address(address).is_ok() {
                address.to_owned()
            } else {
                String::new()
            },
            port: saved.port.filter(|&p| p > 0),
            ..saved
        }
    }

    pub(crate) fn restored_source(&self) -> Option<PathBuf> {
        self.source
            .as_ref()
            .filter(|path| path.is_absolute() && path.is_file())
            .cloned()
    }

    pub(crate) fn restored_receive_folder(&self) -> Option<PathBuf> {
        self.receive_folder
            .as_ref()
            .filter(|path| path.is_absolute() && path.is_dir())
            .cloned()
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
        Self {
            address,
            port,
            ..self.clone()
        }
    }

    pub(crate) fn save_changes(&self, previous: &Self, path: &Path) -> Result<()> {
        if self.address == previous.address && self.port == previous.port {
            return Ok(());
        }
        // Retain edits made by a second window since this window loaded its inputs.
        Self::update(path, |saved| {
            if self.address != previous.address {
                saved.address.clone_from(&self.address);
            }
            if self.port != previous.port {
                saved.port = self.port;
            }
        })
    }

    pub(crate) fn update(path: &Path, edit: impl FnOnce(&mut Self)) -> Result<()> {
        let mut saved = Self::load(path);
        edit(&mut saved);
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

// Win32 paths can contain UTF-16 code units that a UTF-8 string cannot represent.
mod windows_path {
    use std::{
        ffi::OsString,
        os::windows::ffi::{OsStrExt, OsStringExt},
        path::PathBuf,
    };

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(
        path: &Option<PathBuf>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        path.as_ref()
            .map(|path| path.as_os_str().encode_wide().collect::<Vec<_>>())
            .serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<PathBuf>, D::Error> {
        Ok(Option::<Vec<u16>>::deserialize(deserializer)?
            .map(|wide| PathBuf::from(OsString::from_wide(&wide))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remembers_inputs_and_merges_changes_from_another_window() {
        let folder = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let path = folder.path().join("SwiftParcel").join("tcp-inputs.json");
        let defaults = SavedInputs::load(&path);
        let first = defaults.with_edits(" [2001:db8::42] ", "45123");
        first.save_changes(&defaults, &path).unwrap();
        let reopened = SavedInputs::load(&path);
        assert_eq!(reopened.address, "[2001:db8::42]");
        assert_eq!(reopened.port, Some(45123));

        let another = first.with_edits(&first.address, "65535");
        another.save_changes(&first, &path).unwrap();
        let from_first = first.with_edits("peer.example", "45123");
        from_first.save_changes(&first, &path).unwrap();
        let reopened = SavedInputs::load(&path);
        assert_eq!(reopened.address, "peer.example");
        assert_eq!(reopened.port, Some(65535));
    }

    #[test]
    fn retains_valid_inputs_after_bad_edits_and_respects_clearing() {
        let valid = SavedInputs::default().with_edits("192.0.2.33", "51000");
        let bad = valid.with_edits("https://peer.example", "70000");
        assert_eq!(bad.address, valid.address);
        assert_eq!(bad.port, valid.port);
        let blank = bad.with_edits("", "");
        assert!(blank.address.is_empty());
        assert_eq!(blank.port, None);
    }

    #[test]
    fn remembers_selections_and_restores_only_existing_paths_of_the_right_kind() {
        let workspace = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let settings = workspace.path().join("tcp-inputs.json");
        fs::write(&settings, r#"{"address":"peer.example","port":51000}"#).unwrap();
        let before_selection = SavedInputs::load(&settings);
        assert_eq!(before_selection.address, "peer.example");
        assert_eq!(before_selection.port, Some(51000));
        assert!(before_selection.restored_source().is_none());
        assert!(before_selection.restored_receive_folder().is_none());

        let source = workspace.path().join("전송 자료.zip");
        let folder = workspace.path().join("받을 폴더");
        fs::write(&source, b"test").unwrap();
        fs::create_dir(&folder).unwrap();
        SavedInputs::update(&settings, |saved| saved.source = Some(source.clone())).unwrap();
        SavedInputs::update(&settings, |saved| {
            saved.receive_folder = Some(folder.clone())
        })
        .unwrap();
        before_selection
            .with_edits("peer.example", "51234")
            .save_changes(&before_selection, &settings)
            .unwrap();

        let restarted = SavedInputs::load(&settings);
        assert_eq!(restarted.port, Some(51234));
        assert_eq!(
            restarted.restored_source().as_deref(),
            Some(source.as_path())
        );
        assert_eq!(
            restarted.restored_receive_folder().as_deref(),
            Some(folder.as_path())
        );

        fs::remove_file(source).unwrap();
        fs::remove_dir(&folder).unwrap();
        fs::write(folder, b"replaced directory").unwrap();
        let restarted = SavedInputs::load(&settings);
        assert!(restarted.restored_source().is_none());
        assert!(restarted.restored_receive_folder().is_none());
    }
}
