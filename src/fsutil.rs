use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub const METADATA_LIMIT: u64 = 16 * 1024 * 1024;

pub fn open_regular(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Expected a regular file",
        ));
    }
    Ok(file)
}

pub fn read_text(path: &Path) -> io::Result<String> {
    let mut contents = String::new();
    open_regular(path)?
        .take(METADATA_LIMIT + 1)
        .read_to_string(&mut contents)?;
    if contents.len() as u64 > METADATA_LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Metadata file exceeds the size limit",
        ));
    }
    Ok(contents)
}

pub fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> io::Result<T> {
    serde_json::from_str(&read_text(path)?).map_err(io::Error::other)
}

pub fn children(path: &Path) -> impl Iterator<Item = PathBuf> + use<> {
    fs::read_dir(path)
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
}

pub fn canonical_entry(path: &Path) -> io::Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Expected a file path"))?;
    Ok(fs::canonicalize(path.parent().unwrap_or(Path::new(".")))?.join(name))
}

pub fn command_name(path: &Path) -> String {
    let name = path.file_name().expect("command paths have a filename");
    name.to_str()
        .map_or_else(|| format!("{name:?}"), str::to_owned)
}

pub fn safe_display(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        if character.is_control() {
            escaped.extend(character.escape_default());
        } else {
            escaped.push(character);
        }
    }
    escaped
}

pub mod path_serde {
    use super::*;

    #[derive(Serialize, Deserialize)]
    #[serde(untagged)]
    enum Representation<'a> {
        Text(std::borrow::Cow<'a, str>),
        Unix { unix_bytes: Vec<u8> },
    }

    fn representation(path: &Path) -> Representation<'_> {
        match path.to_str() {
            Some(text) => Representation::Text(text.into()),
            None => Representation::Unix {
                unix_bytes: path.as_os_str().as_bytes().to_vec(),
            },
        }
    }

    fn path(value: Representation<'_>) -> PathBuf {
        match value {
            Representation::Text(text) => PathBuf::from(text.as_ref()),
            Representation::Unix { unix_bytes } => PathBuf::from(OsString::from_vec(unix_bytes)),
        }
    }

    pub fn serialize<S: Serializer>(value: &Path, serializer: S) -> Result<S::Ok, S::Error> {
        representation(value).serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<PathBuf, D::Error> {
        Representation::deserialize(deserializer).map(path)
    }

    pub mod optional {
        use super::*;

        pub fn serialize<S: Serializer>(
            value: &Option<PathBuf>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            value.as_deref().map(representation).serialize(serializer)
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<PathBuf>, D::Error> {
            Option::<Representation<'_>>::deserialize(deserializer).map(|value| value.map(path))
        }
    }
}
