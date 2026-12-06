//! Select and stage the contacts the native PEERSTORE importer will verify.
use super::{Result, prefix::write_new};
use std::{
    borrow::Cow,
    fs::{self, File},
    io::{self, Read},
    path::{Path, PathBuf},
};

const BUNDLED_NAME: &str = "gnunet-bootstrap.hello";
const BUNDLED_URI: &[u8] = include_bytes!("../../node/hellos/gnunet-bootstrap.hello");
const MAX_CONTACTS: usize = 1024;
const MAX_CONTACT_BYTES: u64 = u16::MAX as u64;

#[derive(Debug, Default, Eq, PartialEq)]
pub(super) enum Selection {
    #[default]
    Bundled,
    Directory(PathBuf),
    Disabled,
}

struct Contact {
    name: Cow<'static, str>,
    bytes: Cow<'static, [u8]>,
}

pub(super) struct Assets(Vec<Contact>);

impl Assets {
    pub(super) fn load(selection: &Selection) -> Result<Self> {
        let contacts = match selection {
            Selection::Bundled => vec![Contact {
                name: Cow::Borrowed(BUNDLED_NAME),
                bytes: Cow::Borrowed(BUNDLED_URI),
            }],
            Selection::Directory(directory) => read_directory(directory)?,
            Selection::Disabled => Vec::new(),
        };
        Ok(Self(contacts))
    }

    /// Return whether the prefix now contains contacts to import by default.
    pub(super) fn stage(&self, data: &Path) -> io::Result<bool> {
        if self.0.is_empty() {
            return Ok(false);
        }
        let hellos = data.join("hellos");
        fs::create_dir_all(&hellos)?;
        for contact in &self.0 {
            write_new(&hellos.join(contact.name.as_ref()), &contact.bytes)?;
        }
        Ok(true)
    }
}

fn read_directory(directory: &Path) -> Result<Vec<Contact>> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() || paths.len() == MAX_CONTACTS {
            return Err(format!(
                "HELLO input must contain at most {MAX_CONTACTS} regular contact files"
            )
            .into());
        }
        paths.push(entry.path());
    }
    if paths.is_empty() {
        return Err("HELLO input directory is empty; use --no-hellos to disable staging".into());
    }
    paths.sort_unstable();
    paths
        .into_iter()
        .enumerate()
        .map(|(index, path)| {
            let mut bytes = Vec::new();
            File::open(&path)?
                .take(MAX_CONTACT_BYTES + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() as u64 > MAX_CONTACT_BYTES || !bytes.starts_with(b"gnunet://hello/") {
                return Err(
                    format!("expected a bounded GNUnet HELLO URI in {}", path.display()).into(),
                );
            }
            Ok(Contact {
                name: Cow::Owned(format!("{index:04}.hello")),
                bytes: Cow::Owned(bytes),
            })
        })
        .collect()
}
