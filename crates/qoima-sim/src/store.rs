//! The device's flash, as files in a directory.

use qoima_storage::device::{Slot, Store, StoreError};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// One file per slot: `keys`, `counter`, `entry-<id>`.
#[derive(Debug)]
pub struct FileStore {
    dir: PathBuf,
}

fn private_file(path: &Path) -> std::io::Result<File> {
    let mut o = OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)
}

/// Creates `dir` readable by the owner only.
pub fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(dir)
}

/// Writes `data` to `path` atomically: a temporary file, synced, renamed
/// over the old one, then the directory synced.
pub fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut f = private_file(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    if let Some(parent) = path.parent() {
        // Directory fsync makes the rename durable; not every platform
        // allows opening a directory, so failure here is ignored.
        if let Ok(d) = File::open(parent) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

impl FileStore {
    /// A store in `dir`, created if missing.
    pub fn open(dir: &Path) -> std::io::Result<FileStore> {
        create_private_dir(dir)?;
        Ok(FileStore { dir: dir.to_path_buf() })
    }

    fn path(&self, slot: Slot) -> PathBuf {
        self.dir.join(match slot {
            Slot::Keys => String::from("keys"),
            Slot::Counter => String::from("counter"),
            Slot::Entry(id) => format!("entry-{id}"),
        })
    }
}

impl Store for FileStore {
    fn read(&self, slot: Slot) -> Result<Option<Vec<u8>>, StoreError> {
        match File::open(self.path(slot)) {
            Ok(mut f) => {
                let mut v = Vec::new();
                f.read_to_end(&mut v).map_err(|_| StoreError)?;
                Ok(Some(v))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(StoreError),
        }
    }

    fn write(&mut self, slot: Slot, data: &[u8]) -> Result<(), StoreError> {
        write_atomic(&self.path(slot), data).map_err(|_| StoreError)
    }

    fn remove(&mut self, slot: Slot) -> Result<(), StoreError> {
        match fs::remove_file(self.path(slot)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(StoreError),
        }
    }

    fn entry_ids(&self) -> Result<Vec<u32>, StoreError> {
        let mut ids = Vec::new();
        for e in fs::read_dir(&self.dir).map_err(|_| StoreError)? {
            let e = e.map_err(|_| StoreError)?;
            let name = e.file_name();
            let Some(name) = name.to_str() else { continue };
            if let Some(id) = name.strip_prefix("entry-").and_then(|n| n.parse::<u32>().ok())
                && format!("entry-{id}") == name
            {
                ids.push(id);
            }
        }
        ids.sort_unstable();
        Ok(ids)
    }
}
