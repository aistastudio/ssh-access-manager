//! Per-profile SSH login secrets with a dedicated Keychain-protected key.
use super::*;

pub(crate) const MAX: usize = 1023;
fn name(id: &str) -> String {
    format!("{}.vault", revision(id.as_bytes()))
}

pub(crate) fn saved(root: &Path, id: &str) -> Result<bool> {
    let Some(dir) = directory(root, false)? else {
        return Ok(false);
    };
    Ok(fs::symlink_metadata(dir.join(name(id))).is_ok_and(|m| regular(&m)))
}

pub(crate) fn forget(root: &Path, id: &str) -> Result<()> {
    let Some(dir) = directory(root, false)? else {
        return Ok(());
    };
    let _lock = Lock::acquire(&dir)?;
    let path = dir.join(name(id));
    match fs::symlink_metadata(&path) {
        Ok(m) if regular(&m) => {
            fs::remove_file(path)?;
            sync_directory(&dir)?;
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(Unavailable),
    }
}

fn binding(scope: &[u8], id: &str, target: &[u8]) -> Vec<u8> {
    [
        scope,
        b"\0ssh-login-v1\0",
        revision(id.as_bytes()).as_bytes(),
        target,
    ]
    .concat()
}

pub(crate) fn load(root: &Path, id: &str, target: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let Some(dir) = directory(root, false)? else {
        return Ok(None);
    };
    let Some(data) = read_bounded(&dir.join(name(id)), MAX + OVERHEAD)? else {
        return Ok(None);
    };
    if data.len() <= OVERHEAD || !data.starts_with(FORMAT) {
        return Err(Unavailable);
    }
    let scope = context(&dir);
    let key = Session::default().key(&dir, &scope, false)?;
    decrypt(&key, &binding(&scope, id, target), &data).map(Some)
}

pub(crate) fn save(root: &Path, id: &str, target: &[u8], secret: &[u8]) -> Result<()> {
    if secret.is_empty() || secret.len() > MAX {
        return Err(Unavailable);
    }
    let dir = directory(root, true)?.ok_or(Unavailable)?;
    let _lock = Lock::acquire(&dir)?;
    let scope = context(&dir);
    let key = Session::default().key(&dir, &scope, true)?;
    let data = encrypt(&key, &binding(&scope, id, target), secret)?;
    atomic_write(&dir, &name(id), &data, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn encrypted_bound_and_removable_without_keychain() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("logins");
        let p = b"fixture passphrase";
        assert!(load(&root, "p1", b"key").unwrap().is_none());
        assert!(!root.exists());
        save(&root, "p1", b"key", p).unwrap();
        assert!(saved(&root, "p1").unwrap());
        assert_eq!(load(&root, "p1", b"key").unwrap().unwrap().as_slice(), p);
        assert!(load(&root, "p1", b"password").is_err());
        let bytes = fs::read(root.join(name("p1"))).unwrap();
        assert!(!bytes.windows(p.len()).any(|b| b == p));
        fs::copy(root.join(name("p1")), root.join(name("p2"))).unwrap();
        assert!(load(&root, "p2", b"key").is_err());
        save(&root, "p1", b"key", b"new").unwrap();
        assert_eq!(
            load(&root, "p1", b"key").unwrap().unwrap().as_slice(),
            b"new"
        );
        test_lock(&root, true);
        assert!(load(&root, "p1", b"key").is_err());
        forget(&root, "p1").unwrap();
        assert!(!saved(&root, "p1").unwrap());
        assert!(saved(&root, "p2").unwrap());
    }
}
