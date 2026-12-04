//! Файл сейфа на диске: открыть, создать, сохранить (атомарно, с .bak),
//! не затереть чужие изменения из другой сессии.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::Res;
use crate::crypto::{self, KdfParams, SALT_LEN, SecretKey};
use crate::tree::{self, Dir};
use crate::twofa::TwoFa;

pub struct Vault {
    pub path: PathBuf,
    pub root: Dir,
    /// 2FA при открытии (секрет хранится внутри сейфа).
    pub twofa: Option<TwoFa>,
    key: SecretKey,
    kdf: KdfParams,
    salt: [u8; SALT_LEN],
    /// SHA-256 файла, каким мы его прочитали/записали в последний раз.
    disk_hash: [u8; 32],
}

fn hash(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn io_err(what: &str, path: &Path, e: std::io::Error) -> String {
    format!("{what} {}: {e}", path.display())
}

pub fn bak_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".bak");
    PathBuf::from(s)
}

fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// Создаёт файл (только если его ещё нет) с правами 600 и пишет данные с fsync.
fn write_new(path: &Path, data: &[u8]) -> Res<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| io_err("не могу создать", path, e))?;
    f.write_all(data).map_err(|e| io_err("не могу записать", path, e))?;
    f.sync_all().map_err(|e| io_err("fsync", path, e))?;
    Ok(())
}

fn sync_dir(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

impl Vault {
    pub fn create(path: &Path, password: &[u8], kdf: KdfParams) -> Res<Vault> {
        if path.exists() {
            return Err(format!("{} уже существует", path.display()));
        }
        let dir = parent_dir(path);
        if !dir.exists() {
            fs::create_dir_all(dir).map_err(|e| io_err("не могу создать папку", dir, e))?;
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }
        let salt = crypto::random_bytes()?;
        let key = crypto::derive_key(password, &salt, kdf)?;
        let root = Dir { mtime: tree::now(), ..Dir::default() };
        let data = crypto::encrypt(&key, kdf, salt, &root.serialize(&[]))?;
        write_new(path, &data)?;
        sync_dir(dir);
        Ok(Vault { path: path.to_path_buf(), root, twofa: None, key, kdf, salt, disk_hash: hash(&data) })
    }

    pub fn open(path: &Path, password: &[u8]) -> Res<Vault> {
        let data = fs::read(path).map_err(|e| match e.kind() {
            ErrorKind::NotFound => format!("сейф {} не найден. Создать новый: pw init", path.display()),
            _ => io_err("не могу прочитать", path, e),
        })?;
        let h = crypto::Header::parse(&data)?;
        let key = crypto::derive_key(password, &h.salt, h.kdf)?;
        let plain = crypto::decrypt(&key, &data)?;
        let (root, extra) = Dir::deserialize(&plain)?;
        let twofa = TwoFa::decode(&extra)?;
        Ok(Vault { path: path.to_path_buf(), root, twofa, key, kdf: h.kdf, salt: h.salt, disk_hash: hash(&data) })
    }

    pub fn check_password(&self, password: &[u8]) -> Res<bool> {
        Ok(crypto::derive_key(password, &self.salt, self.kdf)? == self.key)
    }

    /// Атомарно записывает сейф: tmp → fsync → прошлая версия в .bak → rename.
    pub fn save(&mut self) -> Res<()> {
        let data = {
            let plain = self.root.serialize(&TwoFa::encode(self.twofa.as_ref()));
            crypto::encrypt(&self.key, self.kdf, self.salt, &plain)?
        };

        // Блокировка + проверка, что файл не менялся с момента, как мы его прочитали.
        // Вторая сессия ждёт на flock, потом читает уже новый файл — хэш не совпадёт.
        let cur = File::open(&self.path).map_err(|e| io_err("сейф пропал с диска:", &self.path, e))?;
        if unsafe { libc::flock(cur.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err("не удалось заблокировать файл сейфа".into());
        }
        let on_disk = fs::read(&self.path).map_err(|e| io_err("не могу прочитать", &self.path, e))?;
        if hash(&on_disk) != self.disk_hash {
            return Err("сейф на диске изменила другая сессия pw — изменение НЕ сохранено. \
                        Выйди и открой сейф заново."
                .into());
        }

        let dir = parent_dir(&self.path);
        let name = self.path.file_name().ok_or("плохой путь к сейфу")?.to_string_lossy().into_owned();
        let tmp = dir.join(format!(".{name}.tmp{}", std::process::id()));
        let _ = fs::remove_file(&tmp);
        write_new(&tmp, &data)?;

        let bak = bak_path(&self.path);
        let _ = fs::remove_file(&bak);
        if fs::hard_link(&self.path, &bak).is_err() {
            // ФС без жёстких ссылок — просто копия.
            let _ = fs::copy(&self.path, &bak);
            let _ = fs::set_permissions(&bak, fs::Permissions::from_mode(0o600));
        }
        if let Err(e) = fs::rename(&tmp, &self.path) {
            let _ = fs::remove_file(&tmp);
            return Err(io_err("не могу заменить", &self.path, e));
        }
        sync_dir(dir);
        self.disk_hash = hash(&data);
        Ok(())
    }

    /// Новый мастер-пароль: новая соль, новый ключ, перешифровка.
    /// .bak после этого тоже заменяется копией в новом пароле — чтобы старый пароль
    /// больше ничего не открывал.
    pub fn change_password(&mut self, new_password: &[u8], kdf: KdfParams) -> Res<()> {
        let salt = crypto::random_bytes()?;
        let key = crypto::derive_key(new_password, &salt, kdf)?;
        let old_key = std::mem::replace(&mut self.key, key);
        let old_salt = std::mem::replace(&mut self.salt, salt);
        let old_kdf = std::mem::replace(&mut self.kdf, kdf);
        if let Err(e) = self.save() {
            self.key = old_key;
            self.salt = old_salt;
            self.kdf = old_kdf;
            return Err(e);
        }
        self.refresh_backup();
        Ok(())
    }

    /// .bak := текущий файл. Нужен после смены пароля и включения 2FA, чтобы
    /// старая копия не открывалась старым паролем / без кода.
    pub fn refresh_backup(&self) {
        let bak = bak_path(&self.path);
        let _ = fs::remove_file(&bak);
        if fs::hard_link(&self.path, &bak).is_err() {
            let _ = fs::copy(&self.path, &bak);
            let _ = fs::set_permissions(&bak, fs::Permissions::from_mode(0o600));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::tests::FAST;
    use zeroize::Zeroizing;

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pw-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn p(s: &str) -> Vec<String> {
        tree::resolve(&[], s).unwrap()
    }

    #[test]
    fn create_open_save() {
        let d = tmpdir("cos");
        let path = d.join("sub/vault.pw");
        let mut v = Vault::create(&path, b"master", FAST).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(Vault::create(&path, b"master", FAST).is_err());

        v.root.set_file(&p("/gmail/work/password"), Zeroizing::new("s3cret".into())).unwrap();
        v.save().unwrap();
        assert!(bak_path(&path).exists());
        let raw = fs::read(&path).unwrap();
        assert!(!raw.windows(6).any(|w| w == b"s3cret" || w == b"gmail/"));

        let v2 = Vault::open(&path, b"master").unwrap();
        assert_eq!(&**v2.root.get_file(&p("/gmail/work/password")).unwrap().value, "s3cret");
        assert!(Vault::open(&path, b"wrong").is_err());
        assert!(v2.check_password(b"master").unwrap());
        assert!(!v2.check_password(b"wrong").unwrap());
        // .bak — предыдущая версия, без пароля
        let old = Vault::open(&bak_path(&path), b"master").unwrap();
        assert!(old.root.get(&p("/gmail")).is_none());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn twofa_persisted() {
        let d = tmpdir("2fa");
        let path = d.join("vault.pw");
        let mut v = Vault::create(&path, b"m", FAST).unwrap();
        assert!(v.twofa.is_none());
        v.twofa = Some(TwoFa { secret: Zeroizing::new(vec![7; 20]), recovery: vec![[1; 32], [2; 32]] });
        v.save().unwrap();
        v.refresh_backup();
        let back = Vault::open(&path, b"m").unwrap();
        let t = back.twofa.as_ref().unwrap();
        assert_eq!(&t.secret[..], &[7; 20]);
        assert_eq!(t.recovery.len(), 2);
        assert!(Vault::open(&bak_path(&path), b"m").unwrap().twofa.is_some());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn conflict_detected() {
        let d = tmpdir("conflict");
        let path = d.join("vault.pw");
        Vault::create(&path, b"m", FAST).unwrap();
        let mut a = Vault::open(&path, b"m").unwrap();
        let mut b = Vault::open(&path, b"m").unwrap();
        a.root.mkdir(&p("/from-a"), false).unwrap();
        a.save().unwrap();
        b.root.mkdir(&p("/from-b"), false).unwrap();
        let err = b.save().unwrap_err();
        assert!(err.contains("другая сессия"), "{err}");
        let v = Vault::open(&path, b"m").unwrap();
        assert!(v.root.get(&p("/from-a")).is_some());
        assert!(v.root.get(&p("/from-b")).is_none());
        // a может продолжать сохранять
        a.root.mkdir(&p("/again"), false).unwrap();
        a.save().unwrap();
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn change_password() {
        let d = tmpdir("passwd");
        let path = d.join("vault.pw");
        let mut v = Vault::create(&path, b"old", FAST).unwrap();
        v.root.mkdir(&p("/x"), false).unwrap();
        v.save().unwrap();
        v.change_password(b"new", FAST).unwrap();
        assert!(Vault::open(&path, b"old").is_err());
        assert!(Vault::open(&path, b"new").unwrap().root.get(&p("/x")).is_some());
        assert!(Vault::open(&bak_path(&path), b"old").is_err());
        assert!(Vault::open(&bak_path(&path), b"new").is_ok());
        // после смены пароля сохранение работает
        v.root.mkdir(&p("/y"), false).unwrap();
        v.save().unwrap();
        fs::remove_dir_all(&d).unwrap();
    }
}
