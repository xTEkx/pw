//! Шифрование сейфа: Argon2id (ключ из мастер-пароля) + XChaCha20-Poly1305.
//!
//! Формат файла:
//! ```text
//! "PWV1" | m_kib u32 | t u32 | p u32 | salt 16 | nonce 24 | ciphertext | tag 16
//! ```
//! Весь заголовок (первые 60 байт) идёт в AAD, так что подменить параметры
//! или соль незаметно нельзя.

use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use zeroize::{Zeroize, Zeroizing};

use crate::Res;

pub const MAGIC: &[u8; 4] = b"PWV1";
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;
pub const HEADER_LEN: usize = 4 + 12 + SALT_LEN + NONCE_LEN;

/// Параметры Argon2id. Хранятся в заголовке файла.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl KdfParams {
    /// 64 MiB, 3 прохода, 4 линии.
    pub const DEFAULT: Self = Self { m_kib: 64 * 1024, t: 3, p: 4 };
}

/// 32-байтный ключ в куче; затирается при удалении.
pub struct SecretKey(Box<[u8; 32]>);

impl SecretKey {
    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl PartialEq for SecretKey {
    /// Сравнение за постоянное время.
    fn eq(&self, other: &Self) -> bool {
        let mut diff = 0u8;
        for (a, b) in self.0.iter().zip(other.0.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }
}

pub fn random_bytes<const N: usize>() -> Res<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|e| format!("нет случайных чисел: {e}"))?;
    Ok(b)
}

/// Случайное число в [0, n) без смещения (отбрасывание «хвоста»).
pub fn random_below(n: usize) -> Res<usize> {
    let n = n as u32;
    let zone = u32::MAX - (u32::MAX % n);
    loop {
        let r = getrandom::u32().map_err(|e| format!("нет случайных чисел: {e}"))?;
        if r < zone {
            return Ok((r % n) as usize);
        }
    }
}

pub fn derive_key(password: &[u8], salt: &[u8; SALT_LEN], kdf: KdfParams) -> Res<SecretKey> {
    let params = Params::new(kdf.m_kib, kdf.t, kdf.p, Some(32))
        .map_err(|e| format!("плохие параметры Argon2: {e}"))?;
    let block_count = params.block_count();
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = SecretKey(Box::new([0u8; 32]));
    // Свою память для Argon2 выделяем сами, чтобы затереть её после.
    let mut blocks = vec![Block::default(); block_count];
    let r = argon.hash_password_into_with_memory(password, salt, &mut key.0[..], &mut blocks[..]);
    blocks.zeroize();
    r.map_err(|e| format!("Argon2: {e}"))?;
    Ok(key)
}

#[derive(Clone, Copy, Debug)]
pub struct Header {
    pub kdf: KdfParams,
    pub salt: [u8; SALT_LEN],
    pub nonce: [u8; NONCE_LEN],
}

impl Header {
    pub fn to_bytes(self) -> [u8; HEADER_LEN] {
        let mut h = [0u8; HEADER_LEN];
        h[0..4].copy_from_slice(MAGIC);
        h[4..8].copy_from_slice(&self.kdf.m_kib.to_le_bytes());
        h[8..12].copy_from_slice(&self.kdf.t.to_le_bytes());
        h[12..16].copy_from_slice(&self.kdf.p.to_le_bytes());
        h[16..32].copy_from_slice(&self.salt);
        h[32..56].copy_from_slice(&self.nonce);
        h
    }

    pub fn parse(data: &[u8]) -> Res<Header> {
        if data.len() < HEADER_LEN + TAG_LEN || &data[0..4] != MAGIC {
            return Err("это не файл сейфа pw (или он обрезан)".into());
        }
        let u32_at = |i: usize| u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
        let kdf = KdfParams { m_kib: u32_at(4), t: u32_at(8), p: u32_at(12) };
        // Защита от «сейфа», который попросит 1 ТБ памяти.
        if kdf.m_kib > 4 * 1024 * 1024 || kdf.t == 0 || kdf.t > 64 || kdf.p == 0 || kdf.p > 64 {
            return Err("в заголовке сейфа странные параметры Argon2 — файл повреждён?".into());
        }
        Ok(Header {
            kdf,
            salt: data[16..32].try_into().unwrap(),
            nonce: data[32..56].try_into().unwrap(),
        })
    }
}

/// Шифрует `plaintext` в готовый файл сейфа. Новый случайный nonce каждый раз.
pub fn encrypt(key: &SecretKey, kdf: KdfParams, salt: [u8; SALT_LEN], plaintext: &[u8]) -> Res<Vec<u8>> {
    let header = Header { kdf, salt, nonce: random_bytes()? }.to_bytes();
    // Ёмкость точная: Vec не переаллоцируется и не оставит копий открытого текста.
    let mut out = Vec::with_capacity(HEADER_LEN + plaintext.len() + TAG_LEN);
    out.extend_from_slice(&header);
    out.extend_from_slice(plaintext);
    let cipher = XChaCha20Poly1305::new(key.bytes().into());
    let nonce = XNonce::from(<[u8; NONCE_LEN]>::try_from(&header[32..56]).unwrap());
    let tag = cipher
        .encrypt_inout_detached(&nonce, &header, (&mut out[HEADER_LEN..]).into())
        .map_err(|_| "ошибка шифрования".to_string())?;
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Расшифровывает файл сейфа. Неверный ключ и порча файла неразличимы.
pub fn decrypt(key: &SecretKey, data: &[u8]) -> Res<Zeroizing<Vec<u8>>> {
    let h = Header::parse(data)?;
    let body_end = data.len() - TAG_LEN;
    let tag = Tag::from(<[u8; TAG_LEN]>::try_from(&data[body_end..]).unwrap());
    let mut buf = Zeroizing::new(data[HEADER_LEN..body_end].to_vec());
    let cipher = XChaCha20Poly1305::new(key.bytes().into());
    cipher
        .decrypt_inout_detached(&XNonce::from(h.nonce), &data[..HEADER_LEN], (&mut buf[..]).into(), &tag)
        .map_err(|_| "неверный пароль или файл сейфа повреждён".to_string())?;
    Ok(buf)
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// Маленькие параметры, чтобы тесты шли быстро.
    pub const FAST: KdfParams = KdfParams { m_kib: 64, t: 1, p: 1 };

    #[test]
    fn roundtrip() {
        let salt = random_bytes().unwrap();
        let key = derive_key(b"hunter2", &salt, FAST).unwrap();
        let file = encrypt(&key, FAST, salt, b"secret data").unwrap();
        assert_eq!(file.len(), HEADER_LEN + 11 + TAG_LEN);
        assert!(!file.windows(6).any(|w| w == b"secret"));
        let h = Header::parse(&file).unwrap();
        assert_eq!(h.kdf, FAST);
        assert_eq!(h.salt, salt);
        assert_eq!(&decrypt(&key, &file).unwrap()[..], b"secret data");
    }

    #[test]
    fn wrong_password() {
        let salt = random_bytes().unwrap();
        let key = derive_key(b"hunter2", &salt, FAST).unwrap();
        let file = encrypt(&key, FAST, salt, b"secret data").unwrap();
        let bad = derive_key(b"hunter3", &salt, FAST).unwrap();
        assert!(decrypt(&bad, &file).is_err());
    }

    #[test]
    fn tampering_detected() {
        let salt = random_bytes().unwrap();
        let key = derive_key(b"pw", &salt, FAST).unwrap();
        let file = encrypt(&key, FAST, salt, b"secret data").unwrap();
        // Любой изменённый байт: тело, тег, nonce, соль/параметры (через AAD).
        for i in [HEADER_LEN, file.len() - 1, 40, 20] {
            let mut f = file.clone();
            f[i] ^= 1;
            assert!(decrypt(&key, &f).is_err(), "byte {i}");
        }
        assert!(decrypt(&key, &file[..file.len() - 1]).is_err());
        assert!(Header::parse(b"PWV1").is_err());
    }

    #[test]
    fn nonce_changes() {
        let salt = random_bytes().unwrap();
        let key = derive_key(b"pw", &salt, FAST).unwrap();
        let a = encrypt(&key, FAST, salt, b"x").unwrap();
        let b = encrypt(&key, FAST, salt, b"x").unwrap();
        assert_ne!(a, b);
    }
}
