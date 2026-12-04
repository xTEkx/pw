//! TOTP (RFC 6238). Поле принимает base32-секрет или `otpauth://totp/...` URI.

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, KeyInit, Mac};
use zeroize::Zeroizing;

use crate::Res;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algo {
    Sha1,
    Sha256,
    Sha512,
}

pub struct Totp {
    secret: Zeroizing<Vec<u8>>,
    pub digits: u32,
    pub period: u64,
    pub algo: Algo,
}

/// Имя поля, которое считается TOTP: `totp`, `totp2`, `totp-backup`…
pub fn is_totp_field(name: &str) -> bool {
    name.to_lowercase().starts_with("totp")
}

fn decode_base32(s: &str) -> Res<Zeroizing<Vec<u8>>> {
    let mut clean = Zeroizing::new(Vec::with_capacity(s.len()));
    for b in s.bytes() {
        match b {
            b' ' | b'-' | b'=' | b'\t' | b'\n' | b'\r' => {}
            _ => clean.push(b.to_ascii_uppercase()),
        }
    }
    let secret = Zeroizing::new(
        BASE32_NOPAD.decode(&clean).map_err(|_| "TOTP: секрет не похож на base32".to_string())?,
    );
    if secret.is_empty() {
        return Err("TOTP: пустой секрет".into());
    }
    Ok(secret)
}

fn percent_decode(s: &str) -> Zeroizing<String> {
    let b = s.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(b.len()));
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hex = |c: u8| (c as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push((hi * 16 + lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    Zeroizing::new(String::from_utf8_lossy(&out).into_owned())
}

impl Totp {
    pub fn parse(input: &str) -> Res<Totp> {
        let s = input.trim();
        let lower_prefix = s.get(..10).map(|p| p.to_ascii_lowercase());
        if lower_prefix.as_deref() != Some("otpauth://") {
            return Ok(Totp { secret: decode_base32(s)?, digits: 6, period: 30, algo: Algo::Sha1 });
        }
        let rest = &s[10..];
        if !rest.to_ascii_lowercase().starts_with("totp/") {
            return Err("поддерживается только otpauth://totp/ (не hotp)".into());
        }
        let query = rest.split_once('?').map(|(_, q)| q).unwrap_or("");
        let mut t = Totp { secret: Zeroizing::new(Vec::new()), digits: 6, period: 30, algo: Algo::Sha1 };
        for pair in query.split('&') {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let v = percent_decode(v);
            match k.to_ascii_lowercase().as_str() {
                "secret" => t.secret = decode_base32(&v)?,
                "digits" => {
                    t.digits = v.parse().ok().filter(|d| (6..=10).contains(d)).ok_or("TOTP: digits должно быть 6..10")?
                }
                "period" => {
                    t.period = v.parse().ok().filter(|p| (1..=3600).contains(p)).ok_or("TOTP: странный period")?
                }
                "algorithm" => {
                    t.algo = match v.to_ascii_uppercase().as_str() {
                        "SHA1" => Algo::Sha1,
                        "SHA256" => Algo::Sha256,
                        "SHA512" => Algo::Sha512,
                        other => return Err(format!("TOTP: неизвестный алгоритм {other}")),
                    }
                }
                _ => {}
            }
        }
        if t.secret.is_empty() {
            return Err("TOTP: в URI нет secret=".into());
        }
        Ok(t)
    }

    fn hmac(&self, msg: &[u8]) -> Zeroizing<Vec<u8>> {
        macro_rules! run {
            ($h:ty) => {{
                let mut m = <Hmac<$h> as KeyInit>::new_from_slice(&self.secret).expect("HMAC: любой ключ");
                m.update(msg);
                Zeroizing::new(m.finalize().into_bytes().to_vec())
            }};
        }
        match self.algo {
            Algo::Sha1 => run!(sha1::Sha1),
            Algo::Sha256 => run!(sha2::Sha256),
            Algo::Sha512 => run!(sha2::Sha512),
        }
    }

    pub fn code_at(&self, unix_time: u64) -> String {
        let counter = unix_time / self.period;
        let h = self.hmac(&counter.to_be_bytes());
        let off = (h[h.len() - 1] & 0x0f) as usize;
        let bin = u32::from_be_bytes([h[off] & 0x7f, h[off + 1], h[off + 2], h[off + 3]]);
        let code = bin as u64 % 10u64.pow(self.digits);
        format!("{:0width$}", code, width = self.digits as usize)
    }

    /// Стандартный TOTP (6 цифр, 30 с, SHA1) из сырого секрета.
    pub fn from_secret(secret: Zeroizing<Vec<u8>>) -> Totp {
        Totp { secret, digits: 6, period: 30, algo: Algo::Sha1 }
    }

    /// Проверка кода с допуском ±1 шаг (часы телефона могут спешить/отставать).
    pub fn verify(&self, code: &str, unix_time: u64) -> bool {
        let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
        if code.len() != self.digits as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        let mut ok = false;
        for step in [-1i64, 0, 1] {
            let t = unix_time as i64 + step * self.period as i64;
            if t < 0 {
                continue;
            }
            let want = self.code_at(t as u64);
            // сравнение без раннего выхода
            let diff = want.bytes().zip(code.bytes()).fold(0u8, |d, (a, b)| d | (a ^ b));
            ok |= diff == 0;
        }
        ok
    }

    /// Текущий код и сколько секунд он ещё действует.
    pub fn now(&self) -> (String, u64) {
        let t = crate::tree::now();
        (self.code_at(t), self.period - t % self.period)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b32(s: &[u8]) -> String {
        BASE32_NOPAD.encode(s)
    }

    /// Векторы из RFC 6238, приложение B.
    #[test]
    fn rfc6238() {
        let k1 = b"12345678901234567890";
        let k256 = b"12345678901234567890123456789012";
        let k512 = b"1234567890123456789012345678901234567890123456789012345678901234";
        let cases: [(u64, &str, &str, &str); 6] = [
            (59, "94287082", "46119246", "90693936"),
            (1111111109, "07081804", "68084774", "25091201"),
            (1111111111, "14050471", "67062674", "99943326"),
            (1234567890, "89005924", "91819424", "93441116"),
            (2000000000, "69279037", "90698825", "38618901"),
            (20000000000, "65353130", "77737706", "47863826"),
        ];
        for (t, c1, c256, c512) in cases {
            for (key, algo, want) in [(&k1[..], "SHA1", c1), (&k256[..], "SHA256", c256), (&k512[..], "SHA512", c512)] {
                let uri = format!("otpauth://totp/Test:me?secret={}&digits=8&algorithm={algo}", b32(key));
                assert_eq!(Totp::parse(&uri).unwrap().code_at(t), want, "{algo} t={t}");
            }
        }
    }

    #[test]
    fn plain_base32() {
        // как обычно показывают сервисы: строчными, группами по 4, иногда с '='
        let t = Totp::parse(" gezd gnbv gy3t qojq gezd gnbv gy3t qojq ").unwrap();
        assert_eq!((t.digits, t.period, t.algo), (6, 30, Algo::Sha1));
        assert_eq!(t.code_at(59), "287082");
        assert!(Totp::parse("not base32!").is_err());
        assert!(Totp::parse("").is_err());
    }

    #[test]
    fn verify_window() {
        let t = Totp::from_secret(Zeroizing::new(b"12345678901234567890".to_vec()));
        let now = 1111111109;
        let code = t.code_at(now);
        assert!(t.verify(&code, now));
        assert!(t.verify(&format!(" {code} "), now));
        assert!(t.verify(&t.code_at(now - 30), now)); // прошлый шаг
        assert!(t.verify(&t.code_at(now + 30), now)); // следующий шаг
        assert!(!t.verify(&t.code_at(now - 90), now));
        assert!(!t.verify("12345", now));
        assert!(!t.verify("abcdef", now));
    }

    #[test]
    fn uri_options() {
        let t = Totp::parse("otpauth://totp/A%20B:me%40x?issuer=A&secret=GEZDGNBV&period=60&digits=7").unwrap();
        assert_eq!((t.digits, t.period), (7, 60));
        assert!(Totp::parse("otpauth://hotp/x?secret=GEZDGNBV").is_err());
        assert!(Totp::parse("otpauth://totp/x?issuer=y").is_err());
        assert!(Totp::parse("otpauth://totp/x?secret=GEZDGNBV&algorithm=MD5").is_err());
        assert!(is_totp_field("totp") && is_totp_field("TOTP-backup") && !is_totp_field("password"));
    }
}
