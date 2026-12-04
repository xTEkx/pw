//! 2FA при открытии сейфа: после мастер-пароля pw спрашивает TOTP-код
//! из приложения на телефоне (или одноразовый резервный код).
//!
//! Секрет 2FA лежит внутри зашифрованного сейфа, поэтому проверка — это замок
//! на программе, а не на файле: кто украдёт файл И мастер-пароль, расшифрует
//! его и без кода. Защищает от того, кто подсмотрел мастер-пароль и пытается
//! открыть сейф через pw без твоего телефона.

use data_encoding::BASE32_NOPAD;
use qrcode::QrCode;
use qrcode::render::unicode::Dense1x2;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::Res;
use crate::commands::{Session, clear_screen, out_raw, prompt_hidden, prompt_line};
use crate::crypto;
use crate::totp::Totp;
use crate::tree::now;
use crate::vault::Vault;

pub const RECOVERY_COUNT: usize = 8;
/// Без похожих символов (0/o, 1/l/i).
const RECOVERY_ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
const ATTEMPTS: usize = 3;

pub struct TwoFa {
    pub secret: Zeroizing<Vec<u8>>,
    /// SHA-256 неиспользованных резервных кодов.
    pub recovery: Vec<[u8; 32]>,
}

pub enum Kind {
    Totp,
    Recovery,
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

fn hash_recovery(code: &str) -> [u8; 32] {
    let norm: Zeroizing<String> =
        Zeroizing::new(code.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_lowercase()).collect());
    Sha256::digest(norm.as_bytes()).into()
}

impl TwoFa {
    // Блок настроек в сейфе: 1 | secret_len u8 | secret | n u8 | n × 32 байта
    pub fn encode(t: Option<&TwoFa>) -> Zeroizing<Vec<u8>> {
        let Some(t) = t else { return Zeroizing::new(Vec::new()) };
        let len = 3 + t.secret.len() + 32 * t.recovery.len();
        let mut out = Zeroizing::new(Vec::with_capacity(len));
        out.push(1);
        out.push(t.secret.len() as u8);
        out.extend_from_slice(&t.secret);
        out.push(t.recovery.len() as u8);
        for h in &t.recovery {
            out.extend_from_slice(h);
        }
        out
    }

    pub fn decode(extra: &[u8]) -> Res<Option<TwoFa>> {
        if extra.is_empty() {
            return Ok(None);
        }
        let bad = || "испорченные настройки 2FA в сейфе".to_string();
        if extra[0] != 1 {
            return Err(bad());
        }
        let sl = *extra.get(1).ok_or_else(bad)? as usize;
        let secret = extra.get(2..2 + sl).ok_or_else(bad)?;
        let n = *extra.get(2 + sl).ok_or_else(bad)? as usize;
        let rest = &extra[3 + sl..];
        if sl == 0 || rest.len() != 32 * n {
            return Err(bad());
        }
        let recovery = rest.chunks(32).map(|c| c.try_into().unwrap()).collect();
        Ok(Some(TwoFa { secret: Zeroizing::new(secret.to_vec()), recovery }))
    }

    fn totp(&self) -> Totp {
        Totp::from_secret(self.secret.clone())
    }

    /// TOTP-код или резервный код (резервный при этом сгорает).
    pub fn check(&mut self, input: &str) -> Option<Kind> {
        if self.totp().verify(input, now()) {
            return Some(Kind::Totp);
        }
        let h = hash_recovery(input);
        let i = self.recovery.iter().position(|r| ct_eq(r, &h))?;
        self.recovery.remove(i);
        Some(Kind::Recovery)
    }
}

/// Коды (показать один раз) и их хэши (хранить).
type RecoverySet = (Vec<Zeroizing<String>>, Vec<[u8; 32]>);

fn new_recovery_codes() -> Res<RecoverySet> {
    let mut codes = Vec::with_capacity(RECOVERY_COUNT);
    let mut hashes = Vec::with_capacity(RECOVERY_COUNT);
    for _ in 0..RECOVERY_COUNT {
        let mut c = Zeroizing::new(String::with_capacity(11));
        for i in 0..10 {
            if i == 5 {
                c.push('-');
            }
            c.push(RECOVERY_ALPHABET[crypto::random_below(RECOVERY_ALPHABET.len())?] as char);
        }
        hashes.push(hash_recovery(&c));
        codes.push(c);
    }
    Ok((codes, hashes))
}

fn print_qr(uri: &str) -> Res<()> {
    let code = QrCode::new(uri.as_bytes()).map_err(|e| format!("QR: {e}"))?;
    let img = Zeroizing::new(code.render::<Dense1x2>().quiet_zone(true).build());
    for line in img.lines() {
        // чёрное на белом — иначе на тёмной теме QR получится инвертированным
        out_raw("  \x1b[30;107m");
        out_raw(line);
        out_raw("\x1b[0m\n");
    }
    Ok(())
}

/// До трёх попыток ввести код; после неверного — пауза.
fn ask_code(t: &mut TwoFa, q: &str) -> Res<Kind> {
    for i in 0..ATTEMPTS {
        let code = prompt_hidden(q)?;
        if let Some(k) = t.check(&code) {
            return Ok(k);
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
        if i + 1 < ATTEMPTS {
            eprintln!("неверный код");
        }
    }
    Err("неверный код 2FA — доступ закрыт".into())
}

/// Вызывается сразу после того, как мастер-пароль подошёл.
pub fn login(v: &mut Vault) -> Res<()> {
    let Some(t) = v.twofa.as_mut() else { return Ok(()) };
    if let Kind::Recovery = ask_code(t, "код 2FA из приложения (или резервный код): ")? {
        let left = t.recovery.len();
        v.save()?;
        // в .bak этот код ещё действовал бы
        v.refresh_backup();
        eprintln!("использован резервный код, осталось {left}. Новый набор: 2fa codes");
    }
    Ok(())
}

pub fn command(s: &mut Session, sub: Option<&str>) -> Res<()> {
    match sub.unwrap_or("status") {
        "status" => {
            match &s.vault.twofa {
                Some(t) => println!("2FA включена; резервных кодов осталось {}", t.recovery.len()),
                None => println!("2FA выключена (включить: 2fa on)"),
            }
            Ok(())
        }
        "on" => enable(s),
        "off" => disable(s),
        "codes" => regen_codes(s),
        other => Err(format!("2fa {other}: есть on, off, codes или без аргумента — статус")),
    }
}

fn show_recovery(codes: &[Zeroizing<String>]) {
    println!("Резервные коды: каждый срабатывает один раз — на случай, если телефона нет.");
    println!("Перепиши их на бумагу. Не храни их в этом же сейфе.\n");
    for c in codes {
        out_raw("    ");
        out_raw(c);
        out_raw("\n");
    }
    println!();
    let _ = prompt_line("Нажми Enter, когда запишешь (экран очистится) ");
    clear_screen();
}

fn enable(s: &mut Session) -> Res<()> {
    if s.vault.twofa.is_some() {
        return Err("2FA уже включена (выключить: 2fa off)".into());
    }
    let secret = Zeroizing::new(crypto::random_bytes::<20>()?.to_vec());
    let b32 = Zeroizing::new(BASE32_NOPAD.encode(&secret));
    let label: String = s
        .vault
        .path
        .file_stem()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "vault".into())
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || "._-".contains(c) { c } else { '_' })
        .collect();
    let uri = Zeroizing::new(format!("otpauth://totp/pw:{label}?secret={}&issuer=pw", b32.as_str()));

    println!("Отсканируй QR-код приложением (Google Authenticator, Aegis, 2FAS, …):\n");
    print_qr(&uri)?;
    println!("\nили введи ключ вручную:");
    out_raw("    ");
    for (i, ch) in b32.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            out_raw(" ");
        }
        out_raw(ch.encode_utf8(&mut [0u8; 4]));
    }
    out_raw("\n\n");

    let mut t = TwoFa { secret, recovery: Vec::new() };
    let mut ok = false;
    for _ in 0..ATTEMPTS {
        let code = prompt_hidden("код из приложения (проверка): ")?;
        if t.totp().verify(&code, now()) {
            ok = true;
            break;
        }
        eprintln!("не тот код");
    }
    clear_screen();
    if !ok {
        return Err("2FA НЕ включена: код не подошёл. Удали запись pw в приложении и попробуй снова".into());
    }

    let (codes, hashes) = new_recovery_codes()?;
    t.recovery = hashes;
    s.vault.twofa = Some(t);
    if let Err(e) = s.vault.save() {
        s.vault.twofa = None;
        return Err(e);
    }
    // .bak — копия до включения 2FA; заменяем, чтобы её нельзя было открыть без кода
    s.vault.refresh_backup();
    show_recovery(&codes);
    println!("2FA включена: теперь после мастер-пароля pw спрашивает код из приложения.");
    Ok(())
}

fn disable(s: &mut Session) -> Res<()> {
    let t = s.vault.twofa.as_mut().ok_or("2FA и так выключена")?;
    ask_code(t, "код из приложения или резервный код: ")?;
    let old = s.vault.twofa.take();
    if let Err(e) = s.vault.save() {
        s.vault.twofa = old;
        return Err(e);
    }
    println!("2FA выключена. Запись pw в приложении можно удалить.");
    Ok(())
}

fn regen_codes(s: &mut Session) -> Res<()> {
    let t = s.vault.twofa.as_mut().ok_or("2FA выключена (включить: 2fa on)")?;
    ask_code(t, "код из приложения: ")?;
    let (codes, hashes) = new_recovery_codes()?;
    t.recovery = hashes;
    s.vault.save()?;
    s.vault.refresh_backup();
    println!("Старые резервные коды больше не действуют.");
    show_recovery(&codes);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> TwoFa {
        let (_, hashes) = new_recovery_codes().unwrap();
        TwoFa { secret: Zeroizing::new(b"12345678901234567890".to_vec()), recovery: hashes }
    }

    #[test]
    fn encode_decode() {
        assert!(TwoFa::decode(&TwoFa::encode(None)).unwrap().is_none());
        let t = sample();
        let back = TwoFa::decode(&TwoFa::encode(Some(&t))).unwrap().unwrap();
        assert_eq!(&back.secret[..], &t.secret[..]);
        assert_eq!(back.recovery, t.recovery);
        let enc = TwoFa::encode(Some(&t));
        for n in 1..enc.len() {
            assert!(TwoFa::decode(&enc[..n]).is_err());
        }
    }

    #[test]
    fn codes() {
        let (codes, hashes) = new_recovery_codes().unwrap();
        let mut t = TwoFa { secret: Zeroizing::new(b"12345678901234567890".to_vec()), recovery: hashes };
        assert_eq!(codes.len(), RECOVERY_COUNT);
        assert!(codes.iter().all(|c| c.len() == 11 && c.as_bytes()[5] == b'-'));
        // текущий TOTP-код подходит, чужой — нет
        let now_code = t.totp().code_at(now());
        assert!(matches!(t.check(&now_code), Some(Kind::Totp)));
        assert!(t.check("000000x").is_none());
        // резервный код: регистр и дефис не важны, срабатывает один раз
        let c = codes[3].to_uppercase().replace('-', " ");
        assert!(matches!(t.check(&c), Some(Kind::Recovery)));
        assert_eq!(t.recovery.len(), RECOVERY_COUNT - 1);
        assert!(t.check(&codes[3]).is_none());
        assert!(matches!(t.check(&codes[0]), Some(Kind::Recovery)));
    }
}
