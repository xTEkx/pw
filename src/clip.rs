//! Буфер обмена Wayland: `wl-copy` + отложенная очистка.
//!
//! Значение уходит в `wl-copy` только через stdin (не через аргументы).
//! Очисткой занимается отдельный фоновый `pw __clipclear N`, которому
//! передаётся лишь SHA-256 значения: через N секунд он смотрит, лежит ли
//! в буфере всё ещё наше значение, и только тогда очищает буфер.

use std::io::{Read, Write};
use std::process::{Command, Stdio};

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::Res;

pub const CLEAR_AFTER: u64 = 45;

fn hex_sha256(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

pub fn copy(value: &str) -> Res<()> {
    // wl-copy сам уходит в фон, когда прочитал stdin; stdout/stderr — в /dev/null,
    // иначе фоновый процесс держал бы наши каналы открытыми.
    let mut child = Command::new("wl-copy")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("не запускается wl-copy: {e}"))?;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(value.as_bytes())
        .map_err(|e| format!("wl-copy: {e}"))?;
    let status = child.wait().map_err(|e| format!("wl-copy: {e}"))?;
    if !status.success() {
        return Err("wl-copy завершился с ошибкой (нет Wayland-сессии?)".into());
    }

    let exe = std::env::current_exe().map_err(|e| format!("не найти свой бинарник: {e}"))?;
    let mut cmd = Command::new(exe);
    cmd.arg("__clipclear")
        .arg(CLEAR_AFTER.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut ch = cmd.spawn().map_err(|e| format!("не запустить очистку буфера: {e}"))?;
    let _ = ch.stdin.take().unwrap().write_all(hex_sha256(value.as_bytes()).as_bytes());
    // Он сразу форкается и выходит — ждём, чтобы не оставлять зомби.
    let _ = ch.wait();
    Ok(())
}

/// Внутренний режим `pw __clipclear N`.
pub fn clear_daemon(secs: u64) -> i32 {
    let mut want = String::new();
    if std::io::stdin().read_to_string(&mut want).is_err() {
        return 1;
    }
    match unsafe { libc::fork() } {
        -1 => return 1,
        0 => {}
        _ => unsafe { libc::_exit(0) },
    }
    unsafe { libc::setsid() };
    std::thread::sleep(std::time::Duration::from_secs(secs));
    let out = Command::new("wl-paste")
        .arg("--no-newline")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output();
    if let Ok(o) = out {
        let data = Zeroizing::new(o.stdout);
        if o.status.success() && hex_sha256(&data) == want.trim() {
            let _ = Command::new("wl-copy")
                .arg("--clear")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    0
}
