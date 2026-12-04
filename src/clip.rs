//! Буфер обмена + отложенная очистка.
//!
//! Два способа: Wayland (`wl-copy`/`wl-paste`) и Termux (`termux-clipboard-set`/`-get`
//! из пакета termux-api; они говорят с приложением Termux:API). Termux выбирается
//! в сборке под Android или если задан `$TERMUX_VERSION` (его ставит Termux).
//!
//! Значение уходит в программу только через stdin (не через аргументы).
//! Очисткой занимается отдельный фоновый `pw __clipclear N`, которому
//! передаётся лишь SHA-256 значения: через N секунд он смотрит, лежит ли
//! в буфере всё ещё наше значение, и только тогда очищает буфер.
//! Исключение — Android 10+: приложению в фоне буфер не отдают (пусто или ошибка).
//! Тогда проверить нельзя, и буфер очищается без проверки.

use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::Res;

pub const CLEAR_AFTER: u64 = 45;

/// Без приложения Termux:API команды termux-api висят вечно.
const TERMUX_TIMEOUT: Duration = Duration::from_secs(10);
const TERMUX_HINT: &str = "нужны пакет termux-api (pkg install termux-api) и приложение Termux:API \
                           из того же места, откуда ставился Termux (F-Droid или GitHub)";

#[derive(Clone, Copy)]
enum Backend {
    Wayland,
    Termux,
}

fn backend() -> Backend {
    let termux_env = std::env::var_os("TERMUX_VERSION").is_some_and(|v| !v.is_empty());
    if cfg!(target_os = "android") || termux_env { Backend::Termux } else { Backend::Wayland }
}

fn hex_sha256(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

/// В буфере наше значение? `termux-clipboard-get` может добавить перевод строки.
fn is_ours(data: &[u8], want: &str) -> bool {
    hex_sha256(data) == want || data.strip_suffix(b"\n").is_some_and(|d| hex_sha256(d) == want)
}

pub fn copy(value: &str) -> Res<()> {
    match backend() {
        Backend::Wayland => wayland_copy(value.as_bytes())?,
        Backend::Termux => termux_set(value.as_bytes())?,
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
    std::thread::sleep(Duration::from_secs(secs));
    let want = want.trim();
    match backend() {
        Backend::Wayland => wayland_clear(want),
        Backend::Termux => termux_clear(want),
    }
    0
}

// ---------------------------------------------------------------- Wayland

fn wayland_copy(value: &[u8]) -> Res<()> {
    // wl-copy сам уходит в фон, когда прочитал stdin; stdout/stderr — в /dev/null,
    // иначе фоновый процесс держал бы наши каналы открытыми.
    let mut child = Command::new("wl-copy")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("не запускается wl-copy: {e}"))?;
    child.stdin.take().unwrap().write_all(value).map_err(|e| format!("wl-copy: {e}"))?;
    let status = child.wait().map_err(|e| format!("wl-copy: {e}"))?;
    if !status.success() {
        return Err("wl-copy завершился с ошибкой (нет Wayland-сессии?)".into());
    }
    Ok(())
}

fn wayland_clear(want: &str) {
    let out = Command::new("wl-paste")
        .arg("--no-newline")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output();
    if let Ok(o) = out {
        let data = Zeroizing::new(o.stdout);
        if o.status.success() && is_ours(&data, want) {
            let _ = Command::new("wl-copy")
                .arg("--clear")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

// ---------------------------------------------------------------- Termux

enum RunErr {
    Io(std::io::Error),
    Timeout,
}

/// Запускает программу в отдельной группе процессов, пишет `input` в её stdin
/// и забирает stdout. Если она не уложилась в `timeout`, убивает всю группу
/// (termux-clipboard-* — это sh-скрипт, а висит запущенный им termux-api).
///
/// Без потоков: после mlockall(MCL_FUTURE) стек нового потока не влезает
/// в лимит mlock, и thread::spawn падает.
fn run_timeout(prog: &str, input: &[u8], timeout: Duration) -> Result<(ExitStatus, Zeroizing<Vec<u8>>), RunErr> {
    let deadline = Instant::now() + timeout;
    let mut child = Command::new(prog)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .map_err(RunErr::Io)?;
    // Пока процесс не собран через wait, его pid (= id группы) не переиспользован.
    let kill = |child: &mut std::process::Child| {
        unsafe { libc::killpg(child.id() as libc::pid_t, libc::SIGKILL) };
        let _ = child.wait();
    };

    // Канал пуст, а значения маленькие — запись сразу уходит в буфер канала (64 KiB).
    // O_NONBLOCK: если программа не читает, а значение больше буфера, — ошибка, а не зависание.
    let mut stdin = child.stdin.take().unwrap();
    let written = unsafe {
        let fd = stdin.as_raw_fd();
        libc::fcntl(fd, libc::F_SETFL, libc::fcntl(fd, libc::F_GETFL) | libc::O_NONBLOCK);
        stdin.write_all(input)
    };
    drop(stdin);
    if let Err(e) = written {
        kill(&mut child);
        return Err(RunErr::Io(e));
    }

    let mut out = Zeroizing::new(Vec::with_capacity(4096));
    let mut buf = Zeroizing::new([0u8; 4096]);
    let mut stdout = child.stdout.take().unwrap();
    let mut in_time = true;
    loop {
        let left = deadline.saturating_duration_since(Instant::now()).as_millis().min(i32::MAX as u128);
        let mut pfd = libc::pollfd { fd: stdout.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        match unsafe { libc::poll(&mut pfd, 1, left as i32) } {
            0 => {
                in_time = false;
                break;
            }
            r if r < 0 => {
                if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            _ => {}
        }
        match stdout.read(&mut buf[..]) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    drop(stdout);

    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) if in_time && Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            _ => break None,
        }
    };
    match status {
        Some(st) => Ok((st, out)),
        None => {
            kill(&mut child);
            Err(RunErr::Timeout)
        }
    }
}

fn termux_set(value: &[u8]) -> Res<()> {
    const PROG: &str = "termux-clipboard-set";
    match run_timeout(PROG, value, TERMUX_TIMEOUT) {
        Ok((st, _)) if st.success() => Ok(()),
        Ok(_) => Err(format!("{PROG} завершился с ошибкой; {TERMUX_HINT}")),
        Err(RunErr::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            Err(format!("нет команды {PROG}; {TERMUX_HINT}"))
        }
        Err(RunErr::Io(e)) => Err(format!("{PROG}: {e}")),
        Err(RunErr::Timeout) => {
            Err(format!("Termux:API не ответил за {} с; {TERMUX_HINT}", TERMUX_TIMEOUT.as_secs()))
        }
    }
}

fn termux_clear(want: &str) {
    let ours = match run_timeout("termux-clipboard-get", b"", TERMUX_TIMEOUT) {
        Ok((st, data)) if st.success() && !data.is_empty() => is_ours(&data, want),
        // Пусто или ошибка: скорее всего, Android не дал прочитать буфер из фона.
        _ => true,
    };
    if ours {
        let _ = termux_set(b"");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ours_with_or_without_newline() {
        let want = hex_sha256(b"secret");
        assert!(is_ours(b"secret", &want));
        assert!(is_ours(b"secret\n", &want));
        assert!(!is_ours(b"secret\n\n", &want));
        assert!(!is_ours(b"other", &want));
    }

    #[test]
    fn timeout_kills_hung_child() {
        let t = Instant::now();
        // sh ждёт свой sleep — убить надо всю группу, иначе read_to_end не вернётся
        let r = run_timeout("sh", b"sleep 30; echo late\n", Duration::from_millis(300));
        assert!(matches!(r, Err(RunErr::Timeout)));
        assert!(t.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn big_input_to_hung_child_fails_fast() {
        // sh прочтёт первую строку и уснёт, не читая дальше; остальной 1 MiB
        // в канал не влезет — ошибка записи, а не зависание
        let t = Instant::now();
        let mut input = b"sleep 30\n#".to_vec();
        input.resize(1 << 20, b'x');
        let r = run_timeout("sh", &input, Duration::from_secs(20));
        assert!(matches!(r, Err(RunErr::Io(_))));
        assert!(t.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn run_passes_stdin_to_stdout() {
        let Ok((st, out)) = run_timeout("cat", b"abc", Duration::from_secs(5)) else { panic!() };
        assert!(st.success());
        assert_eq!(&out[..], b"abc");
    }
}
