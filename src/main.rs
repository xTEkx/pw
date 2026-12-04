//! pw — парольный менеджер: один зашифрованный файл, внутри — дерево как в unix.

mod clip;
mod commands;
mod crypto;
mod shell;
mod totp;
mod tree;
mod twofa;
mod vault;

use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use commands::{Session, prompt_hidden};
use crypto::KdfParams;
use vault::Vault;

pub type Res<T> = Result<T, String>;

/// Без core dump и без чтения памяти через ptrace / /proc/PID/mem
/// другими процессами того же пользователя.
fn harden() {
    unsafe {
        let zero = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        libc::setrlimit(libc::RLIMIT_CORE, &zero);
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
}

/// Есть ли swap, который пишет на диск. None — /proc/swaps не прочитать.
fn swap_on_disk() -> Option<bool> {
    let swaps = std::fs::read_to_string("/proc/swaps").ok()?;
    Some(disk_swap(&swaps, |dev| std::fs::read_to_string(format!("/sys/block/{dev}/backing_dev")).ok()))
}

/// zram — сжатая RAM, на диск он пишет, только если ему задан backing_dev (writeback).
/// Всё остальное (раздел, файл) — диск.
fn disk_swap(swaps: &str, backing_dev: impl Fn(&str) -> Option<String>) -> bool {
    swaps.lines().skip(1).filter_map(|l| l.split_whitespace().next()).any(|name| {
        let dev = name.strip_prefix("/dev/block/").or_else(|| name.strip_prefix("/dev/"));
        match dev.filter(|d| d.starts_with("zram")) {
            Some(zram) => backing_dev(zram).is_some_and(|b| b.trim() != "none"),
            None => true,
        }
    })
}

/// Закрепить память в RAM, чтобы секреты не ушли в swap.
pub fn lock_memory() {
    let r = unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE | libc::MCL_ONFAULT) };
    if r == 0 {
        return;
    }
    let err = std::io::Error::last_os_error();
    // В Android (Termux) mlock приложению не дают никогда (лимит 64 KiB), так что там
    // предупреждаем, только если точно видим swap на диске. В Linux — и когда не знаем.
    if swap_on_disk().unwrap_or(!cfg!(target_os = "android")) {
        eprintln!(
            "pw: внимание: не удалось закрепить память (mlock: {err}), а swap на диске \
             включён — секреты могут попасть в swap"
        );
    }
}

pub fn unlock_memory() {
    unsafe { libc::munlockall() };
}

pub fn read_new_master() -> Res<Zeroizing<String>> {
    let a = prompt_hidden("новый мастер-пароль: ")?;
    if a.is_empty() {
        return Err("пустой пароль не годится".into());
    }
    if a.chars().count() < 12 {
        eprintln!("  короткий пароль. Лучше фраза из 4–5 случайных слов.");
    }
    let b = prompt_hidden("ещё раз: ")?;
    if *a != *b {
        return Err("пароли не совпадают".into());
    }
    Ok(a)
}

fn default_vault() -> PathBuf {
    if let Ok(p) = std::env::var("PW_VAULT")
        && !p.is_empty() {
            return expand_home(&p);
        }
    let data = std::env::var("XDG_DATA_HOME")
        .ok()
        .filter(|d| !d.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(std::env::var("HOME").unwrap_or_default()).join(".local/share"));
    data.join("pw/vault.pw")
}

fn init(path: &Path) -> Res<()> {
    if path.exists() {
        return Err(format!("{} уже существует", path.display()));
    }
    println!("новый сейф: {}", path.display());
    println!("мастер-пароль восстановить нельзя — запомни его.");
    let pw = read_new_master()?;
    Vault::create(path, pw.as_bytes(), KdfParams::DEFAULT)?;
    println!("готово. Дальше: pw new gmail/personal   или просто pw — оболочка");
    Ok(())
}

fn open(path: &Path, interactive: bool) -> Res<Session> {
    if !path.exists() {
        let create = if path == default_vault() {
            "pw init".to_string()
        } else {
            format!("pw -f {} init", path.display())
        };
        return Err(format!("сейф {} не найден. Создать новый: {create}", path.display()));
    }
    let pw = prompt_hidden("мастер-пароль: ")?;
    let mut vault = Vault::open(path, pw.as_bytes())?;
    drop(pw);
    lock_memory();
    twofa::login(&mut vault)?;
    Ok(Session { vault, cwd: Vec::new(), interactive })
}

/// `~` и `~/…` → домашняя папка (в `--file=~/x` shell сам `~` не раскрывает).
fn expand_home(p: &str) -> PathBuf {
    let home = || PathBuf::from(std::env::var("HOME").unwrap_or_default());
    match p.strip_prefix("~/") {
        Some(rest) => home().join(rest),
        None if p == "~" => home(),
        None => PathBuf::from(p),
    }
}

/// Вынимает из аргументов файл сейфа:
/// `-f путь` / `--file путь` / `--file=путь` перед командой,
/// `--file путь` / `--file=путь` и после неё (`-f` после команды — это флаг, напр. `rm -f`).
fn take_file_option(args: &mut Vec<String>) -> Res<Option<PathBuf>> {
    let mut file = None;
    let mut before_cmd = true;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            break;
        }
        if let Some(v) = a.strip_prefix("--file=") {
            if v.is_empty() {
                return Err("--file= без пути".into());
            }
            file = Some(expand_home(v));
            args.remove(i);
            continue;
        }
        if a == "--file" || (before_cmd && a == "-f") {
            let flag = args.remove(i);
            if i >= args.len() {
                return Err(format!("после {flag} нужен путь к файлу сейфа"));
            }
            file = Some(expand_home(&args.remove(i)));
            continue;
        }
        if before_cmd && !a.starts_with('-') {
            before_cmd = false;
        }
        i += 1;
    }
    Ok(file)
}

fn real_main(mut args: Vec<String>) -> Res<()> {
    let file = take_file_option(&mut args)?;
    if matches!(args.first().map(String::as_str), Some("-h" | "--help")) {
        args = vec!["help".into()];
    }
    let path = file.unwrap_or_else(default_vault);
    match args.first().map(String::as_str) {
        Some("help") => {
            println!("{}", commands::HELP);
            Ok(())
        }
        Some("init") => init(&path),
        None => {
            let mut s = open(&path, true)?;
            shell::run(&mut s)
        }
        Some(_) => {
            let mut s = open(&path, false)?;
            commands::run(&mut s, &args).map(|_| ())
        }
    }
}

fn main() {
    harden();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("__clipclear") {
        let secs = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(clip::CLEAR_AFTER);
        std::process::exit(clip::clear_daemon(secs));
    }
    // real_main возвращается до exit — все секреты к этому моменту уже затёрты их Drop.
    let code = match real_main(args) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("pw: {e}");
            1
        }
    };
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(args: &[&str]) -> (Res<Option<PathBuf>>, Vec<String>) {
        let mut v: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let r = take_file_option(&mut v);
        (r, v)
    }

    #[test]
    fn swap_kinds() {
        const HDR: &str = "Filename\tType\tSize\tUsed\tPriority\n";
        let no_backing = |_: &str| None;
        assert!(!disk_swap(HDR, no_backing));
        // Android: zram без writeback — это RAM
        assert!(!disk_swap(&format!("{HDR}/dev/block/zram0 partition 2097148 0 32758\n"), no_backing));
        assert!(!disk_swap(&format!("{HDR}/dev/zram0 partition 8388604 0 100\n"), |_| Some("none\n".into())));
        // zram с writeback на раздел/файл
        assert!(disk_swap(&format!("{HDR}/dev/block/zram0 partition 1 0 1\n"), |d| {
            assert_eq!(d, "zram0");
            Some("/dev/block/sda20\n".into())
        }));
        assert!(disk_swap(&format!("{HDR}/dev/loop1 partition 10485756 2621812 -1\n"), no_backing));
        assert!(disk_swap(&format!("{HDR}/swapfile file 1 0 -2\n"), no_backing));
    }

    #[test]
    fn file_option() {
        let p = |s: &str| Some(PathBuf::from(s));
        let (r, rest) = run(&["-f", "a.pw", "ls", "gmail"]);
        assert_eq!((r.unwrap(), rest), (p("a.pw"), vec!["ls".to_string(), "gmail".into()]));
        let (r, rest) = run(&["ls", "gmail", "--file", "b.pw"]);
        assert_eq!((r.unwrap(), rest), (p("b.pw"), vec!["ls".to_string(), "gmail".into()]));
        let (r, rest) = run(&["--file=c.pw"]);
        assert_eq!((r.unwrap(), rest), (p("c.pw"), Vec::<String>::new()));
        // -f после команды — флаг команды (rm -f), а не файл
        let (r, rest) = run(&["rm", "-f", "x"]);
        assert_eq!((r.unwrap(), rest), (None, vec!["rm".to_string(), "-f".into(), "x".into()]));
        let (r, rest) = run(&["--file", "d.pw", "rm", "-rf", "x"]);
        assert_eq!((r.unwrap(), rest.len()), (p("d.pw"), 3));
        assert!(run(&["ls", "--file"]).0.is_err());
        assert!(run(&["-f"]).0.is_err());
        let home = std::env::var("HOME").unwrap();
        assert_eq!(run(&["--file=~/v.pw"]).0.unwrap(), Some(PathBuf::from(home).join("v.pw")));
    }
}
