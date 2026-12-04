//! Команды pw — одни и те же для оболочки и для разового запуска.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::mem::ManuallyDrop;
use std::os::fd::FromRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::process::Command;

use zeroize::{Zeroize, Zeroizing};

use crate::Res;
use crate::clip;
use crate::crypto::{self, KdfParams};
use crate::totp::{Totp, is_totp_field};
use crate::tree::{Dir, Node, display, resolve};
use crate::vault::Vault;

pub struct Session {
    pub vault: Vault,
    pub cwd: Vec<String>,
    pub interactive: bool,
}

pub enum Flow {
    Continue,
    Exit,
}

pub const COMMANDS: &[&str] = &[
    "ls", "tree", "cd", "pwd", "cat", "show", "clip", "new", "set", "edit", "gen", "mkdir", "rm", "mv",
    "cp", "find", "passwd", "2fa", "clear", "help", "exit",
];

pub const HELP: &str = "\
pw — сейф паролей как файловая система. Учётка = папка, поле = файл.

  ls [-l] [путь]          список (-l — с датой изменения)
  tree [путь]             дерево имён
  cd [путь], pwd          перейти / где я (только в оболочке)
  cat [-r] путь…          показать поле; у totp — текущий код (-r — сам секрет)
  show [-s] [путь]        учётка целиком, секреты скрыты (-s — показать)
  clip путь               в буфер обмена (у totp — код), очистка через 45 с
  new путь                новая учётка: спросит login, password, totp, passphrase, url, notes
  set путь [-]            записать поле (секретные — скрытым вводом; - — из stdin)
  edit путь               многострочное поле в $EDITOR (через /dev/shm, если он есть)
  gen [-a] путь [длина]   сгенерировать пароль (24 по умолчанию; -a — без спецсимволов)
  mkdir [-p] путь…        создать папку
  rm [-r] [-f] путь…      удалить (-r папку; -f без вопроса)
  mv откуда куда          переместить / переименовать
  cp [-r] откуда куда     скопировать
  find шаблон             поиск по именам (подстрока или glob: *, ?)
  passwd                  сменить мастер-пароль
  2fa [on|off|codes]      код из приложения при открытии сейфа (без аргумента — статус;
                          codes — новые резервные коды)
  clear                   очистить экран и историю прокрутки терминала (или Ctrl-L)
  help, exit

Поле считается TOTP, если имя начинается на totp (totp, totp2…): туда пишется
base32-секрет или ссылка otpauth://totp/… из QR-кода.
Файл сейфа: по умолчанию ~/.local/share/pw/vault.pw. Другой файл:
  pw -f путь [команда]       pw [команда] --file путь       PW_VAULT=путь pw …
Создать новый: pw init  или  pw -f путь init.
Буфер обмена: wl-copy (Wayland) или, в Termux, termux-api + приложение Termux:API.";

// ---------------------------------------------------------------- ввод/вывод

/// Пишет прямо в fd 1, минуя буфер stdout (в нём остались бы копии секретов).
pub fn out_raw(s: &str) {
    let _ = io::stdout().flush();
    let f = ManuallyDrop::new(unsafe { File::from_raw_fd(1) });
    let _ = (&*f).write_all(s.as_bytes());
}

/// Очищает экран и историю прокрутки (там могли остаться показанные секреты).
pub fn clear_screen() {
    out_raw("\x1b[H\x1b[2J\x1b[3J");
}

fn stdout_tty() -> bool {
    unsafe { libc::isatty(1) == 1 }
}

/// Скрытый ввод с терминала.
pub fn prompt_hidden(q: &str) -> Res<Zeroizing<String>> {
    rpassword::prompt_password(q)
        .map(Zeroizing::new)
        .map_err(|e| format!("ввод прерван ({e})"))
}

/// Обычный (видимый) ввод одной строки.
pub fn prompt_line(q: &str) -> Res<Zeroizing<String>> {
    print!("{q}");
    let _ = io::stdout().flush();
    let mut s = Zeroizing::new(String::with_capacity(256));
    let n = io::stdin().lock().read_line(&mut s).map_err(|e| format!("ввод: {e}"))?;
    if n == 0 {
        return Err("ввод прерван".into());
    }
    trim_newlines(&mut s);
    Ok(s)
}

fn confirm(q: &str) -> bool {
    prompt_line(&format!("{q} [y/N] "))
        .map(|a| matches!(a.trim().to_lowercase().as_str(), "y" | "yes" | "д" | "да"))
        .unwrap_or(false)
}

fn trim_newlines(s: &mut Zeroizing<String>) {
    while s.ends_with('\n') || s.ends_with('\r') {
        s.pop();
    }
}

/// Секрет вводится дважды (если не пустой).
fn prompt_secret_twice(q: &str) -> Res<Zeroizing<String>> {
    let a = prompt_hidden(q)?;
    if a.is_empty() {
        return Ok(a);
    }
    let b = prompt_hidden("  ещё раз: ")?;
    if *a != *b {
        return Err("не совпало — ничего не записано".into());
    }
    Ok(a)
}

/// «1 поле», «3 поля», «5 полей».
fn plural(n: usize, forms: [&str; 3]) -> String {
    let form = match (n % 10, n % 100) {
        (_, 11..=14) => forms[2],
        (1, _) => forms[0],
        (2..=4, _) => forms[1],
        _ => forms[2],
    };
    format!("{n} {form}")
}

const FIELDS: [&str; 3] = ["поле", "поля", "полей"];

/// Имена полей, значения которых скрываются в `show`.
pub fn is_sensitive(name: &str) -> bool {
    let n = name.to_lowercase();
    ["pass", "pin", "secret", "totp", "otp", "seed", "key", "token", "recovery", "backup", "cvv", "puk"]
        .iter()
        .any(|w| n.contains(w))
}

fn fmt_time(t: u64) -> String {
    let tt = t as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe { libc::localtime_r(&tt, &mut tm) };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min
    )
}

fn dir_name(name: &str) -> String {
    if stdout_tty() { format!("\x1b[1;34m{name}\x1b[0m/") } else { format!("{name}/") }
}

// ---------------------------------------------------------------- аргументы

struct Args {
    flags: String,
    pos: Vec<String>,
}

impl Args {
    fn parse(args: &[String]) -> Args {
        let mut flags = String::new();
        let mut pos = Vec::new();
        let mut only_pos = false;
        for a in args {
            if only_pos || a == "-" || !a.starts_with('-') {
                pos.push(a.clone());
            } else if a == "--" {
                only_pos = true;
            } else {
                flags.push_str(&a[1..]);
            }
        }
        Args { flags, pos }
    }
    fn allow(&self, allowed: &str) -> Res<()> {
        match self.flags.chars().find(|c| !allowed.contains(*c)) {
            Some(c) => Err(format!("неизвестный флаг -{c}")),
            None => Ok(()),
        }
    }
    fn has(&self, f: char) -> bool {
        self.flags.contains(f)
    }
    fn count(&self, min: usize, max: usize, usage: &str) -> Res<()> {
        if self.pos.len() < min || self.pos.len() > max {
            return Err(format!("использование: {usage}"));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- команды

pub fn run(s: &mut Session, argv: &[String]) -> Res<Flow> {
    let Some((cmd, rest)) = argv.split_first() else { return Ok(Flow::Continue) };
    let a = Args::parse(rest);
    match cmd.as_str() {
        "help" | "?" => println!("{HELP}"),
        "exit" | "quit" | "q" => return Ok(Flow::Exit),
        "ls" => ls(s, &a)?,
        "tree" => tree_cmd(s, &a)?,
        "cd" => cd(s, &a)?,
        "pwd" => println!("{}", display(&s.cwd)),
        "clear" | "cls" => {
            a.allow("")?;
            a.count(0, 0, "clear")?;
            clear_screen();
        }
        "cat" => cat(s, &a)?,
        "show" => show(s, &a)?,
        "clip" => clip_cmd(s, &a)?,
        "new" => new(s, &a)?,
        "set" => set(s, &a)?,
        "edit" => edit(s, &a)?,
        "gen" => gen_cmd(s, &a)?,
        "mkdir" => mkdir(s, &a)?,
        "rm" => rm(s, &a)?,
        "mv" => mv(s, &a)?,
        "cp" => cp(s, &a)?,
        "find" => find(s, &a)?,
        "passwd" => passwd(s, &a)?,
        "2fa" => {
            a.allow("")?;
            a.count(0, 1, "2fa [on|off|codes]")?;
            crate::twofa::command(s, a.pos.first().map(String::as_str))?
        }
        "init" => return Err("сейф уже открыт; новый создаётся так: pw -f другой.pw init".into()),
        other => return Err(format!("{other}: нет такой команды (help — список)")),
    }
    Ok(Flow::Continue)
}

fn path_arg(s: &Session, a: &Args, i: usize) -> Res<Vec<String>> {
    match a.pos.get(i) {
        Some(p) => resolve(&s.cwd, p),
        None => Ok(s.cwd.clone()),
    }
}

fn ls(s: &mut Session, a: &Args) -> Res<()> {
    a.allow("l")?;
    a.count(0, 1, "ls [-l] [путь]")?;
    let comps = path_arg(s, a, 0)?;
    let long = a.has('l');
    let line = |name: &str, node: &Node| {
        let n = if node.is_dir() { dir_name(name) } else { name.to_string() };
        if long { println!("{}  {n}", fmt_time(node.mtime())) } else { println!("{n}") }
    };
    if !comps.is_empty()
        && let Some(node @ Node::File(_)) = s.vault.root.get(&comps) {
            line(comps.last().unwrap(), node);
            return Ok(());
        }
    for (name, node) in &s.vault.root.get_dir(&comps)?.children {
        line(name, node);
    }
    Ok(())
}

fn tree_cmd(s: &mut Session, a: &Args) -> Res<()> {
    a.allow("")?;
    a.count(0, 1, "tree [путь]")?;
    let comps = path_arg(s, a, 0)?;
    let dir = s.vault.root.get_dir(&comps)?;
    println!("{}", if stdout_tty() { format!("\x1b[1;34m{}\x1b[0m", display(&comps)) } else { display(&comps) });
    fn walk(d: &Dir, prefix: &str) {
        let n = d.children.len();
        for (i, (name, node)) in d.children.iter().enumerate() {
            let last = i + 1 == n;
            let shown = if node.is_dir() { dir_name(name) } else { name.clone() };
            println!("{prefix}{}{shown}", if last { "└── " } else { "├── " });
            if let Node::Dir(sub) = node {
                walk(sub, &format!("{prefix}{}", if last { "    " } else { "│   " }));
            }
        }
    }
    walk(dir, "");
    Ok(())
}

fn cd(s: &mut Session, a: &Args) -> Res<()> {
    a.allow("")?;
    a.count(0, 1, "cd [путь]")?;
    if !s.interactive {
        return Err("cd работает только в оболочке (запусти pw без аргументов)".into());
    }
    let comps = match a.pos.first() {
        Some(p) => resolve(&s.cwd, p)?,
        None => Vec::new(),
    };
    s.vault.root.get_dir(&comps)?;
    s.cwd = comps;
    Ok(())
}

/// Значение поля для вывода/копирования: у TOTP — текущий код.
fn field_output(name: &str, value: &str, raw: bool) -> Res<(Zeroizing<String>, Option<u64>)> {
    if is_totp_field(name) && !raw {
        let (code, left) = Totp::parse(value)?.now();
        return Ok((Zeroizing::new(code), Some(left)));
    }
    Ok((Zeroizing::new(value.to_string()), None))
}

fn cat(s: &mut Session, a: &Args) -> Res<()> {
    a.allow("r")?;
    a.count(1, usize::MAX, "cat [-r] путь…")?;
    for i in 0..a.pos.len() {
        let comps = resolve(&s.cwd, &a.pos[i])?;
        let f = s.vault.root.get_file(&comps)?;
        let (mut out, left) = field_output(comps.last().unwrap(), &f.value, a.has('r'))?;
        if !out.ends_with('\n') {
            // ёмкость под '\n' — чтобы push не переаллоцировал секрет
            let mut v = Zeroizing::new(String::with_capacity(out.len() + 1));
            v.push_str(&out);
            v.push('\n');
            out = v;
        }
        out_raw(&out);
        if let Some(left) = left {
            eprintln!("(код действует ещё {left} с)");
        }
    }
    Ok(())
}

fn show(s: &mut Session, a: &Args) -> Res<()> {
    a.allow("s")?;
    a.count(0, 1, "show [-s] [путь]")?;
    let comps = path_arg(s, a, 0)?;
    let dir = s.vault.root.get_dir(&comps)?;
    let reveal = a.has('s');
    println!("{}", display(&comps));
    let width = dir.children.keys().map(|k| k.chars().count()).max().unwrap_or(0);
    for (name, node) in &dir.children {
        let pad = " ".repeat(width - name.chars().count());
        match node {
            Node::Dir(_) => println!("  {}", dir_name(name)),
            Node::File(f) if is_totp_field(name) => {
                let shown = match Totp::parse(&f.value) {
                    Ok(t) => {
                        let (code, left) = t.now();
                        format!("{code}  (ещё {left} с)")
                    }
                    Err(e) => format!("[{e}]"),
                };
                out_raw(&format!("  {name}{pad}  {shown}\n"));
                if reveal {
                    out_raw(&format!("  {}  секрет: ", " ".repeat(width)));
                    out_raw(&f.value);
                    out_raw("\n");
                }
            }
            Node::File(f) if is_sensitive(name) && !reveal => {
                let n = f.value.chars().count();
                println!("  {name}{pad}  ********  ({n} симв.)");
            }
            Node::File(f) => {
                out_raw(&format!("  {name}{pad}  "));
                for (i, l) in f.value.split('\n').enumerate() {
                    if i > 0 {
                        out_raw(&format!("\n  {}  ", " ".repeat(width)));
                    }
                    out_raw(l);
                }
                out_raw("\n");
            }
        }
    }
    Ok(())
}

fn clip_cmd(s: &mut Session, a: &Args) -> Res<()> {
    a.allow("")?;
    a.count(1, 1, "clip путь")?;
    let comps = resolve(&s.cwd, &a.pos[0])?;
    let f = s.vault.root.get_file(&comps)?;
    let (value, left) = field_output(comps.last().unwrap(), &f.value, false)?;
    clip::copy(&value)?;
    match left {
        Some(left) => println!("код скопирован (действует ещё {left} с); буфер очистится через {} с", clip::CLEAR_AFTER),
        None => println!("скопировано; буфер очистится через {} с", clip::CLEAR_AFTER),
    }
    Ok(())
}

fn new(s: &mut Session, a: &Args) -> Res<()> {
    a.allow("")?;
    a.count(1, 1, "new путь   (например: new gmail/work)")?;
    let comps = resolve(&s.cwd, &a.pos[0])?;
    if comps.is_empty() || s.vault.root.get(&comps).is_some() {
        return Err(format!("{}: уже существует", display(&comps)));
    }
    println!("новая учётка {}  (Enter — пропустить поле)", display(&comps));
    let mut fields: Vec<(&str, Zeroizing<String>)> = Vec::new();

    let login = prompt_line("  login: ")?;
    fields.push(("login", login));

    let mut password = prompt_secret_twice("  password (Enter — сгенерировать): ")?;
    if password.is_empty() {
        password = generate(24, true)?;
        println!("  сгенерирован пароль из 24 символов");
    }
    fields.push(("password", password));

    loop {
        let t = prompt_hidden("  totp (base32 или otpauth://…, Enter — нет): ")?;
        if t.trim().is_empty() {
            break;
        }
        match Totp::parse(&t) {
            Ok(totp) => {
                let (code, left) = totp.now();
                println!("  TOTP принят, сейчас код {code} (ещё {left} с) — сверь с приложением");
                let mut v = Zeroizing::new(String::with_capacity(t.trim().len()));
                v.push_str(t.trim());
                fields.push(("totp", v));
                break;
            }
            Err(e) => eprintln!("  {e}, попробуй ещё раз"),
        }
    }

    fields.push(("passphrase", prompt_secret_twice("  passphrase: ")?));
    fields.push(("url", prompt_line("  url: ")?));
    fields.push(("notes", prompt_line("  notes (одна строка; многострочные — edit): ")?));

    s.vault.root.mkdir(&comps, true)?;
    let mut n = 0;
    for (name, value) in fields {
        if value.is_empty() {
            continue;
        }
        let mut c = comps.clone();
        c.push(name.to_string());
        s.vault.root.set_file(&c, value)?;
        n += 1;
    }
    s.vault.save()?;
    println!("создано: {} ({})", display(&comps), plural(n, FIELDS));
    Ok(())
}

fn set(s: &mut Session, a: &Args) -> Res<()> {
    a.allow("")?;
    a.count(1, 2, "set путь [-]")?;
    let comps = resolve(&s.cwd, &a.pos[0])?;
    let name = comps.last().ok_or("нельзя записать в /")?.clone();
    if let Some(Node::Dir(_)) = s.vault.root.get(&comps) {
        return Err(format!("{}: это папка", display(&comps)));
    }
    let value = match a.pos.get(1).map(String::as_str) {
        Some("-") => {
            let mut buf = Zeroizing::new(Vec::with_capacity(64 * 1024));
            io::stdin().read_to_end(&mut buf).map_err(|e| format!("stdin: {e}"))?;
            let mut v = Zeroizing::new(
                String::from(std::str::from_utf8(&buf).map_err(|_| "во входе не UTF-8".to_string())?),
            );
            trim_newlines(&mut v);
            v
        }
        Some(_) => return Err("значение не передаётся в командной строке (его видно в истории и ps) — \
                               set путь спросит его скрытым вводом, или set путь - прочитает stdin"
            .into()),
        None if is_totp_field(&name) => prompt_hidden(&format!("{name} (base32 или otpauth://…): "))?,
        None if is_sensitive(&name) => prompt_secret_twice(&format!("{name}: "))?,
        None => prompt_line(&format!("{name}: "))?,
    };
    if is_totp_field(&name) {
        let (code, _) = Totp::parse(&value)?.now();
        println!("TOTP принят, сейчас код {code}");
    }
    s.vault.root.set_file(&comps, value)?;
    s.vault.save()?;
    println!("записано: {}", display(&comps));
    Ok(())
}

/// Временный файл для edit; при любом выходе затирается нулями и удаляется.
struct TmpFile(PathBuf);

impl Drop for TmpFile {
    fn drop(&mut self) {
        if let Ok(meta) = fs::metadata(&self.0)
            && let Ok(mut f) = OpenOptions::new().write(true).open(&self.0) {
                let _ = f.write_all(&vec![0u8; meta.len() as usize]);
                let _ = f.sync_all();
            }
        let _ = fs::remove_file(&self.0);
    }
}

fn find_editor() -> Vec<String> {
    for var in ["VISUAL", "EDITOR"] {
        if let Ok(v) = std::env::var(var)
            && let Some(cmd) = shlex::split(&v).filter(|c| !c.is_empty()) {
                return cmd;
            }
    }
    let path = std::env::var("PATH").unwrap_or_default();
    for ed in ["nano", "vim", "nvim", "vi"] {
        if path.split(':').any(|d| std::path::Path::new(d).join(ed).is_file()) {
            return vec![ed.to_string()];
        }
    }
    vec!["vi".to_string()]
}

fn edit(s: &mut Session, a: &Args) -> Res<()> {
    a.allow("")?;
    a.count(1, 1, "edit путь")?;
    let comps = resolve(&s.cwd, &a.pos[0])?;
    let old = match s.vault.root.get(&comps) {
        Some(Node::Dir(_)) => return Err(format!("{}: это папка", display(&comps))),
        Some(Node::File(f)) => f.value.clone(),
        None if comps.is_empty() => return Err("нельзя редактировать /".into()),
        None => Zeroizing::new(String::new()),
    };

    let shm = PathBuf::from("/dev/shm");
    let dir = if shm.is_dir() { shm } else { std::env::temp_dir() };
    let rnd: [u8; 8] = crypto::random_bytes()?;
    let name: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    let tmp = TmpFile(dir.join(format!("pw-{name}.txt")));
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp.0)
            .map_err(|e| format!("{}: {e}", tmp.0.display()))?;
        f.write_all(old.as_bytes()).map_err(|e| e.to_string())?;
        if !old.is_empty() && !old.ends_with('\n') {
            f.write_all(b"\n").map_err(|e| e.to_string())?;
        }
    }

    let mut ed = find_editor();
    let base = std::path::Path::new(&ed[0]).file_name().map(|b| b.to_string_lossy().into_owned());
    if matches!(base.as_deref(), Some("vim" | "nvim")) {
        // без swap-файла и без viminfo/shada — чтобы текст не остался на диске
        ed.extend(["-n".to_string(), "-i".to_string(), "NONE".to_string()]);
    }
    let status = Command::new(&ed[0])
        .args(&ed[1..])
        .arg(&tmp.0)
        .status()
        .map_err(|e| format!("не запускается редактор {}: {e}", ed[0]))?;
    if !status.success() {
        return Err("редактор завершился с ошибкой — ничего не изменено".into());
    }

    let mut bytes = Zeroizing::new(fs::read(&tmp.0).map_err(|e| e.to_string())?);
    let mut value = Zeroizing::new(String::from(
        std::str::from_utf8(&bytes).map_err(|_| "в файле не UTF-8 — ничего не изменено".to_string())?,
    ));
    bytes.zeroize();
    trim_newlines(&mut value);
    drop(tmp);
    if *value == *old {
        println!("без изменений");
        return Ok(());
    }
    s.vault.root.set_file(&comps, value)?;
    s.vault.save()?;
    println!("сохранено: {}", display(&comps));
    Ok(())
}

pub fn generate(len: usize, symbols: bool) -> Res<Zeroizing<String>> {
    const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
    const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const DIGITS: &str = "0123456789";
    const SYMS: &str = "!@#$%^&*()-_=+[]{};:,.<>?/~";
    let mut classes = vec![LOWER, UPPER, DIGITS];
    if symbols {
        classes.push(SYMS);
    }
    let charset: Vec<u8> = classes.concat().into_bytes();
    loop {
        let mut s = Zeroizing::new(String::with_capacity(len));
        for _ in 0..len {
            s.push(charset[crypto::random_below(charset.len())?] as char);
        }
        // Должен быть хотя бы один символ каждого класса (если длина позволяет).
        if len < classes.len() || classes.iter().all(|c| s.chars().any(|ch| c.contains(ch))) {
            return Ok(s);
        }
    }
}

fn gen_cmd(s: &mut Session, a: &Args) -> Res<()> {
    a.allow("a")?;
    a.count(1, 2, "gen [-a] путь [длина]")?;
    let comps = resolve(&s.cwd, &a.pos[0])?;
    let len: usize = match a.pos.get(1) {
        Some(l) => l.parse().ok().filter(|n| (4..=1024).contains(n)).ok_or("длина — число от 4 до 1024")?,
        None => 24,
    };
    match s.vault.root.get(&comps) {
        Some(Node::Dir(_)) => return Err(format!("{}: это папка (пароль пишется в поле, напр. {}/password)", display(&comps), a.pos[0])),
        Some(Node::File(_)) if !confirm(&format!("{} уже есть — перезаписать?", display(&comps))) => {
            println!("отменено");
            return Ok(());
        }
        _ => {}
    }
    s.vault.root.set_file(&comps, generate(len, !a.has('a'))?)?;
    s.vault.save()?;
    println!(
        "сгенерирован пароль ({}) → {}   скопировать: clip {}",
        plural(len, ["символ", "символа", "символов"]),
        display(&comps),
        a.pos[0]
    );
    Ok(())
}

fn mkdir(s: &mut Session, a: &Args) -> Res<()> {
    a.allow("p")?;
    a.count(1, usize::MAX, "mkdir [-p] путь…")?;
    for p in &a.pos {
        let comps = resolve(&s.cwd, p)?;
        s.vault.root.mkdir(&comps, a.has('p'))?;
    }
    s.vault.save()
}

fn count_files(n: &Node) -> usize {
    match n {
        Node::File(_) => 1,
        Node::Dir(d) => d.children.values().map(count_files).sum(),
    }
}

fn rm(s: &mut Session, a: &Args) -> Res<()> {
    a.allow("rf")?;
    a.count(1, usize::MAX, "rm [-r] [-f] путь…")?;
    let mut changed = false;
    let mut result = Ok(());
    for p in &a.pos {
        let comps = resolve(&s.cwd, p)?;
        if comps.is_empty() {
            result = Err("нельзя удалить /".to_string());
            break;
        }
        let Some(node) = s.vault.root.get(&comps) else {
            result = Err(format!("{}: нет такого файла или папки", display(&comps)));
            break;
        };
        if node.is_dir() && !a.has('r') {
            result = Err(format!("{}: это папка (нужен rm -r)", display(&comps)));
            break;
        }
        let what = if node.is_dir() {
            format!("папку {} ({} внутри)", display(&comps), plural(count_files(node), FIELDS))
        } else {
            display(&comps)
        };
        if !a.has('f') && !confirm(&format!("удалить {what}?")) {
            println!("пропущено");
            continue;
        }
        s.vault.root.remove(&comps)?;
        changed = true;
    }
    if changed {
        s.vault.save()?;
    }
    result
}

fn mv(s: &mut Session, a: &Args) -> Res<()> {
    a.allow("")?;
    a.count(2, 2, "mv откуда куда")?;
    let src = resolve(&s.cwd, &a.pos[0])?;
    let dst = resolve(&s.cwd, &a.pos[1])?;
    let dst = s.vault.root.mv(&src, &dst)?;
    s.vault.save()?;
    // если переместили папку, в которой стоим, — идём за ней
    if s.cwd.starts_with(&src) {
        let tail = s.cwd[src.len()..].to_vec();
        s.cwd = dst.iter().cloned().chain(tail).collect();
    }
    Ok(())
}

fn cp(s: &mut Session, a: &Args) -> Res<()> {
    a.allow("r")?;
    a.count(2, 2, "cp [-r] откуда куда")?;
    let src = resolve(&s.cwd, &a.pos[0])?;
    let dst = resolve(&s.cwd, &a.pos[1])?;
    s.vault.root.cp(&src, &dst, a.has('r'))?;
    s.vault.save()
}

fn find(s: &mut Session, a: &Args) -> Res<()> {
    a.allow("")?;
    a.count(1, 1, "find шаблон")?;
    let found = s.vault.root.find(&a.pos[0]);
    if found.is_empty() {
        eprintln!("ничего не найдено");
    }
    for (comps, is_dir) in found {
        println!("{}{}", display(&comps), if is_dir { "/" } else { "" });
    }
    Ok(())
}

fn passwd(s: &mut Session, a: &Args) -> Res<()> {
    a.allow("")?;
    a.count(0, 0, "passwd")?;
    let cur = prompt_hidden("текущий мастер-пароль: ")?;
    crate::unlock_memory(); // Argon2 нужно 64 MiB — больше лимита mlock
    let ok = s.vault.check_password(cur.as_bytes());
    drop(cur);
    let r = (|| {
        if !ok? {
            return Err("неверный пароль".to_string());
        }
        let new = crate::read_new_master()?;
        println!("перешифровываю…");
        s.vault.change_password(new.as_bytes(), KdfParams::DEFAULT)
    })();
    crate::lock_memory();
    r?;
    println!("мастер-пароль изменён (.bak тоже перезаписан в новом пароле)");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plurals() {
        let got: Vec<String> = [1, 2, 4, 5, 11, 12, 21, 22, 25, 101, 111].iter().map(|&n| plural(n, FIELDS)).collect();
        assert_eq!(
            got,
            ["1 поле", "2 поля", "4 поля", "5 полей", "11 полей", "12 полей", "21 поле", "22 поля", "25 полей", "101 поле", "111 полей"]
        );
    }

    #[test]
    fn generator() {
        for len in [4, 8, 24, 64] {
            let p = generate(len, true).unwrap();
            assert_eq!(p.chars().count(), len);
            assert!(p.chars().any(|c| c.is_ascii_lowercase()));
            assert!(p.chars().any(|c| c.is_ascii_uppercase()));
            assert!(p.chars().any(|c| c.is_ascii_digit()));
            assert!(p.chars().any(|c| !c.is_ascii_alphanumeric()));
        }
        assert!(generate(40, false).unwrap().chars().all(|c| c.is_ascii_alphanumeric()));
        assert_ne!(*generate(24, true).unwrap(), *generate(24, true).unwrap());
    }

    #[test]
    fn flags() {
        let a = Args::parse(&["-rf".into(), "x".into(), "-".into(), "--".into(), "-y".into()]);
        assert_eq!(a.flags, "rf");
        assert_eq!(a.pos, ["x", "-", "-y"]);
        assert!(a.allow("rf").is_ok() && a.allow("r").is_err());
        assert!(is_sensitive("Password") && is_sensitive("pin") && !is_sensitive("login") && !is_sensitive("url"));
    }
}
