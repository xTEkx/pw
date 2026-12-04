//! Интерактивная оболочка: `pw:/gmail/work> `, Tab-дополнение, автозакрытие.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use rustyline::completion::{Completer, Pair};
use rustyline::error::ReadlineError;
use rustyline::highlight::Highlighter;
use rustyline::hint::Hinter;
use rustyline::history::DefaultHistory;
use rustyline::validate::Validator;
use rustyline::{CompletionType, Config, Context, Editor, Helper};

use crate::Res;
use crate::commands::{self, COMMANDS, Flow, Session};
use crate::tree::{Dir, Node, display, resolve};

/// Только имена (без значений) — для Tab-дополнения.
#[derive(Default)]
struct Names {
    children: BTreeMap<String, Names>,
    is_dir: bool,
}

impl Names {
    fn from_dir(d: &Dir) -> Names {
        Names {
            is_dir: true,
            children: d
                .children
                .iter()
                .map(|(k, n)| {
                    let v = match n {
                        Node::Dir(sub) => Names::from_dir(sub),
                        Node::File(_) => Names::default(),
                    };
                    (k.clone(), v)
                })
                .collect(),
        }
    }
    fn get(&self, comps: &[String]) -> Option<&Names> {
        comps.iter().try_fold(self, |n, c| n.children.get(c))
    }
}

struct PwHelper {
    names: Names,
    cwd: Vec<String>,
}

fn escape(name: &str) -> String {
    let mut s = String::with_capacity(name.len());
    for c in name.chars() {
        if " \t'\"\\".contains(c) {
            s.push('\\');
        }
        s.push(c);
    }
    s
}

impl Completer for PwHelper {
    type Candidate = Pair;

    fn complete(&self, line: &str, pos: usize, _ctx: &Context<'_>) -> rustyline::Result<(usize, Vec<Pair>)> {
        let before = &line[..pos];
        // начало текущего слова (пробел, перед которым нет '\')
        let mut start = 0;
        let mut prev = '\0';
        for (i, c) in before.char_indices() {
            if c == ' ' && prev != '\\' {
                start = i + 1;
            }
            prev = c;
        }
        let word = &before[start..];
        if before[..start].trim().is_empty() {
            let v = COMMANDS
                .iter()
                .filter(|c| c.starts_with(word))
                .map(|c| Pair { display: c.to_string(), replacement: format!("{c} ") })
                .collect();
            return Ok((start, v));
        }
        let unescaped = word.replace('\\', "");
        let (dir_part, prefix) = match unescaped.rfind('/') {
            Some(i) => (&unescaped[..=i], &unescaped[i + 1..]),
            None => ("", unescaped.as_str()),
        };
        let Ok(comps) = resolve(&self.cwd, if dir_part.is_empty() { "." } else { dir_part }) else {
            return Ok((start, Vec::new()));
        };
        let Some(dir) = self.names.get(&comps) else { return Ok((start, Vec::new())) };
        let mut v: Vec<Pair> = dir
            .children
            .iter()
            .filter(|(name, _)| name.starts_with(prefix))
            .map(|(name, n)| Pair {
                display: if n.is_dir { format!("{name}/") } else { name.clone() },
                replacement: format!("{}{}{}", escape(dir_part), escape(name), if n.is_dir { "/" } else { " " }),
            })
            .collect();
        // `..` тоже дополняем
        if prefix == "." || prefix == ".." {
            v.push(Pair { display: "../".into(), replacement: format!("{}../", escape(dir_part)) });
        }
        Ok((start, v))
    }
}

impl Hinter for PwHelper {
    type Hint = String;
}
impl Highlighter for PwHelper {}
impl Validator for PwHelper {}
impl Helper for PwHelper {}

// ---------------------------------------------------------------- автозакрытие

static SAVED_TERMIOS: OnceLock<libc::termios> = OnceLock::new();
const IDLE_MSG: &str = "\npw: долго без действий — сейф закрыт\n";

extern "C" fn on_alarm(_: libc::c_int) {
    // Только async-signal-safe вызовы: вернуть терминал и выйти.
    // Память процесса после выхода обнуляет ядро.
    unsafe {
        if let Some(t) = SAVED_TERMIOS.get() {
            libc::tcsetattr(0, libc::TCSANOW, t);
        }
        libc::write(2, IDLE_MSG.as_ptr().cast(), IDLE_MSG.len());
        libc::_exit(0);
    }
}

fn install_idle_timeout() {
    unsafe {
        let mut t: libc::termios = std::mem::zeroed();
        if libc::isatty(0) == 1 && libc::tcgetattr(0, &mut t) == 0 {
            let _ = SAVED_TERMIOS.set(t);
        }
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_alarm as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(libc::SIGALRM, &sa, std::ptr::null_mut());
    }
}

fn idle_secs() -> u32 {
    std::env::var("PW_IDLE").ok().and_then(|v| v.parse().ok()).unwrap_or(600)
}

// ---------------------------------------------------------------- цикл

pub fn run(s: &mut Session) -> Res<()> {
    let config = Config::builder()
        .auto_add_history(true)
        .history_ignore_space(true)
        .completion_type(CompletionType::List)
        .build();
    let mut rl: Editor<PwHelper, DefaultHistory> =
        Editor::with_config(config).map_err(|e| format!("терминал: {e}"))?;
    rl.set_helper(Some(PwHelper { names: Names::default(), cwd: Vec::new() }));
    install_idle_timeout();
    let idle = idle_secs();

    println!(
        "сейф {} открыт. help — команды, Tab — дополнение, Ctrl-D — выход.",
        s.vault.path.display()
    );
    loop {
        // cwd мог исчезнуть после rm/mv — поднимаемся до существующей папки
        while s.vault.root.get_dir(&s.cwd).is_err() {
            s.cwd.pop();
        }
        if let Some(h) = rl.helper_mut() {
            h.names = Names::from_dir(&s.vault.root);
            h.cwd = s.cwd.clone();
        }
        let prompt = format!("pw:{}> ", display(&s.cwd));
        unsafe { libc::alarm(idle) };
        let line = rl.readline(&prompt);
        unsafe { libc::alarm(0) };
        match line {
            Ok(line) => {
                let Some(argv) = shlex::split(&line) else {
                    eprintln!("pw: незакрытая кавычка");
                    continue;
                };
                match commands::run(s, &argv) {
                    Ok(Flow::Exit) => break,
                    Ok(Flow::Continue) => {}
                    Err(e) => eprintln!("pw: {e}"),
                }
            }
            Err(ReadlineError::Interrupted) => continue,
            Err(ReadlineError::Eof) => break,
            Err(e) => return Err(format!("терминал: {e}")),
        }
    }
    Ok(())
}
