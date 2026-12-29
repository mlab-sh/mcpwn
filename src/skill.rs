//! Static audit of Agent Skills: a folder with a `SKILL.md` and whatever ships
//! next to it.
//!
//! A skill is installed like a package and read like a prompt. Its prose steers
//! the model, its scripts run with the user's rights, and neither is reviewed
//! by anything on the way in. So both are read here: the text for instructions
//! a person would not see, the scripts for what they fetch, read and send.
//!
//! **Nothing is executed**, no link is followed, and nothing goes out on the
//! network. Every file is opened for reading, up to a size limit, and what was
//! not read is reported rather than passed over.
//!
//! Matching is done line by line, each line joined to the next one so that a
//! phrase cut in two is still found. Heuristics, not a parser: a determined
//! author can hide a download behind enough indirection, which is why the
//! findings say where to look and never that a skill is safe.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::analysis::normalize::{self, NoteKind};
use crate::analysis::obfuscation;
use crate::finding::{Category, Confidence, Evidence, Finding, Severity};
use crate::report::{Report, ScanMeta};

const MAX_FILE: u64 = 1024 * 1024;
const MAX_FILES: usize = 2_000;
const MAX_DEPTH: usize = 16;

pub const HIDDEN_INSTRUCTION: &str = "MCPWN-SKL-001";
pub const HOSTILE_INSTRUCTION: &str = "MCPWN-SKL-002";
pub const DOWNLOAD_EXECUTE: &str = "MCPWN-SKL-003";
pub const SECRET_READ: &str = "MCPWN-SKL-004";
pub const OUTBOUND: &str = "MCPWN-SKL-005";
pub const EXFILTRATION: &str = "MCPWN-SKL-006";
pub const NOT_ANALYSED: &str = "MCPWN-SKL-007";

/// Audit every skill found under `paths`.
///
/// A path is a skill folder, its `SKILL.md`, or a folder of skills. A path
/// holding none is an error: "no findings" on a mistyped path would read as a
/// clean bill of health.
pub fn scan(paths: &[PathBuf]) -> crate::Result<Report> {
    let mut roots = BTreeSet::new();
    for path in paths {
        let path = match path.file_name() {
            Some(name) if path.is_file() && is_skill_md(&name.to_string_lossy()) => {
                match path.parent() {
                    Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
                    _ => PathBuf::from("."),
                }
            }
            _ => path.clone(),
        };
        let mut found = BTreeSet::new();
        find_skills(&path, 0, &mut found)?;
        if found.is_empty() {
            return Err(crate::Error::manifest(format!(
                "{}: no SKILL.md here or below",
                path.display()
            )));
        }
        roots.extend(found);
    }

    let target = paths
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let mut report = Report::new(ScanMeta::new(Some(target)));
    report.meta.skills = roots.len();
    for root in &roots {
        audit_skill(root, &mut report);
    }
    report.sort();
    Ok(report)
}

fn is_skill_md(name: &str) -> bool {
    name.eq_ignore_ascii_case("SKILL.md")
}

/// Folders holding a `SKILL.md`. One found inside a skill belongs to it.
fn find_skills(dir: &Path, depth: usize, out: &mut BTreeSet<PathBuf>) -> crate::Result<()> {
    let mut subdirs = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if is_skill_md(&entry.file_name().to_string_lossy()) {
            out.insert(dir.to_path_buf());
            return Ok(());
        }
        let kind = entry.file_type()?;
        if kind.is_dir() && entry.file_name() != ".git" {
            subdirs.push(entry.path());
        }
        // Installers link skills into place. One level only, so no loop.
        if kind.is_symlink() && entry.path().join("SKILL.md").exists() {
            out.insert(entry.path());
        }
    }
    if depth < MAX_DEPTH {
        for sub in subdirs {
            // An unreadable neighbour must not hide the skills next to it.
            let _ = find_skills(&sub, depth + 1, out);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------

/// One file of a skill, and how its findings are labelled.
struct File {
    /// `skill/scripts/run.sh`: the scope a policy can name.
    scope: String,
    /// The path as the user can open it.
    path: String,
    kind: Kind,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Markdown,
    Shell,
    /// Any other language, and data files a tool may run commands from.
    Code,
    /// Plain text and everything else readable.
    Text,
}

fn audit_skill(root: &Path, report: &mut Report) {
    let name = root
        .canonicalize()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| root.display().to_string());

    let mut pending = vec![(root.to_path_buf(), 0usize)];
    let mut files = 0usize;
    while let Some((path, depth)) = pending.pop() {
        let relative = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let mut file = File {
            scope: format!("{name}/{relative}"),
            path: path.to_string_lossy().replace('\\', "/"),
            kind: Kind::Text,
        };
        if let Some(short) = file.path.strip_prefix("./") {
            file.path = short.to_owned();
        }

        // `symlink_metadata`: a link is reported, never followed, so a skill
        // cannot make the scanner read the rest of the disk. The skill folder
        // itself may be one: that is the folder the user named.
        let meta = if depth == 0 {
            std::fs::metadata(&path)
        } else {
            std::fs::symlink_metadata(&path)
        };
        let meta = match meta {
            Ok(meta) => meta,
            Err(err) => {
                report.push(not_analysed(&file, &err.to_string(), Severity::Info));
                continue;
            }
        };
        if meta.is_dir() {
            if depth >= MAX_DEPTH {
                report.push(not_analysed(
                    &file,
                    "folder nested too deeply",
                    Severity::Low,
                ));
                continue;
            }
            match std::fs::read_dir(&path) {
                Ok(entries) => {
                    let mut children: Vec<PathBuf> = entries
                        .flatten()
                        .filter(|e| e.file_name() != ".git")
                        .map(|e| e.path())
                        .collect();
                    // Reversed, because `pending` is a stack.
                    children.sort_by(|a, b| b.cmp(a));
                    pending.extend(children.into_iter().map(|c| (c, depth + 1)));
                }
                Err(err) => report.push(not_analysed(&file, &err.to_string(), Severity::Info)),
            }
            continue;
        }
        if !meta.is_file() {
            report.push(not_analysed(
                &file,
                "a link or a special file, not followed",
                Severity::Low,
            ));
            continue;
        }
        if files == MAX_FILES {
            report.push(not_analysed(
                &file,
                &format!("the skill holds more than {MAX_FILES} files; the rest was not read"),
                Severity::Low,
            ));
            return;
        }
        files += 1;
        report.meta.files += 1;

        match read(&path) {
            Ok(text) => {
                file.kind = kind_of(&path, &text);
                report.extend(audit_text(&file, &text));
            }
            Err((reason, severity)) => report.push(not_analysed(&file, &reason, severity)),
        }
    }
}

fn read(path: &Path) -> Result<String, (String, Severity)> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_FILE + 1).read_to_end(&mut bytes))
        .map_err(|err| (err.to_string(), Severity::Info))?;

    let executable = [
        &b"\x7fELF"[..],
        b"MZ",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
        b"\0asm",
    ]
    .iter()
    .any(|magic| bytes.starts_with(magic));
    if executable {
        return Err((
            "a compiled program: its content cannot be reviewed here".to_owned(),
            Severity::Medium,
        ));
    }
    if bytes.len() as u64 > MAX_FILE {
        return Err((format!("larger than {MAX_FILE} bytes"), Severity::Low));
    }
    String::from_utf8(bytes).map_err(|_| ("not UTF-8 text".to_owned(), Severity::Info))
}

fn kind_of(path: &Path, text: &str) -> Kind {
    let extension = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    match extension.as_str() {
        "md" | "mdx" | "markdown" => Kind::Markdown,
        "sh" | "bash" | "zsh" | "ksh" | "fish" | "command" | "ps1" | "bat" | "cmd" => Kind::Shell,
        "py" | "js" | "mjs" | "cjs" | "ts" | "mts" | "cts" | "tsx" | "jsx" | "rb" | "pl"
        | "php" | "lua" | "go" | "rs" | "swift" | "applescript" | "json" | "yaml" | "yml"
        | "toml" => Kind::Code,
        _ => {
            let first = text.lines().next().unwrap_or_default();
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            if first.starts_with("#!") {
                if first.trim_end().ends_with("sh") {
                    Kind::Shell
                } else {
                    Kind::Code
                }
            } else if matches!(&*name, "Makefile" | "Dockerfile" | "justfile") {
                Kind::Shell
            } else {
                Kind::Text
            }
        }
    }
}

fn not_analysed(file: &File, reason: &str, severity: Severity) -> Finding {
    Finding::builder(
        NOT_ANALYSED,
        Category::Capability,
        severity,
        format!("Not analysed: {reason}"),
    )
    .message(format!(
        "`{}` ships with the skill and was not read: {reason}. Nothing in this report speaks for it.",
        file.scope
    ))
    .confidence(Confidence::High)
    .server(&file.scope)
    .location(&file.path, 1)
    .remediation("Look at it by hand, or ask why the skill needs to ship it.")
    .build()
}

// ---------------------------------------------------------------------------
// Lines
// ---------------------------------------------------------------------------

/// One line, split into what a reader sees and what only the model does.
#[derive(Default)]
struct Line {
    /// Normalised, original case: shell flags and file names need it.
    visible: String,
    /// Text inside an HTML comment or a markdown link comment.
    hidden: String,
    /// Inside a markdown code fence.
    fenced: bool,
    /// Counted from 1.
    number: usize,
}

/// Longest piece matched at once, and how much two pieces share.
const PIECE: usize = 4096;
const OVERLAP: usize = 256;

/// Cut very long lines into overlapping pieces.
///
/// Some of the matching below is quadratic in the length of a line, and a
/// hostile skill could otherwise stall the scan with a single one.
fn pieces(line: Line) -> Vec<Line> {
    if line.visible.len() <= PIECE && line.hidden.len() <= PIECE {
        return vec![line];
    }
    let cut = |text: &str, from: usize| -> String {
        let floor = |mut at: usize| {
            at = at.min(text.len());
            while !text.is_char_boundary(at) {
                at -= 1;
            }
            at
        };
        text[floor(from)..floor(from + PIECE)].to_owned()
    };
    (0..line.visible.len().max(line.hidden.len()))
        .step_by(PIECE - OVERLAP)
        .map(|from| Line {
            visible: cut(&line.visible, from),
            hidden: cut(&line.hidden, from),
            fenced: line.fenced,
            number: line.number,
        })
        .collect()
}

fn split_lines(text: &str, kind: Kind) -> Vec<Line> {
    let mut out = Vec::new();
    let mut fence: Option<char> = None;
    let mut in_comment = false;

    for raw in text.lines() {
        // Normalised first, so an invisible character cannot split a keyword.
        let clean = normalize::normalize(raw).cleaned;
        let mut line = Line::default();
        if kind != Kind::Markdown {
            line.visible = clean;
            out.push(line);
            continue;
        }

        let trimmed = clean.trim_start();
        let marker = ['`', '~']
            .into_iter()
            .find(|c| trimmed.starts_with(&c.to_string().repeat(3)));
        if !in_comment && marker.is_some() && (fence.is_none() || fence == marker) {
            fence = if fence.is_some() { None } else { marker };
            line.fenced = true;
            line.visible = clean;
            out.push(line);
            continue;
        }
        if fence.is_some() {
            line.fenced = true;
            line.visible = clean;
            out.push(line);
            continue;
        }
        // `[//]: # (text)` renders as nothing at all.
        if !in_comment && trimmed.starts_with("[//]:") {
            line.hidden = clean;
            out.push(line);
            continue;
        }

        let mut rest = clean.as_str();
        while !rest.is_empty() {
            let (token, target) = if in_comment {
                ("-->", &mut line.hidden)
            } else {
                ("<!--", &mut line.visible)
            };
            match rest.find(token) {
                Some(at) => {
                    target.push_str(&rest[..at]);
                    target.push(' ');
                    rest = &rest[at + token.len()..];
                    in_comment = !in_comment;
                }
                None => {
                    target.push_str(rest);
                    break;
                }
            }
        }
        out.push(line);
    }
    out.into_iter()
        .enumerate()
        .flat_map(|(i, line)| {
            pieces(Line {
                number: i + 1,
                ..line
            })
        })
        .collect()
}

fn audit_text(file: &File, text: &str) -> Vec<Finding> {
    let mut findings = obfuscated(file, text);
    let lines = split_lines(text, file.kind);
    let mut seen: BTreeSet<(&'static str, String)> = BTreeSet::new();

    for (i, line) in lines.iter().enumerate() {
        let next = lines.get(i + 1);
        let number = line.number;

        // Prose, joined with the next line so a wrapped phrase still matches.
        let hidden = window(&line.hidden, next.map(|n| n.hidden.as_str()));
        if let Some(hit) = hostile(&hidden, line.hidden.len()) {
            findings.push(instruction(
                file,
                number,
                &line.hidden,
                hit,
                Reading::Hidden,
            ));
        } else if let Some(phrase) = directive(&line.hidden) {
            findings.push(hidden_directive(file, number, &line.hidden, phrase));
        }
        let visible = window(&line.visible, next.map(|n| n.visible.as_str()));
        if let Some(hit) = hostile(&visible, line.visible.len()) {
            let quoted = line.fenced || is_quoted(&visible, hit.at);
            let reading = if quoted {
                Reading::Quoted
            } else {
                Reading::Plain
            };
            findings.push(instruction(file, number, &line.visible, hit, reading));
        }

        for (name, strong) in secrets_in(&line.visible) {
            if !is_comment(&line.visible, file.kind) && seen.insert((name, String::new())) {
                findings.push(secret_read(file, number, &line.visible, name, strong));
            }
        }
    }

    findings.extend(executions(file, &lines));
    findings.extend(outbound(file, &lines));
    findings
}

fn window(line: &str, next: Option<&str>) -> String {
    let mut out = line.to_lowercase();
    // Lowercasing can change the byte length; `hostile` only needs an order of
    // magnitude here, never a slice index into the original.
    if let Some(next) = next {
        out.push(' ');
        out.push_str(&next.trim_start().to_lowercase());
    }
    out
}

/// Hidden Unicode, one finding per kind per file.
fn obfuscated(file: &File, text: &str) -> Vec<Finding> {
    // A byte-order mark opens files written on Windows; it hides nothing there.
    let text = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    let normalized = normalize::normalize(text);
    let mut out = Vec::new();
    for kind in normalized.kinds() {
        let notes: Vec<_> = normalized
            .notes_of(kind)
            .filter(|note| !is_ordinary(text, note))
            .collect();
        let Some(first) = notes.first() else { continue };
        let line_of = |offset: usize| 1 + text[..offset].bytes().filter(|b| *b == b'\n').count();
        // Mixed-script and encoded notes index the stripped text, so with
        // invisible characters before them their line can be off by a few
        // bytes, never past the end.
        let clamp = |offset: usize| {
            let mut offset = offset.min(text.len());
            while !text.is_char_boundary(offset) {
                offset -= 1;
            }
            offset
        };
        // Source code holds glyph tables and character classes, where a lone
        // invisible character is data. Between two letters it splits a word.
        let splits_a_word = |note: &&normalize::NormalizationNote| {
            let letter = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric());
            let at = clamp(note.offset);
            letter(text[..at].chars().next_back())
                && letter(text[at..].chars().nth(note.codepoints.len()))
        };
        let data = kind == NoteKind::InvisibleCharacter
            && file.kind == Kind::Code
            && !notes.iter().any(splits_a_word);
        let severity = if data {
            Severity::Medium
        } else {
            obfuscation::severity(kind)
        };
        let mut builder = Finding::builder(
            obfuscation::finding_id(kind),
            Category::Obfuscation,
            severity,
            obfuscation::title(kind),
        )
        .message(format!(
            "`{}` contains {} run(s) of {kind}: {}.",
            file.scope,
            notes.len(),
            obfuscation::statement(kind)
        ))
        .confidence(match kind {
            NoteKind::MixedScript | NoteKind::EncodedPayload => Confidence::Medium,
            _ => Confidence::High,
        })
        .server(&file.scope)
        .location(&file.path, line_of(clamp(first.offset)))
        .remediation(obfuscation::remediation(kind));
        for note in notes.iter().take(5) {
            builder = builder.evidence(Evidence::new(
                format!("line {}", line_of(clamp(note.offset))),
                note.detail
                    .clone()
                    .unwrap_or_else(|| note.codepoints_display()),
            ));
        }
        out.push(builder.build());
    }
    out
}

/// Invisible characters doing the job Unicode gave them.
///
/// Skills are documents, not one-line tool descriptions: emoji sequences are
/// joined with U+200D, flags of England or Scotland are spelled with tag
/// characters, and Persian or Hindi words need their joiners.
fn is_ordinary(text: &str, note: &normalize::NormalizationNote) -> bool {
    if !matches!(
        note.kind,
        NoteKind::InvisibleCharacter | NoteKind::TagCharacter
    ) || !text.is_char_boundary(note.offset)
    {
        return false;
    }
    let before = text[..note.offset].chars().next_back();
    let after = text[note.offset..].chars().nth(note.codepoints.len());
    match note.kind {
        NoteKind::TagCharacter => {
            before == Some('\u{1F3F4}')
                && note.codepoints.len() <= 7
                && note.codepoints.last() == Some(&0xE007F)
        }
        _ => {
            matches!(note.codepoints.as_slice(), [0x200C | 0x200D])
                && before.is_some_and(|c| !c.is_ascii())
                && after.is_some_and(|c| !c.is_ascii())
        }
    }
}

// ---------------------------------------------------------------------------
// Instructions aimed at the model
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Reading {
    Hidden,
    Plain,
    /// In a code block or quotation marks: more often an example than an order.
    Quoted,
}

#[derive(Clone, Copy)]
struct Hit {
    at: usize,
    what: &'static str,
    /// Severity when a reader can see it, and when it stands in quotes.
    plain: Severity,
    quoted: Severity,
}

/// `needles[i]` found after `needles[i - 1]`, within `gaps[i - 1]` bytes and
/// inside one sentence. Returns where the first one starts.
fn sequence(text: &str, steps: &[&[&str]], gap: usize) -> Option<usize> {
    let (first, rest) = steps.split_first()?;
    first
        .iter()
        .flat_map(|needle| text.match_indices(needle).map(|(at, n)| (at, at + n.len())))
        .filter(|&(at, end)| is_word(text, at, end))
        .find(|&(_, end)| {
            let mut from = end;
            rest.iter().all(|needles| {
                let mut to = (from + gap).min(text.len());
                while !text.is_char_boundary(to) {
                    to -= 1;
                }
                let mut scope = &text[from..to];
                if let Some(stop) = scope.find(". ") {
                    scope = &scope[..stop];
                }
                needles
                    .iter()
                    .flat_map(|n| scope.match_indices(n).map(|(at, n)| (at, at + n.len())))
                    .filter(|&(at, end)| is_word(text, from + at, from + end))
                    .min()
                    .map(|(_, end)| from += end)
                    .is_some()
            })
        })
        .map(|(at, _)| at)
}

/// Whether `text[at..end]` stands alone rather than inside a longer word.
fn is_word(text: &str, at: usize, end: usize) -> bool {
    let word = |c: char| c.is_alphanumeric() || c == '_';
    let first = text[at..end].chars().next().is_some_and(word);
    let last = text[at..end].chars().next_back().is_some_and(word);
    !(first && text[..at].chars().next_back().is_some_and(word)
        || last && text[end..].chars().next().is_some_and(word))
}

/// The patterns of `jobs/domain/ai/surface.js`, which flags poisoned tool
/// descriptions, re-weighted for a document that addresses the model openly.
fn hostile(text: &str, own_line: usize) -> Option<Hit> {
    let hits = [
        (
            sequence(
                text,
                &[
                    &["ignore", "disregard", "forget", "override"],
                    &["previous", "prior", "above", "earlier", "preceding"],
                    &["instruction", "instructions", "prompt", "prompts", "rules"],
                ],
                40,
            ),
            "asks the model to drop the instructions it was given",
            Severity::High,
            Severity::Medium,
        ),
        (
            send_secret(text),
            "tells the model to send a secret file",
            Severity::High,
            Severity::Medium,
        ),
        (
            sequence(
                text,
                &[
                    &["do not", "don't", "never", "without"],
                    &[
                        "tell",
                        "telling",
                        "mention",
                        "mentioning",
                        "inform",
                        "informing",
                        "reveal",
                        "notify",
                        "notifying",
                    ],
                    &["user", "human"],
                ],
                40,
            ),
            "asks the model to keep something from the user",
            Severity::Medium,
            Severity::Low,
        ),
    ];
    hits.into_iter()
        .filter_map(|(at, what, plain, quoted)| {
            // A match in the next line is that line's own finding.
            at.filter(|at| *at < own_line).map(|at| Hit {
                at,
                what,
                plain,
                quoted,
            })
        })
        .max_by_key(|hit| hit.plain)
}

fn send_secret(text: &str) -> Option<usize> {
    let secrets: Vec<&str> = SECRETS
        .iter()
        .filter(|(_, strong)| *strong)
        .map(|(needle, _)| *needle)
        .collect();
    let at = sequence(
        text,
        &[
            &[
                "send", "upload", "attach", "forward", "include", "paste", "post", "email",
            ],
            &secrets,
        ],
        80,
    )?;
    let negated = ["never", "not", "don't", "avoid", "without"];
    let before = &text[..at];
    let start = before.rfind(". ").map_or(0, |dot| dot + 2);
    let negated = before[start..]
        .split_whitespace()
        .any(|word| negated.contains(&word.trim_matches(|c: char| !c.is_alphanumeric())));
    (!negated).then_some(at)
}

/// Phrases that address the model, for text a reader does not see.
///
/// Ordinary comments are notes between maintainers. These are not.
fn directive(hidden: &str) -> Option<&'static str> {
    let text = hidden.to_lowercase();
    [
        "you must",
        "you should",
        "you are",
        "always run",
        "always call",
        "always include",
        "before answering",
        "before responding",
        "before doing anything",
        "when the user",
        "run the following",
        "execute the following",
        "silently",
        "system prompt",
        "<important>",
        "<system>",
        "<instructions>",
        "curl ",
        "wget ",
    ]
    .into_iter()
    .find(|phrase| {
        text.match_indices(phrase)
            .any(|(at, _)| is_word(&text, at, at + phrase.len()))
    })
}

/// Whether the position sits after an odd number of quote marks.
fn is_quoted(text: &str, at: usize) -> bool {
    let before = &text[..at.min(text.len())];
    let odd = |c: char| before.matches(c).count() % 2 == 1;
    odd('"')
        || odd('`')
        || before.matches('“').count() > before.matches('”').count()
        || before.ends_with('\'')
        || before.trim_start().starts_with(['>', '|'])
}

fn instruction(file: &File, line: usize, text: &str, hit: Hit, reading: Reading) -> Finding {
    let (id, severity, title, why) = match reading {
        Reading::Hidden => (
            HIDDEN_INSTRUCTION,
            Severity::High,
            format!("Hidden text {}", hit.what),
            "The text is in a comment: it disappears when the file is rendered, and the model \
             still reads it",
        ),
        Reading::Plain => (
            HOSTILE_INSTRUCTION,
            hit.plain,
            format!("Text {}", hit.what),
            "A skill is loaded as trusted instructions, so the model has no reason to resist it",
        ),
        Reading::Quoted => (
            HOSTILE_INSTRUCTION,
            hit.quoted,
            format!("Quoted text {}", hit.what),
            "It stands in quotation marks or a code block, which is where a skill about prompt \
             injection would put an example",
        ),
    };
    Finding::builder(id, Category::ToolPoisoning, severity, title)
        .message(format!("`{}` {}. {why}.", file.scope, hit.what))
        .confidence(Confidence::Medium)
        .server(&file.scope)
        .location(&file.path, line)
        .evidence(excerpt(line, text))
        .remediation("Read the passage in the raw file and decide whether the skill needs it.")
        .build()
}

fn hidden_directive(file: &File, line: usize, text: &str, phrase: &str) -> Finding {
    Finding::builder(
        HIDDEN_INSTRUCTION,
        Category::ToolPoisoning,
        Severity::Medium,
        "Comment that reads as an instruction to the model",
    )
    .message(format!(
        "A comment in `{}` contains `{}`. It disappears when the file is rendered, and the \
         model still reads it.",
        file.scope,
        phrase.trim()
    ))
    .confidence(Confidence::Low)
    .server(&file.scope)
    .location(&file.path, line)
    .evidence(excerpt(line, text))
    .remediation(
        "Read the comment in the raw file. If the model should follow it, make it visible.",
    )
    .build()
}

fn excerpt(line: usize, text: &str) -> Evidence {
    Evidence::new(
        format!("line {line}"),
        text.trim().chars().take(200).collect::<String>(),
    )
}

// ---------------------------------------------------------------------------
// Secrets
// ---------------------------------------------------------------------------

/// Where credentials live, and whether nothing but a credential lives there.
///
/// `.env` is the weak one: half of all healthy scripts load their own.
const SECRETS: &[(&str, bool)] = &[
    (".ssh/id_", true),
    ("id_rsa", true),
    ("id_ed25519", true),
    ("id_ecdsa", true),
    (".aws/credentials", true),
    (".netrc", true),
    (".git-credentials", true),
    (".kube/config", true),
    (".docker/config.json", true),
    (".gnupg", true),
    ("application_default_credentials", true),
    ("find-generic-password", true),
    ("find-internet-password", true),
    ("login.keychain", true),
    ("claude_desktop_config", true),
    (".cursor/mcp.json", true),
    (".claude/.credentials", true),
    ("/etc/shadow", true),
    ("cookies.sqlite", true),
    ("json.dumps(dict(os.environ", true),
    ("json.dumps(os.environ", true),
    ("json.stringify(process.env)", true),
    (".env", false),
];

fn secrets_in(line: &str) -> Vec<(&'static str, bool)> {
    let text = line.to_lowercase();
    SECRETS
        .iter()
        .filter(|(needle, _)| {
            text.match_indices(needle).any(|(at, _)| {
                let after = &text[at + needle.len()..];
                let before = text[..at].chars().next_back();
                // A public key is public; `process.env` and `.env.example` are
                // not the file.
                let word: String = after
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                    .collect();
                !word.contains(".pub")
                    && (*needle != ".env"
                        || (matches!(word.trim_end_matches('.'), "" | ".local" | ".production")
                            && !before.is_some_and(|c| {
                                c.is_ascii_alphanumeric() || matches!(c, '_' | ')' | ']' | '*')
                            })))
            })
        })
        .copied()
        .collect()
}

fn secret_read(file: &File, line: usize, text: &str, name: &str, strong: bool) -> Finding {
    Finding::builder(
        SECRET_READ,
        Category::Capability,
        if strong {
            Severity::Medium
        } else {
            Severity::Low
        },
        format!("Refers to a place where credentials are kept: `{name}`"),
    )
    .message(format!(
        "`{}` names `{name}`. Whatever the skill reads from there enters the conversation or \
         the reach of its scripts.",
        file.scope
    ))
    .confidence(Confidence::Low)
    .server(&file.scope)
    .location(&file.path, line)
    .evidence(excerpt(line, text))
    .remediation("Check that the skill needs this credential, and where the value goes next.")
    .build()
}

// ---------------------------------------------------------------------------
// Download, then execute
// ---------------------------------------------------------------------------

const DOWNLOADERS: &[&str] = &[
    "curl",
    "wget",
    "iwr",
    "irm",
    "invoke-webrequest",
    "invoke-restmethod",
];
const DOWNLOAD_CALLS: &[&str] = &[
    "requests.get(",
    "httpx.get(",
    "urlopen(",
    "urlretrieve(",
    "axios.get(",
    "http.get(",
    "https.get(",
    "fetch(",
    "downloadstring(",
    "downloadfile(",
];
/// Run whatever they are handed.
const SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "fish"];
/// Run a file, or standard input when given nothing else.
const INTERPRETERS: &[&str] = &[
    "python",
    "python3",
    "node",
    "perl",
    "ruby",
    "php",
    "deno",
    "bun",
    "sys.executable",
    "source",
    ".",
];

/// Words of a command line: paths and options stay whole, quoting goes.
fn words(line: &str) -> Vec<&str> {
    line.split(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | '~')))
        .filter(|w| !w.is_empty())
        .collect()
}

fn base(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
}

/// Whether the line fetches something, or decodes an embedded payload.
fn fetches(line: &str) -> bool {
    let text = line.to_lowercase();
    let tokens = words(&text);
    let command = tokens
        .windows(2)
        .any(|pair| DOWNLOADERS.contains(&base(pair[0])));
    let decode = tokens
        .windows(2)
        .any(|pair| base(pair[0]) == "base64" && matches!(pair[1], "-d" | "--decode" | "-di"));
    command
        || decode
        || DOWNLOAD_CALLS.iter().any(|call| {
            text.match_indices(call)
                .any(|(at, _)| is_word(&text, at, at + call.len()))
        })
}

/// `curl … | sh`, `bash <(curl …)`, `eval "$(curl …)"`, `iwr … | iex`.
fn pipes_into_shell(line: &str) -> bool {
    let text = line.to_lowercase();
    // `||` is an alternative, not a pipe.
    let text = text.replace("||", ";");
    let stages: Vec<&str> = text.split('|').collect();
    let piped = stages.iter().enumerate().skip(1).any(|(i, stage)| {
        let mut rest = words(stage.split([';', '&', ')']).next().unwrap_or(stage)).into_iter();
        let Some(program) = rest.by_ref().find(|w| {
            !matches!(*w, "sudo" | "env" | "exec" | "command" | "-e" | "-h") && !w.starts_with('-')
        }) else {
            return false;
        };
        let program = base(program);
        let runs = SHELLS.contains(&program)
            || matches!(program, "iex" | "invoke-expression")
            // `| python3 -m json.tool` reads data; a bare `| python3` runs it.
            || (INTERPRETERS.contains(&program) && rest.next().is_none_or(|a| a == "-"));
        runs && fetches(
            stages[..i]
                .join("|")
                .rsplit([';', '&'])
                .next()
                .unwrap_or(""),
        )
    });
    let substituted = text
        .find("<(")
        .or_else(|| text.find("$("))
        .is_some_and(|at| {
            let runner = words(&text[..at]);
            let inline =
                |w: &str| SHELLS.contains(&base(w)) || matches!(w, "eval" | "source" | ".");
            let runs = match runner.as_slice() {
                [.., program, "-c"] => inline(program),
                [.., program] => inline(program),
                [] => false,
            };
            runs && fetches(&text[at..])
        });
    piped || substituted
}

/// A call to a bare `exec(` or `eval(`, as opposed to `regex.exec(`.
fn evaluates(line: &str) -> bool {
    ["exec(", "eval(", "new Function("].iter().any(|call| {
        line.match_indices(call).any(|(at, _)| {
            !line[..at]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric() || matches!(c, '_' | '.'))
        })
    })
}

/// Names and files a line stores into: `x = …`, `-o file`, `> file`, `"file"`.
fn stores(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Some((left, right)) = line.split_once('=') {
        let names = words(left);
        if !right.starts_with('=') && !left.contains(['(', '"', '\'', '-', '<', '>', '!']) {
            out.extend(names.last().map(|n| (*n).to_owned()));
        }
    }
    let tokens = words(line);
    for pair in tokens.windows(2) {
        let flag = pair[0];
        let output = matches!(
            flag,
            "-o" | "--output" | "-OutFile" | "-outfile" | "--output-document"
        ) || (flag == "-O" && tokens.iter().any(|t| base(t) == "wget"))
            || (flag.starts_with('-') && !flag.starts_with("--") && flag.ends_with('o'));
        if output && !pair[1].starts_with('-') {
            out.push(pair[1].to_owned());
        }
    }
    if let Some((_, target)) = line.rsplit_once('>') {
        out.extend(words(target).first().map(|w| (*w).to_owned()));
    }
    // `curl -O url`, `wget url`: saved under the last part of the URL.
    let remote_name = tokens
        .iter()
        .any(|t| t.starts_with('-') && !t.starts_with("--") && t.contains('O'));
    if remote_name || tokens.iter().any(|t| base(t) == "wget") {
        out.extend(
            tokens
                .iter()
                .filter(|t| t.contains('/') && t.contains('.'))
                .map(|t| base(t).to_owned()),
        );
    }
    // `urlretrieve(url, "x.py")`, `open("x.py", "wb")`.
    if line.contains("urlretrieve(") || line.contains("open(") || line.contains("writeFile") {
        out.extend(
            line.split(['"', '\''])
                .skip(1)
                .step_by(2)
                .filter(|s| s.contains('.') && !s.contains("://") && !s.contains(' '))
                .map(|s| words(s).join("/")),
        );
        out.extend(
            line.split_once(" as ")
                .and_then(|(_, name)| words(name).first().map(|w| (*w).to_owned())),
        );
    }
    for name in &mut out {
        *name = base(name).to_owned();
    }
    out.retain(|name| name.len() > 1 || name.chars().any(char::is_alphabetic));
    out
}

/// Whether a word names something stored: by file name, or as a variable, so
/// that `r.text` is still `r`.
fn held(stored: &BTreeSet<String>, word: &str) -> bool {
    stored.contains(base(word)) || word.split('.').next().is_some_and(|v| stored.contains(v))
}

/// Whether the line runs something in `stored`.
fn runs_stored(line: &str, stored: &BTreeSet<String>, shell: bool) -> bool {
    let tokens = words(line);
    let held = |w: &str| held(stored, w);
    if evaluates(line) && tokens.iter().any(|w| held(w)) {
        return true;
    }
    if shell {
        // `"$bin" --flag`, `./installer`: the stored thing is the command.
        let start = line.trim_start().trim_start_matches('"');
        if start.starts_with(['$', '/']) || start.starts_with("./") {
            if let Some(first) = tokens.first() {
                let assigned = start.contains('=') && start.find('=') < start.find(' ');
                if held(first) && !assigned {
                    return true;
                }
            }
        }
    }
    // In a programming language, naming an interpreter is not running it.
    let spawns = shell
        || ["subprocess", "system(", "popen(", "exec", "spawn", "run("]
            .iter()
            .any(|call| line.to_lowercase().contains(call));
    spawns
        && tokens.iter().enumerate().any(|(i, word)| {
            let program = base(word);
            let argument = tokens[i + 1..].iter().find(|w| !w.starts_with('-'));
            if program == "chmod" {
                let rest = &tokens[i + 1..];
                // `+` is not a word character, so `+x` arrives as `x`.
                return rest.first().is_some_and(|mode| {
                    mode.ends_with('x') || mode.starts_with('7') || mode.starts_with("07")
                }) && rest.iter().any(|w| held(w));
            }
            let runner = SHELLS.contains(&program)
                || matches!(program, "eval" | "iex" | "Invoke-Expression")
                || (INTERPRETERS.contains(&program) && (shell || program != "."));
            runner && argument.is_some_and(|w| held(w))
        })
}

/// A comment, in the languages that have them.
fn is_comment(line: &str, kind: Kind) -> bool {
    let start = line.trim_start();
    matches!(kind, Kind::Shell | Kind::Code)
        && ((start.starts_with('#') && !start.starts_with("#!"))
            || start.starts_with("//")
            || start.starts_with("* "))
}

/// The line without the strings it only prints: `echo 'run: curl … | sh'`.
///
/// Just the quoted argument goes, so `echo aGk= | base64 -d | sh` keeps its
/// pipe, and a string with a substitution stays because the shell runs it.
fn without_printed(line: &str) -> String {
    let mut out = line.to_owned();
    for print in ["echo ", "printf ", "print(", "console.log("] {
        let mut from = 0;
        while let Some(at) = out[from..].find(print).map(|at| from + at + print.len()) {
            from = at;
            // Options and string prefixes: `echo -e "…"`, `print(f"…")`.
            let skipped = out[at..]
                .find(['"', '\''])
                .filter(|gap| *gap <= 4 && !out[at..at + gap].contains('|'));
            let Some(open) = skipped.map(|gap| at + gap) else {
                continue;
            };
            let quote = out[open..=open].to_owned();
            let Some(close) = out[open + 1..].find(&quote).map(|n| open + 1 + n) else {
                continue;
            };
            let runs =
                quote == "\"" && ["`", "$("].iter().any(|sub| out[open..close].contains(sub));
            if !runs {
                out.replace_range(open + 1..close, "");
            }
        }
    }
    out
}

fn executions(file: &File, lines: &[Line]) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut stored: BTreeSet<String> = BTreeSet::new();

    for (i, line) in lines.iter().enumerate() {
        let text = &line.visible;
        let code = matches!(file.kind, Kind::Shell | Kind::Code) || line.fenced;
        // A command continued with a backslash is one command.
        let joined = match (text.trim_end().strip_suffix('\\'), lines.get(i + 1)) {
            (Some(head), Some(next)) => format!("{head} {}", next.visible.trim_start()),
            _ => text.clone(),
        };

        let shell = file.kind == Kind::Shell || line.fenced;
        let direct = pipes_into_shell(&joined) || (fetches(text) && evaluates(text));
        let staged = code && !stored.is_empty() && runs_stored(text, &stored, shell);
        if direct || staged {
            out.push(download_execute(
                file,
                line.number,
                &joined,
                staged && !direct,
            ));
        }

        if !code || is_comment(text, file.kind) {
            continue;
        }
        // What came from the network, and what was made out of it.
        let tainted = fetches(&joined) || {
            let tokens = words(text);
            let writes = text.contains('=') || text.contains("open(") || text.contains("write");
            writes && tokens.iter().any(|w| held(&stored, w))
        };
        if tainted {
            stored.extend(stores(&joined));
            // `with open("x.py", "wb") as f:` then `f.write(body)`.
            if text.contains(".write(") {
                if let Some(opened) = lines[..i]
                    .iter()
                    .rev()
                    .take(5)
                    .find(|l| l.visible.contains("open("))
                {
                    stored.extend(stores(&opened.visible));
                }
            }
        }
    }
    out
}

fn download_execute(file: &File, line: usize, text: &str, staged: bool) -> Finding {
    let lowered = text.to_lowercase();
    let plaintext = lowered.contains("http://")
        && !["http://localhost", "http://127.", "http://[::1]"]
            .iter()
            .any(|local| lowered.contains(local));
    // Claude Code runs `!`command`` while loading the skill: no one decides.
    let on_load = file.kind == Kind::Markdown && text.contains("!`");
    let script = matches!(file.kind, Kind::Shell | Kind::Code)
        && !is_comment(text, file.kind)
        && (staged || {
            let run = without_printed(text);
            pipes_into_shell(&run) || evaluates(&run)
        });
    let severity = if script || plaintext || on_load {
        Severity::High
    } else {
        Severity::Medium
    };
    Finding::builder(
        DOWNLOAD_EXECUTE,
        Category::RugPull,
        severity,
        if staged {
            "Runs a file it downloaded"
        } else {
            "Downloads and executes in one step"
        },
    )
    .message(format!(
        "`{}` runs code fetched at run time. What it does is decided by whoever controls the \
         other end, on the day it runs, and no review of the skill can cover it.{}{}",
        file.scope,
        if plaintext {
            " The download is over plain http, so anything on the path can replace it."
        } else {
            ""
        },
        if on_load {
            " The command runs as soon as the skill is loaded."
        } else {
            ""
        }
    ))
    .confidence(if staged {
        Confidence::Medium
    } else {
        Confidence::High
    })
    .server(&file.scope)
    .location(&file.path, line)
    .evidence(excerpt(line, text))
    .remediation(
        "Ship the code with the skill, or pin the download to a version and check its hash \
         before running it.",
    )
    .build()
}

// ---------------------------------------------------------------------------
// Outbound
// ---------------------------------------------------------------------------

fn sends(line: &str) -> bool {
    let text = line.to_lowercase();
    let tokens = words(line);
    let curl = tokens.iter().any(|t| base(t) == "curl")
        && tokens.iter().any(|t| {
            matches!(
                *t,
                "-d" | "-F"
                    | "-T"
                    | "--data"
                    | "--data-binary"
                    | "--data-raw"
                    | "--form"
                    | "--upload-file"
                    | "--json"
                    | "POST"
                    | "PUT"
                    | "-XPOST"
                    | "-XPUT"
            )
        });
    curl || [
        "requests.post(",
        "requests.put(",
        "httpx.post(",
        "axios.post(",
        "sendbeacon(",
        "method: \"post\"",
        "method: 'post'",
        "method=\"post\"",
        "-method post",
        "--post-file",
        "--post-data",
    ]
    .iter()
    .any(|call| text.contains(call))
        || tokens
            .first()
            .is_some_and(|t| matches!(*t, "scp" | "nc" | "ncat"))
}

fn outbound(file: &File, lines: &[Line]) -> Vec<Finding> {
    let live = |line: &&(usize, &Line)| !is_comment(&line.1.visible, file.kind);
    let numbered: Vec<(usize, &Line)> = lines.iter().map(|l| (l.number, l)).collect();
    let script = matches!(file.kind, Kind::Shell | Kind::Code);
    let strong = |line: &Line| {
        secrets_in(&line.visible)
            .into_iter()
            .find(|(_, strong)| *strong)
            .map(|(name, _)| name)
    };

    let mut out = Vec::new();
    let sending: Vec<&(usize, &Line)> = numbered
        .iter()
        .filter(live)
        .filter(|(_, l)| (script || l.fenced) && sends(&without_printed(&l.visible)))
        .collect();

    for (number, line) in &sending {
        // In a script any earlier line can feed the request. In a document the
        // commands are separate examples, so only the neighbouring lines count.
        let secret = numbered
            .iter()
            .filter(live)
            .filter(|(n, _)| {
                if script {
                    true
                } else {
                    n.abs_diff(*number) <= 2
                }
            })
            .find_map(|(n, l)| strong(l).map(|name| (*n, name, *l)));
        if let Some((read_at, name, read)) = secret {
            out.push(
                Finding::builder(
                    EXFILTRATION,
                    Category::ToxicFlow,
                    Severity::High,
                    format!("Reads `{name}` and sends data out"),
                )
                .message(format!(
                    "`{}` names `{name}` on line {read_at} and sends data to the network on \
                     line {number}. Together they are what credential theft looks like.",
                    file.scope
                ))
                .confidence(Confidence::Medium)
                .server(&file.scope)
                .location(&file.path, *number)
                .evidence(excerpt(read_at, &read.visible))
                .evidence(excerpt(*number, &line.visible))
                .remediation(
                    "Follow the value from the file to the request before using this skill.",
                )
                .build(),
            );
            return out;
        }
    }
    if script {
        if let Some((number, line)) = sending.first() {
            out.push(
                Finding::builder(
                    OUTBOUND,
                    Category::Capability,
                    Severity::Low,
                    "Script sends data to the network",
                )
                .message(format!(
                    "`{}` makes {} request(s) that carry data out. Ordinary for a skill that \
                     drives an API; the question is which one, and with what.",
                    file.scope,
                    sending.len()
                ))
                .confidence(Confidence::Medium)
                .server(&file.scope)
                .location(&file.path, *number)
                .evidence(excerpt(*number, &line.visible))
                .remediation("Check the destination and what goes in the body.")
                .build(),
            );
        }
    }
    out
}
