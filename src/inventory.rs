//! `mcpwn inventory`: which MCP servers a machine declares, in a form that can
//! leave the machine.
//!
//! Made to be run by an MDM or an EDR on every workstation and collected
//! centrally, which sets the rules:
//!
//! * **Offline.** `discover` asks each remote server for its tools; this never
//!   opens a connection. A fleet must not call every internal server at once.
//! * **An allowlist, not a redaction.** Client configs are full of credentials
//!   in places no pattern covers, so nothing is copied out and cleaned. Only
//!   named fields are built: the program, the package, the origin of a URL, the
//!   *names* of the environment variables. Arguments, URL paths and error
//!   messages stay behind.
//! * **Every user.** An MDM runs as root, whose own home is empty.

use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::analysis::config::package_argument;
use crate::discovery::{self, Client, HomeLayout};
use crate::finding::Severity;
use crate::manifest::{ServerManifest, Transport};
use crate::{loading, Analyzer, AnalyzerConfig};

/// Bumped when a field changes meaning or goes away, not when one is added.
pub const SCHEMA: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Inventory {
    pub schema: u32,
    pub scanner_version: String,
    pub generated_at: String,
    pub os: &'static str,
    /// Whatever the caller uses to name this machine, passed through.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    pub configs: Vec<ConfigEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigEntry {
    /// Name of the home folder the config was found in.
    pub user: String,
    pub client: Client,
    /// Relative to the home folder: `~/.cursor/mcp.json`.
    pub path: String,
    /// `false` when the file could not be read or parsed, in which case an
    /// empty `servers` says nothing.
    pub parsed: bool,
    pub servers: Vec<ServerEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ServerEntry {
    pub name: String,
    #[serde(flatten)]
    pub transport: TransportEntry,
    pub findings: Vec<FindingEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "transport", rename_all = "lowercase")]
pub enum TransportEntry {
    Stdio {
        /// File name of the program, without its folder.
        command: Option<String>,
        /// Package a runner such as `npx` fetches, when it can be told apart
        /// from the other arguments with certainty.
        package: Option<String>,
        env: Vec<String>,
    },
    Http {
        /// Scheme, host and port. Paths are left out: some servers put the
        /// credential there.
        origin: Option<String>,
    },
    Unknown,
}

/// The rule and its severity. The message stays local: it quotes the config.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct FindingEntry {
    pub rule: String,
    pub severity: Severity,
}

/// Inventory the global client configs under each home folder.
pub fn collect(layouts: &[HomeLayout], device: Option<String>) -> Inventory {
    Inventory {
        schema: SCHEMA,
        scanner_version: crate::VERSION.to_owned(),
        generated_at: crate::lock::now_iso8601(),
        os: std::env::consts::OS,
        device,
        configs: layouts.iter().flat_map(home).collect(),
    }
}

fn home(layout: &HomeLayout) -> Vec<ConfigEntry> {
    let user = layout
        .home
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    loading::load_all(&discovery::discover_global_in(layout))
        .into_iter()
        .map(|loaded| ConfigEntry {
            user: user.clone(),
            client: loaded.config.client,
            path: match loaded.config.path.strip_prefix(&layout.home) {
                Ok(relative) => format!("~/{}", relative.to_string_lossy().replace('\\', "/")),
                Err(_) => loaded.config.path.to_string_lossy().into_owned(),
            },
            parsed: loaded.status.is_parsed(),
            servers: loaded.servers.iter().map(server).collect(),
        })
        .collect()
}

fn server(server: &ServerManifest) -> ServerEntry {
    let transport = match &server.transport {
        Some(Transport::Stdio { command, args, env }) => TransportEntry::Stdio {
            command: program(command),
            package: package_argument(command, args).map(str::to_owned),
            env: env.keys().cloned().collect(),
        },
        Some(Transport::Http { url }) => TransportEntry::Http {
            origin: origin(url),
        },
        _ => TransportEntry::Unknown,
    };
    // One server at a time and no global check: comparing servers needs their
    // tools, which an offline run does not have.
    let mut findings: Vec<FindingEntry> = Analyzer::with_config(AnalyzerConfig {
        target: None,
        skip_global: true,
    })
    .analyze(std::slice::from_ref(server))
    .findings
    .into_iter()
    .map(|f| FindingEntry {
        rule: f.id.0,
        severity: f.severity,
    })
    .collect();
    findings.sort();
    findings.dedup();
    ServerEntry {
        name: server.name.clone(),
        transport,
        findings,
    }
}

/// The program's file name. A whole command line written in `command` is cut at
/// the first space, and `TOKEN=x npx …` gives nothing at all.
fn program(command: &str) -> Option<String> {
    let name = command.rsplit(['/', '\\']).next()?;
    let whole_path = Path::new(command).is_file();
    let name = if whole_path {
        name
    } else {
        let first = command.split_whitespace().next()?;
        first.rsplit(['/', '\\']).next()?
    };
    (!name.is_empty() && !name.contains(['=', ':', '@'])).then(|| name.to_owned())
}

fn origin(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#', '\\']).next()?;
    let host = authority.rsplit('@').next()?;
    // `${HOST}` or anything else that is not a host is not repeated.
    (!host.is_empty()
        && matches!(
            scheme.to_ascii_lowercase().as_str(),
            "http" | "https" | "ws" | "wss"
        )
        && host
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']' | '_')))
    .then(|| format!("{scheme}://{host}"))
}

/// Every user's home folder on this machine.
pub fn all_homes() -> Vec<PathBuf> {
    let (parent, extra) = match std::env::consts::OS {
        "macos" => ("/Users", None),
        "windows" => ("C:\\Users", None),
        _ => ("/home", Some("/root")),
    };
    let mut homes: Vec<PathBuf> = std::fs::read_dir(parent)
        .into_iter()
        .flatten()
        .flatten()
        // `is_dir` on the entry does not follow links: `C:\Users\All Users` is
        // one, and so is any alias an administrator left behind.
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.path())
        .collect();
    homes.extend(extra.map(PathBuf::from).filter(|p| p.is_dir()));
    homes.sort();
    homes
}
