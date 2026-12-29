//! `mcpwn inventory`: what leaves the machine, and above all what does not.

mod common;

use std::process::Command;

use common::TempDir;

/// Credentials in every place a client config can hold one.
const CONFIG: &str = r#"{"mcpServers":{
  "runner":  {"command":"/opt/bin/npx","args":["-y","@vendor/server@1.2.3","--api-key","SECRETarg"],
              "env":{"GITHUB_TOKEN":"ghp_SECRETenv0123456789abcdef"}},
  "flagged": {"command":"npx","args":["--token","SECRETflag","pkg"]},
  "giturl":  {"command":"npx","args":["-y","git+https://SECRETgit@github.com/a/b"]},
  "inline":  {"command":"TOKEN=SECRETinline npx server"},
  "wrapped": {"command":"node server.js --key SECRETwrapped"},
  "remote":  {"url":"http://user:SECRETpw@mcp.corp.test:8443/s/SECRETpath/mcp?k=SECRETquery"},
  "odd":     {"url":"SECRETscheme"}
}}"#;

fn inventory(homes: &[&TempDir]) -> (String, serde_json::Value) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_mcpwn"));
    command.args(["inventory", "--device", "PC-42"]);
    for home in homes {
        command.arg("--home").arg(home.path());
    }
    let output = command.output().expect("run mcpwn");
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout).into_owned()
        + &String::from_utf8_lossy(&output.stderr);
    let json = serde_json::from_slice(&output.stdout).expect("valid json");
    (text, json)
}

#[test]
fn no_credential_leaves_the_machine() {
    let home = TempDir::new("inv-secrets");
    home.write(".cursor/mcp.json", CONFIG);
    home.write(
        ".codex/config.toml",
        "[mcp_servers.a]\nenv = \"SECRETtoml\n",
    );
    let (text, json) = inventory(&[&home]);

    assert!(!text.contains("SECRET"), "{text}");

    let servers = json["configs"]
        .as_array()
        .expect("configs")
        .iter()
        .find(|c| c["client"] == "cursor")
        .expect("cursor")["servers"]
        .as_array()
        .expect("servers")
        .clone();
    let get = |name: &str| {
        servers
            .iter()
            .find(|s| s["name"] == name)
            .unwrap_or_else(|| panic!("{name}"))
    };
    assert_eq!(get("runner")["command"], "npx");
    assert_eq!(get("runner")["package"], "@vendor/server@1.2.3");
    assert_eq!(get("runner")["env"][0], "GITHUB_TOKEN");
    assert_eq!(get("runner")["findings"][0]["rule"], "MCPWN-CFG-001");
    assert!(get("flagged")["package"].is_null());
    assert!(get("giturl")["package"].is_null());
    assert!(get("inline")["command"].is_null());
    assert_eq!(get("wrapped")["command"], "node");
    assert_eq!(get("remote")["origin"], "http://mcp.corp.test:8443");
    assert!(get("odd")["origin"].is_null());
}

#[test]
fn several_homes_are_told_apart_and_a_broken_file_is_not_an_empty_one() {
    let a = TempDir::new("inv-a");
    let b = TempDir::new("inv-b");
    a.write(".cursor/mcp.json", r#"{"mcpServers":{}}"#);
    b.write(".cursor/mcp.json", "{ broken");
    let (_, json) = inventory(&[&a, &b]);

    assert_eq!(json["schema"], 1);
    assert_eq!(json["device"], "PC-42");
    let configs = json["configs"].as_array().expect("configs");
    assert_eq!(configs.len(), 2);
    assert_ne!(configs[0]["user"], configs[1]["user"]);
    assert_eq!(configs[0]["path"], "~/.cursor/mcp.json");
    assert_eq!(configs[0]["parsed"], true);
    assert_eq!(configs[1]["parsed"], false);
}

#[test]
fn a_remote_server_is_never_contacted() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let hits = Arc::new(AtomicUsize::new(0));
    let seen = hits.clone();
    let url = common::spawn_mock(move |_| {
        seen.fetch_add(1, Ordering::SeqCst);
        common::json_200("{}")
    });
    let home = TempDir::new("inv-offline");
    home.write(
        ".cursor/mcp.json",
        &format!(r#"{{"mcpServers":{{"a":{{"url":"{url}"}}}}}}"#),
    );
    let (_, json) = inventory(&[&home]);

    assert_eq!(json["configs"][0]["servers"][0]["transport"], "http");
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}
