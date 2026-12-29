//! YAML into [`serde_json::Value`], so the config loader has one document model.
//!
//! The parser's own tree builder is not used for two reasons, both about
//! hostile input: it recurses once per nesting level, and it copies the anchored
//! node at every alias, so a one-kilobyte file can ask for gigabytes. This one
//! keeps its own stack and refuses a document past fixed limits.
//!
//! Scalars stay strings. Nothing downstream wants a typed number, and `1.10`
//! read as a float would lose the version pin it is.

use std::collections::BTreeMap;

use serde_json::{Map, Value};
use yaml_rust2::parser::{Event, Parser};
use yaml_rust2::scanner::TScalarStyle;

const MAX_DEPTH: usize = 128;
/// Counts nodes after alias expansion, which is what the memory cost follows.
const MAX_NODES: usize = 100_000;

enum Node {
    Seq(Vec<Value>),
    Map(Map<String, Value>, Option<String>),
}

struct Frame {
    node: Node,
    anchor: usize,
    /// `nodes` before this container started, to size it when it closes.
    before: usize,
}

/// Read the first document of `raw`. An empty file is [`Value::Null`].
///
/// Errors name a line and never quote the file: configs hold credentials.
pub fn parse(raw: &str) -> Result<Value, String> {
    let mut parser = Parser::new_from_str(raw);
    let mut stack: Vec<Frame> = Vec::new();
    let mut anchors: BTreeMap<usize, (Value, usize)> = BTreeMap::new();
    let mut nodes = 0usize;

    loop {
        let (event, mark) = parser
            .next_token()
            .map_err(|err| format!("line {}: {}", err.marker().line(), err.info()))?;
        let at = |message: &str| format!("line {}: {message}", mark.line());

        let done = match event {
            Event::Scalar(text, style, anchor, _) => {
                nodes += 1;
                let null =
                    style == TScalarStyle::Plain && matches!(text.as_str(), "" | "~" | "null");
                let value = if null {
                    Value::Null
                } else {
                    Value::String(text)
                };
                if anchor > 0 {
                    anchors.insert(anchor, (value.clone(), 1));
                }
                value
            }
            Event::Alias(id) => {
                let (value, size) = anchors
                    .get(&id)
                    .ok_or_else(|| at("alias to an anchor that is not complete"))?;
                nodes += size;
                // Checked before the copy, not after.
                if nodes > MAX_NODES {
                    return Err(at("too many nodes once aliases are expanded"));
                }
                value.clone()
            }
            Event::SequenceStart(..) | Event::MappingStart(..) if stack.len() >= MAX_DEPTH => {
                return Err(at("nested too deeply"));
            }
            Event::SequenceStart(anchor, _) => {
                stack.push(Frame {
                    node: Node::Seq(Vec::new()),
                    anchor,
                    before: nodes,
                });
                nodes += 1;
                continue;
            }
            Event::MappingStart(anchor, _) => {
                stack.push(Frame {
                    node: Node::Map(Map::new(), None),
                    anchor,
                    before: nodes,
                });
                nodes += 1;
                continue;
            }
            Event::SequenceEnd | Event::MappingEnd => {
                let Some(frame) = stack.pop() else {
                    return Err(at("unbalanced document"));
                };
                let value = match frame.node {
                    Node::Seq(items) => Value::Array(items),
                    Node::Map(map, _) => Value::Object(map),
                };
                if frame.anchor > 0 {
                    anchors.insert(frame.anchor, (value.clone(), nodes - frame.before));
                }
                value
            }
            Event::DocumentEnd | Event::StreamEnd => return Ok(Value::Null),
            Event::Nothing | Event::StreamStart | Event::DocumentStart => continue,
        };
        if nodes > MAX_NODES {
            return Err(at("too many nodes"));
        }

        match stack.last_mut().map(|frame| &mut frame.node) {
            // Nothing is open: this value is the whole document.
            None => return Ok(done),
            Some(Node::Seq(items)) => items.push(done),
            Some(Node::Map(map, key)) => match key.take() {
                None => match done {
                    Value::String(name) => *key = Some(name),
                    Value::Null => *key = Some(String::new()),
                    _ => return Err(at("a mapping key is not a plain value")),
                },
                Some(name) if name == "<<" => merge(map, done),
                Some(name) => {
                    map.insert(name, done);
                }
            },
        }
    }
}

/// `<<: *defaults`: fill in what the mapping does not set itself.
fn merge(into: &mut Map<String, Value>, from: Value) {
    match from {
        Value::Object(map) => {
            for (key, value) in map {
                into.entry(key).or_insert(value);
            }
        }
        Value::Array(items) => items.into_iter().for_each(|item| merge(into, item)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::parse;
    use serde_json::json;

    #[test]
    fn scalars_containers_anchors_and_merge_keys() {
        let doc = parse(
            "base: &b\n  command: npx\n  v: 1.10\nlist:\n  - <<: *b\n    v: \"2\"\n  - ~\n  - *b\n",
        )
        .expect("valid yaml");
        assert_eq!(
            doc,
            json!({
                "base": { "command": "npx", "v": "1.10" },
                "list": [{ "command": "npx", "v": "2" }, null, { "command": "npx", "v": "1.10" }],
            })
        );
        assert!(parse("").expect("empty").is_null());
    }

    #[test]
    fn an_alias_bomb_and_deep_nesting_are_refused() {
        let mut bomb = "a0: &a0 [x, x]\n".to_owned();
        for i in 1..40 {
            bomb.push_str(&format!("a{i}: &a{i} [*a{0}, *a{0}]\n", i - 1));
        }
        assert!(parse(&bomb).expect_err("bomb").contains("too many nodes"));
        assert!(parse(&"[".repeat(50_000)).is_err());
        // An alias inside the node it names must not loop.
        assert!(parse("a: &a [*a]\n").is_err());
    }
}
