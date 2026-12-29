//! Embedded stdio JSON-RPC 2.0 MCP server (`stack-spec mcp`).
//!
//! Reads newline-delimited JSON-RPC requests from a reader and writes
//! newline-delimited responses to a writer. Notifications (requests without an
//! `id` field) never produce a response.

use crate::context;
use crate::db::Store;
use crate::error::Result;
use crate::model::{
    CheckExecutor, CheckPhase, DeadEnd, Decision,
};
use crate::query;
use crate::task;
use crate::verify::approval::is_approved;
use crate::verify::{self, VerifyRequest};
use serde_json::{Map, Value, json};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Serve the MCP protocol over stdin/stdout until EOF.
pub fn serve_stdio(store: &mut Store) -> Result<()> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let reader = stdin.lock();
    let writer = stdout.lock();
    serve_io(store, reader, writer)
}

/// Serve the MCP protocol over an arbitrary buffered reader/writer pair.
pub fn serve_io<R: BufRead, W: Write>(
    store: &mut Store,
    mut reader: R,
    mut writer: W,
) -> Result<()> {
    let mut line = String::new();
    loop {
        line.clear();
        let read = reader.read_line(&mut line)?;
        if read == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(response) = handle_line(store, trimmed) {
            let encoded = serde_json::to_string(&response)?;
            writer.write_all(encoded.as_bytes())?;
            writer.write_all(b"\n")?;
            writer.flush()?;
        }
    }
    Ok(())
}

/// Handle a single JSON-RPC line, returning the response to write (or `None`
/// for notifications).
pub fn handle_line(store: &mut Store, line: &str) -> Option<Value> {
    let parsed: std::result::Result<Value, _> = serde_json::from_str(line);
    let value = match parsed {
        Ok(value) => value,
        Err(err) => {
            return Some(error_response(
                Value::Null,
                -32700,
                format!("parse error: {err}"),
            ));
        }
    };
    let Some(object) = value.as_object() else {
        return Some(error_response(
            Value::Null,
            -32600,
            "invalid request: expected a JSON object",
        ));
    };

    // Validate the envelope strictly before dispatching. The `id` field, when
    // present, must be a JSON string or integer; anything else is invalid and
    // its error response carries `id: null`.
    let response_id = match object.get("id") {
        None => Value::Null,
        Some(Value::String(_)) => object.get("id").cloned().unwrap_or(Value::Null),
        Some(Value::Number(number)) if number.is_i64() || number.is_u64() => {
            object.get("id").cloned().unwrap_or(Value::Null)
        }
        Some(_) => {
            return Some(error_response(
                Value::Null,
                -32600,
                "invalid request: id must be a string or integer",
            ));
        }
    };
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(error_response(
            response_id,
            -32600,
            "invalid request: jsonrpc must be \"2.0\"",
        ));
    }
    let method = match object.get("method").and_then(Value::as_str) {
        Some(method) if !method.is_empty() => method,
        _ => {
            return Some(error_response(
                response_id,
                -32600,
                "invalid request: method must be a non-empty string",
            ));
        }
    };
    // Only valid notifications (valid envelope, no `id` key) are silent.
    if id_missing(object) {
        return None;
    }
    let id = response_id;
    let params = object.get("params").cloned().unwrap_or(Value::Null);

    let response = match method {
        "initialize" => Ok(json!({
            "protocolVersion": "2024-11-05",
            "capabilities": { "tools": {} },
            "serverInfo": {
                "name": "stack-spec",
                "version": env!("CARGO_PKG_VERSION")
            }
        })),
        "ping" => {
            if params.is_object() || params.is_null() {
                Ok(json!({}))
            } else {
                Err((
                    -32602,
                    "invalid params: params must be an object or null".to_string(),
                ))
            }
        }
        "tools/list" => {
            if params.is_object() || params.is_null() {
                Ok(json!({ "tools": tool_definitions() }))
            } else {
                Err((
                    -32602,
                    "invalid params: params must be an object or null".to_string(),
                ))
            }
        }
        "tools/call" => handle_tools_call(store, &params),
        other => Err((-32601, format!("method not found: {other}"))),
    };

    Some(match response {
        Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
        Err((code, message)) => error_response(id, code, message),
    })
}

fn id_missing(object: &Map<String, Value>) -> bool {
    !object.contains_key("id")
}

fn error_response(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message.into() }
    })
}

fn tool_result(text: impl Into<String>, is_error: bool) -> Value {
    json!({
        "content": [{ "type": "text", "text": text.into() }],
        "isError": is_error
    })
}

fn handle_tools_call(
    store: &mut Store,
    params: &Value,
) -> std::result::Result<Value, (i64, String)> {
    let Some(call) = params.as_object() else {
        return Err((-32602, "invalid params: expected object".to_string()));
    };
    let Some(name) = call.get("name").and_then(Value::as_str) else {
        return Err((-32602, "invalid params: missing tool name".to_string()));
    };
    let args = match call.get("arguments") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(map)) => map.clone(),
        Some(_) => {
            return Err((
                -32602,
                "invalid params: arguments must be an object".to_string(),
            ));
        }
    };

    // Argument validation failures are JSON-RPC invalid params errors;
    // domain/storage failures are reported as MCP tool errors (`isError`).
    let execution = match name {
        "spec_find" => tool_spec_find(store, &args),
        "spec_put" => tool_spec_put(store, &args),
        "spec_show" => tool_spec_show(store, &args),
        "spec_context" => tool_spec_context(store, &args),
        "spec_record" => tool_spec_record(store, &args),
        "spec_why" => tool_spec_why(store, &args),
        "spec_verify" => tool_spec_verify(store, &args),
        "spec_audit" => tool_spec_audit(store, &args),
        "spec_close" => tool_spec_close(store, &args),
        other => {
            return Err((-32602, format!("unknown tool: {other}")));
        }
    };

    Ok(match execution {
        Ok(text) => tool_result(text, false),
        Err(ToolError::Params(message)) => return Err((-32602, message)),
        Err(ToolError::Domain(message)) => tool_result(message, true),
    })
}

enum ToolError {
    Params(String),
    Domain(String),
}

impl From<crate::error::SpecError> for ToolError {
    fn from(err: crate::error::SpecError) -> Self {
        ToolError::Domain(err.to_string())
    }
}

fn param_str(args: &Map<String, Value>, key: &str) -> std::result::Result<String, ToolError> {
    match args.get(key) {
        Some(Value::String(value)) => Ok(value.clone()),
        Some(_) => Err(ToolError::Params(format!(
            "invalid params: {key} must be a string"
        ))),
        None => Err(ToolError::Params(format!(
            "invalid params: missing required parameter {key}"
        ))),
    }
}

fn opt_str(args: &Map<String, Value>, key: &str) -> std::result::Result<Option<String>, ToolError> {
    match args.get(key) {
        None => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(Value::Null) => Err(ToolError::Params(format!(
            "invalid params: {key} must be a string, not null"
        ))),
        Some(_) => Err(ToolError::Params(format!(
            "invalid params: {key} must be a string"
        ))),
    }
}

fn str_array(
    args: &Map<String, Value>,
    key: &str,
) -> std::result::Result<Vec<String>, ToolError> {
    match args.get(key) {
        None => Ok(Vec::new()),
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::String(text) => out.push(text.clone()),
                    _ => {
                        return Err(ToolError::Params(format!(
                            "invalid params: {key} must be an array of strings"
                        )));
                    }
                }
            }
            Ok(out)
        }
        Some(Value::Null) => Err(ToolError::Params(format!(
            "invalid params: {key} must be an array of strings, not null"
        ))),
        Some(_) => Err(ToolError::Params(format!(
            "invalid params: {key} must be an array of strings"
        ))),
    }
}

fn opt_usize(
    args: &Map<String, Value>,
    key: &str,
) -> std::result::Result<Option<usize>, ToolError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => {
            let Some(raw) = number.as_u64() else {
                return Err(ToolError::Params(format!(
                    "invalid params: {key} must be a non-negative integer"
                )));
            };
            usize::try_from(raw).map(Some).map_err(|_| {
                ToolError::Params(format!("invalid params: {key} is out of range"))
            })
        }
        Some(_) => Err(ToolError::Params(format!(
            "invalid params: {key} must be a non-negative integer"
        ))),
    }
}

fn tool_spec_find(
    store: &mut Store,
    args: &Map<String, Value>,
) -> std::result::Result<String, ToolError> {
    Ok(task::find(store, &param_str(args, "query")?)?.rendered)
}

fn tool_spec_put(
    store: &mut Store,
    args: &Map<String, Value>,
) -> std::result::Result<String, ToolError> {
    let text = param_str(args, "text")?;
    let workspace = workspace_of(store);
    Ok(task::render_put(&task::put(store, &workspace, &text)?))
}

fn tool_spec_show(
    store: &mut Store,
    args: &Map<String, Value>,
) -> std::result::Result<String, ToolError> {
    let id = param_str(args, "id")?;
    let workspace = workspace_of(store);
    Ok(task::show_any(store, &workspace, &id)?.rendered)
}

fn tool_spec_context(
    store: &mut Store,
    args: &Map<String, Value>,
) -> std::result::Result<String, ToolError> {
    let paths = str_array(args, "paths")?;
    let spec_id = opt_str(args, "spec_id")?;
    let budget = opt_usize(args, "max_tokens")?.unwrap_or(context::DEFAULT_TOKENS);
    let workspace = workspace_of(store);
    let found = context::context(store, &workspace, spec_id.as_deref(), &paths, budget)?;
    Ok(found.rendered)
}

fn tool_spec_record(
    store: &mut Store,
    args: &Map<String, Value>,
) -> std::result::Result<String, ToolError> {
    let spec_id = param_str(args, "spec_id")?;
    let text = param_str(args, "text")?;
    let why = param_str(args, "why")?;
    let replaces = match opt_str(args, "replaces")? {
        Some(id) => Some(store.resolve_record(&id)?.0),
        None => None,
    };
    match param_str(args, "kind")?.as_str() {
        "decision" => {
            let mut decision = Decision::new(&spec_id, &text, &why);
            decision.alternatives_rejected = str_array(args, "rejected")?;
            decision.kb_refs = str_array(args, "kb_refs")?;
            decision.symbol_refs = str_array(args, "symbol_refs")?;
            match replaces {
                Some(old) => store.supersede_decision(&old, &decision)?,
                None => store.record_decision(&decision)?,
            }
            Ok(task::decision_line(&decision))
        }
        "dead_end" => {
            let mut dead_end = DeadEnd::new(&spec_id, &text, &why, param_str(args, "rule")?);
            dead_end.scope_globs = str_array(args, "files")?;
            match replaces {
                Some(old) => store.supersede_dead_end(&old, &dead_end)?,
                None => store.record_dead_end(&dead_end)?,
            }
            Ok(task::dead_end_line(&dead_end))
        }
        other => Err(ToolError::Params(format!(
            "invalid params: kind must be decision or dead_end, got {other:?}"
        ))),
    }
}

fn tool_spec_why(
    store: &mut Store,
    args: &Map<String, Value>,
) -> std::result::Result<String, ToolError> {
    let query_text = param_str(args, "query")?;
    let spec_id = opt_str(args, "spec_id")?;
    let depth = opt_usize(args, "depth")?.unwrap_or(2);
    if !(1..=3).contains(&depth) {
        return Err(ToolError::Params(format!(
            "invalid params: depth must be between 1 and 3, got {depth}"
        )));
    }
    let limit = opt_usize(args, "limit")?.unwrap_or(10);
    let projection = query::why(store, &query_text, spec_id.as_deref(), depth, limit)?;
    Ok(projection.rendered)
}

fn workspace_of(store: &Store) -> PathBuf {
    store.workspace().unwrap_or(Path::new(".")).to_path_buf()
}

/// Runs only approved contracts. Accepting any command would let an agent run
/// a shell through this server and skip its client's permission prompts.
fn tool_spec_verify(
    store: &mut Store,
    args: &Map<String, Value>,
) -> std::result::Result<String, ToolError> {
    let phase = match opt_str(args, "phase")? {
        Some(phase) => phase
            .parse::<CheckPhase>()
            .map_err(|err| ToolError::Params(format!("invalid params: {err}")))?,
        None => CheckPhase::After,
    };
    let request = VerifyRequest {
        spec_id: param_str(args, "spec_id")?,
        ac_ref: Some(param_str(args, "ac")?),
        phase,
        command: None,
        watched_paths: Vec::new(),
        executor: Some(CheckExecutor::Harness),
        timeout: Duration::from_secs(verify::DEFAULT_TIMEOUT_SECS),
    };
    let spec = store.get_spec(&request.spec_id)?;
    if !is_approved(&spec, &store.list_active_acs(&spec.id)?)? {
        return Err(ToolError::Domain(format!(
            "no person approved the commands of {}, so they only run from a shell: stack-spec verify --spec {} --ac CODE",
            spec.id, spec.id
        )));
    }
    let workspace = workspace_of(store);
    let outcome = verify::verify(store, &workspace, &request)?;
    Ok(verify::render_verify_report(&outcome))
}

fn tool_spec_audit(
    store: &mut Store,
    args: &Map<String, Value>,
) -> std::result::Result<String, ToolError> {
    let spec_id = param_str(args, "spec_id")?;
    let workspace = workspace_of(store);
    let card = verify::audit(store, &spec_id, &workspace, None)?;
    Ok(format!("verdict: {}\n{}", card.verdict.as_str(), card.rendered))
}

fn tool_spec_close(
    store: &mut Store,
    args: &Map<String, Value>,
) -> std::result::Result<String, ToolError> {
    let spec_id = param_str(args, "spec_id")?;
    let summary = param_str(args, "summary")?;
    let workspace = workspace_of(store);
    let result = verify::close(store, &spec_id, &workspace, &summary, None, false)?;
    Ok(verify::render_close_text(&result))
}

fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "spec_find",
            "description": "Call before starting a task: finds its spec by issue key or a few words. Returns a template to fill in when there is none.",
            "inputSchema": {
                "type": "object",
                "properties": { "query": { "type": "string" } },
                "required": ["query"]
            }
        }),
        json!({
            "name": "spec_put",
            "description": "Store a task spec in the format of the spec_find template. To change one, edit the spec_show output and keep its rev. Returns what is still missing.",
            "inputSchema": {
                "type": "object",
                "properties": { "text": { "type": "string" } },
                "required": ["text"]
            }
        }),
        json!({
            "name": "spec_context",
            "description": "What applies to the files you are about to change: the current task, its rules and open criteria, and what earlier work learned. Reports required lines that exceed max_tokens.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "paths": { "type": "array", "items": { "type": "string" } },
                    "spec_id": { "type": "string" },
                    "max_tokens": { "type": "integer", "minimum": 0 }
                }
            }
        }),
        json!({
            "name": "spec_show",
            "description": "Read one item in full: a spec by id, a criterion with its last check as SPEC/CODE, or a record by the id shown next to it.",
            "inputSchema": {
                "type": "object",
                "properties": { "id": { "type": "string" } },
                "required": ["id"]
            }
        }),
        json!({
            "name": "spec_record",
            "description": "Record a decision, or a dead end so nobody repeats it.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "spec_id": { "type": "string" },
                    "kind": { "type": "string", "enum": ["decision", "dead_end"] },
                    "text": { "type": "string", "description": "What was decided or tried" },
                    "why": { "type": "string", "description": "Reason for the decision, or how the attempt failed" },
                    "rule": { "type": "string", "description": "dead_end: what to do instead; required" },
                    "files": { "type": "array", "items": { "type": "string" }, "description": "dead_end: globs it applies to" },
                    "rejected": { "type": "array", "items": { "type": "string" }, "description": "decision: alternatives" },
                    "kb_refs": { "type": "array", "items": { "type": "string" } },
                    "symbol_refs": { "type": "array", "items": { "type": "string" } },
                    "replaces": { "type": "string", "description": "Id of the record this one replaces" }
                },
                "required": ["spec_id", "kind", "text", "why"]
            }
        }),
        json!({
            "name": "spec_why",
            "description": "Explain related records via FTS seeds and bounded graph traversal.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "spec_id": { "type": "string" },
                    "depth": { "type": "integer", "minimum": 1, "maximum": 3 },
                    "limit": { "type": "integer", "minimum": 0 }
                },
                "required": ["query"]
            }
        }),
        json!({
            "name": "spec_verify",
            "description": "Run a criterion's approved command and record the result as evidence. Fails if a person has not approved the spec.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "spec_id": { "type": "string" },
                    "ac": { "type": "string", "description": "Criterion code, such as AC-1" },
                    "phase": {
                        "type": "string",
                        "enum": ["baseline", "after", "review"],
                        "description": "Use baseline before editing and after (the default) once done"
                    }
                },
                "required": ["spec_id", "ac"]
            }
        }),
        json!({
            "name": "spec_audit",
            "description": "Check a spec's evidence and changed files. Returns the verdict and every exception.",
            "inputSchema": {
                "type": "object",
                "properties": { "spec_id": { "type": "string" } },
                "required": ["spec_id"]
            }
        }),
        json!({
            "name": "spec_close",
            "description": "Close a spec. Refused while its audit fails.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "spec_id": { "type": "string" },
                    "summary": { "type": "string" }
                },
                "required": ["spec_id", "summary"]
            }
        }),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn run_session(store: &mut Store, requests: &[&str]) -> Vec<Value> {
        let input: String = requests.iter().map(|line| format!("{line}\n")).collect();
        let mut output = Vec::new();
        serve_io(store, Cursor::new(input.into_bytes()), &mut output).unwrap();
        let text = String::from_utf8(output).unwrap();
        text.lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn call_tool(id: u64, name: &str, arguments: Value) -> String {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        })
        .to_string()
    }

    #[test]
    fn initialize_list_and_all_tools_round_trip() {
        let mut store = Store::open_in_memory().unwrap();
        let init = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {}
        })
        .to_string();
        let initialized = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
            "params": {}
        })
        .to_string();
        let list = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        })
        .to_string();
        let ping = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "ping"
        })
        .to_string();

        let responses = run_session(
            &mut store,
            &[
                &init,
                &initialized,
                &list,
                &ping,
                &call_tool(10, "spec_put", json!({ "text": "@spec spec-mcp chore\ngoal: find things\nin: src/**\nmust: index must be tokenized\nac 1: search returns hits | test: cargo test search" })),
                &call_tool(11, "spec_context", json!({ "paths": ["src/db/x.rs"] })),
                &call_tool(12, "spec_record", json!({ "spec_id": "spec-mcp", "kind": "decision", "text": "Use FTS5", "why": "Bundled and fast", "rejected": ["LIKE queries"], "kb_refs": ["kb://fts"] })),
                &call_tool(13, "spec_record", json!({ "spec_id": "spec-mcp", "kind": "dead_end", "text": "Use LIKE scans", "why": "Slow at scale", "rule": "Need an index", "files": ["src/**"] })),
                &call_tool(14, "spec_show", json!({ "id": "spec-mcp" })),
                &call_tool(15, "spec_why", json!({ "query": "tokenized", "spec_id": "spec-mcp" })),
            ],
        );

        // Notification produced no response: 9 requests with ids, 1 notification.
        assert_eq!(responses.len(), 9);

        let init_result = &responses[0]["result"];
        assert_eq!(init_result["protocolVersion"], "2024-11-05");
        assert_eq!(init_result["capabilities"]["tools"], json!({}));
        assert_eq!(init_result["serverInfo"]["name"], "stack-spec");
        assert_eq!(init_result["serverInfo"]["version"], env!("CARGO_PKG_VERSION"));

        let tools = responses[1]["result"]["tools"].as_array().unwrap();
        let names: Vec<&str> = tools.iter().map(|tool| tool["name"].as_str().unwrap()).collect();
        assert_eq!(
            names,
            vec![
                "spec_find",
                "spec_put",
                "spec_context",
                "spec_show",
                "spec_record",
                "spec_why",
                "spec_verify",
                "spec_audit",
                "spec_close",
            ]
        );
        for tool in tools {
            assert!(tool["inputSchema"]["type"] == "object");
        }
        assert_eq!(responses[2]["result"], json!({}));

        // All six tool calls succeed.
        for (index, response) in responses[3..].iter().enumerate() {
            assert_eq!(response["id"], json!((10 + index as u64)));
            assert_eq!(response["result"]["isError"], false, "response {response}");
            let text = response["result"]["content"][0]["text"].as_str().unwrap();
            assert!(!text.is_empty());
        }
        let text = |index: usize| {
            responses[index]["result"]["content"][0]["text"].as_str().unwrap().to_string()
        };
        assert_eq!(text(3), "@spec spec-mcp [ready] chore rev=1");
        assert!(text(4).contains("must: index must be tokenized"));
        assert!(text(5).contains("Use FTS5"));
        assert!(text(6).contains("Use LIKE scans"));
        assert!(text(7).contains("ac 1: search returns hits") && text(7).contains("Use FTS5"));
        assert!(text(8).contains("@guard"));
    }

    #[test]
    fn handles_parse_invalid_request_unknown_method_and_domain_errors() {
        let mut store = Store::open_in_memory().unwrap();
        let unknown = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "does/not/exist"
        })
        .to_string();
        let wrong_version = json!({
            "jsonrpc": "1.0",
            "id": 3,
            "method": "ping"
        })
        .to_string();
        let missing_params = call_tool(4, "spec_show", json!({}));
        let unknown_tool = call_tool(5, "nope", json!({}));
        let domain_error = call_tool(6, "spec_show", json!({ "id": "missing" }));

        let responses = run_session(
            &mut store,
            &[
                "{not valid json",
                &unknown,
                &wrong_version,
                &missing_params,
                &unknown_tool,
                &domain_error,
            ],
        );
        assert_eq!(responses.len(), 6);
        assert_eq!(responses[0]["id"], Value::Null);
        assert_eq!(responses[0]["error"]["code"], -32700);
        assert_eq!(responses[1]["error"]["code"], -32601);
        assert_eq!(responses[2]["error"]["code"], -32600);
        assert_eq!(responses[3]["error"]["code"], -32602);
        assert_eq!(responses[4]["error"]["code"], -32602);
        assert_eq!(responses[5]["result"]["isError"], true);
        assert!(
            responses[5]["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("not found")
        );
    }

    #[test]
    fn records_validate_their_kind_and_replace_by_short_id() {
        let mut store = Store::open_in_memory().unwrap();
        let record = |fields: Value| {
            let mut args = json!({ "spec_id": "t", "text": "a", "why": "b" });
            args.as_object_mut().unwrap().extend(fields.as_object().unwrap().clone());
            call_tool(1, "spec_record", args)
        };
        let put = call_tool(1, "spec_put", json!({ "text": "@spec t chore\ngoal: g" }));
        let responses = run_session(
            &mut store,
            &[
                &put,
                &record(json!({ "kind": "note" })),
                &record(json!({ "kind": "dead_end" })),
                &record(json!({ "kind": "decision" })),
            ],
        );
        assert_eq!(responses[1]["error"]["code"], -32602);
        assert_eq!(responses[2]["error"]["code"], -32602);
        let line = responses[3]["result"]["content"][0]["text"].as_str().unwrap();
        let id = line.trim_start_matches("dec ").split(':').next().unwrap().to_string();
        run_session(&mut store, &[&record(json!({ "kind": "decision", "replaces": id }))]);
        assert_eq!(store.list_active_decisions("t").unwrap().len(), 1);
        assert_eq!(store.list_all_decisions("t").unwrap().len(), 2);
    }

    #[test]
    fn rejects_invalid_jsonrpc_envelopes_with_32600() {
        let mut store = Store::open_in_memory().unwrap();
        let id_null = json!({"jsonrpc": "2.0", "id": null, "method": "ping"}).to_string();
        let id_float = json!({"jsonrpc": "2.0", "id": 1.5, "method": "ping"}).to_string();
        let id_bool = json!({"jsonrpc": "2.0", "id": true, "method": "ping"}).to_string();
        let id_array = json!({"jsonrpc": "2.0", "id": [1], "method": "ping"}).to_string();
        let missing_method = json!({"jsonrpc": "2.0", "id": 7}).to_string();
        let empty_method = json!({"jsonrpc": "2.0", "id": 8, "method": ""}).to_string();
        let numeric_method = json!({"jsonrpc": "2.0", "id": 9, "method": 42}).to_string();
        let malformed_notification =
            json!({"jsonrpc": "1.0", "method": "notifications/initialized"}).to_string();
        let missing_method_notification = json!({"jsonrpc": "2.0"}).to_string();

        let responses = run_session(
            &mut store,
            &[
                &id_null,
                &id_float,
                &id_bool,
                &id_array,
                &missing_method,
                &empty_method,
                &numeric_method,
                &malformed_notification,
                &missing_method_notification,
            ],
        );
        assert_eq!(responses.len(), 9);
        for response in &responses {
            assert_eq!(response["error"]["code"], -32600, "{response}");
        }
        // Invalid id values produce `id: null` error responses.
        for response in &responses[..4] {
            assert_eq!(response["id"], Value::Null);
        }
        assert_eq!(responses[4]["id"], json!(7));
        assert_eq!(responses[7]["id"], Value::Null);
        assert_eq!(responses[8]["id"], Value::Null);
    }

    #[test]
    fn validates_params_and_spec_why_depth() {
        let mut store = Store::open_in_memory().unwrap();
        let bad_ping = json!({"jsonrpc": "2.0", "id": 1, "method": "ping", "params": []});
        let bad_list = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": "x"});
        let null_ping = json!({"jsonrpc": "2.0", "id": 3, "method": "ping", "params": null});
        let null_args = call_tool(
            4,
            "spec_context",
            json!({"spec_id": null, "paths": null}),
        );
        let null_rec = call_tool(
            5,
            "spec_record",
            json!({"spec_id": "x", "kind": "decision", "text": "t", "why": "r", "kb_refs": null}),
        );
        let depth_zero = call_tool(6, "spec_why", json!({"query": "x", "depth": 0}));
        let depth_four = call_tool(7, "spec_why", json!({"query": "x", "depth": 4}));
        let depth_three = call_tool(8, "spec_why", json!({"query": "x", "depth": 3}));

        let responses = run_session(
            &mut store,
            &[
                &bad_ping.to_string(),
                &bad_list.to_string(),
                &null_ping.to_string(),
                &null_args,
                &null_rec,
                &depth_zero,
                &depth_four,
                &depth_three,
            ],
        );
        assert_eq!(responses.len(), 8);
        for index in [0usize, 1, 3, 4, 5, 6] {
            assert_eq!(responses[index]["error"]["code"], -32602, "{}", responses[index]);
        }
        assert_eq!(responses[2]["result"], json!({}));
        assert_eq!(responses[7]["result"]["isError"], false);
    }
}
