//! Direct MCP `stdio` JSON-RPC 2.0 bridge (`--mcp-stdio`) compatible with Claude Code,
//! Cursor, VS Code, and local LLM hosts.
//!
//! All protocol frames are newline-delimited JSON-RPC 2.0 on `stdin`/`stdout`; diagnostic logs
//! are emitted strictly to `stderr` so `stdout` stays clean.

use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Component, Path};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::diagnostics::redact_secrets;
use crate::ports::{resolve_confined_under, JsonRpcAdapter, SAFE_CHILD_ENV_VARS};
use crate::runtime::{
    AdaptiveRouteOption, AutomatonRuntime, BuildRepairCandidate,
    INHIBITOR_CIRCUIT_BREAKER_THRESHOLD, MAX_ADAPTIVE_ROUTE_OPTIONS, MAX_BUILD_LOOP_ITERATIONS,
};
use crate::team::{BarrierVerdict, EdgePolarity, UnitSpecialization};

const MAX_JSON_DEPTH: usize = 32;
const MAX_MCP_LINE_BYTES: usize = 131_072;
const MCP_RATE_WINDOW: Duration = Duration::from_secs(10);
const MCP_MAX_CALLS_PER_WINDOW: usize = 200;
const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Pure-`std` JSON value AST supporting nested MCP JSON-RPC requests and schemas.
#[derive(Clone, Debug, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    Str(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(arr) => Some(arr.as_slice()),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&[(String, JsonValue)]> {
        match self {
            Self::Object(entries) => Some(entries.as_slice()),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        self.as_object()?
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(Self::as_str)
    }

    pub fn get_usize(&self, key: &str) -> Option<usize> {
        match self.get(key)? {
            Self::Number(n) => n.parse::<usize>().ok(),
            _ => None,
        }
    }

    /// Serializes this JSON value into compact, properly escaped JSON text.
    pub fn to_json_string(&self) -> String {
        let mut out = String::new();
        self.write_json(&mut out);
        out
    }

    fn write_json(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::Number(n) => out.push_str(n),
            Self::Str(s) => {
                out.push('"');
                write_escaped_json_str(s, out);
                out.push('"');
            }
            Self::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_json(out);
                }
                out.push(']');
            }
            Self::Object(entries) => {
                out.push('{');
                for (i, (k, v)) in entries.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push('"');
                    write_escaped_json_str(k, out);
                    out.push_str("\":");
                    v.write_json(out);
                }
                out.push('}');
            }
        }
    }
}

fn write_escaped_json_str(s: &str, out: &mut String) {
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        let trimmed = input.trim_start_matches('\u{feff}');
        Self {
            bytes: trimmed.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeds limit".to_string());
        }
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| "unexpected end of JSON input".to_string())?;
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonValue::Str),
            b't' => self.expect_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.expect_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.expect_literal(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(format!("unexpected JSON byte `0x{:02x}`", other)),
        }
    }

    fn expect_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err("invalid JSON literal".to_string())
        }
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digit_start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == digit_start {
            return Err("invalid JSON number".to_string());
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            let frac_start = self.pos;
            while let Some(b) = self.peek() {
                if b.is_ascii_digit() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.pos == frac_start {
                return Err("invalid JSON fraction".to_string());
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while let Some(b) = self.peek() {
                if b.is_ascii_digit() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.pos == exp_start {
                return Err("invalid JSON exponent".to_string());
            }
        }
        let num_str = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "non-UTF8 JSON number".to_string())?;
        Ok(JsonValue::Number(num_str.to_string()))
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| "truncated \\u escape".to_string())?;
        let s = std::str::from_utf8(slice).map_err(|_| "invalid \\u escape".to_string())?;
        let val = u16::from_str_radix(s, 16).map_err(|_| "invalid hex in \\u".to_string())?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err("expected `\"`".to_string());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self
                    .peek()
                    .ok_or_else(|| "unterminated string escape".to_string())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{08}'),
                    b'f' => out.push('\u{0c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return Err("missing low surrogate in JSON string".to_string());
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("invalid low surrogate in JSON string".to_string());
                            }
                            let cp =
                                0x10000 + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            let ch = char::from_u32(cp)
                                .ok_or_else(|| "invalid Unicode codepoint".to_string())?;
                            out.push(ch);
                        } else {
                            let ch = char::from_u32(code as u32)
                                .ok_or_else(|| "invalid Unicode codepoint".to_string())?;
                            out.push(ch);
                        }
                    }
                    other => return Err(format!("invalid escape `\\{}`", other as char)),
                }
                continue;
            }
            if b < 0x20 {
                return Err("unescaped control character in JSON string".to_string());
            }
            let slice = std::str::from_utf8(&self.bytes[self.pos..])
                .map_err(|_| "invalid UTF-8 in JSON string".to_string())?;
            if let Some(ch) = slice.chars().next() {
                out.push(ch);
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let val = self.parse_value(depth)?;
            items.push(val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err("expected `,` or `]` in JSON array".to_string()),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.pos += 1; // '{'
        let mut entries = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(entries));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("expected `:` after JSON object key".to_string());
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            entries.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(entries));
                }
                _ => return Err("expected `,` or `}` in JSON object".to_string()),
            }
        }
    }
}

/// Parses a complete JSON value from `input`, rejecting trailing non-whitespace tokens.
pub fn parse_json(input: &str) -> Result<JsonValue, String> {
    let mut parser = JsonParser::new(input);
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err("unexpected trailing data after JSON value".to_string());
    }
    Ok(val)
}

/// Sliding-window rate limiter protecting the MCP loop against runaway/infinite client storms.
struct McpRateLimiter {
    window_start: Instant,
    calls_in_window: usize,
}

impl McpRateLimiter {
    fn new() -> Self {
        Self {
            window_start: Instant::now(),
            calls_in_window: 0,
        }
    }

    fn check_and_record(&mut self) -> Result<(), String> {
        let now = Instant::now();
        if now.duration_since(self.window_start) >= MCP_RATE_WINDOW {
            self.window_start = now;
            self.calls_in_window = 0;
        }
        if self.calls_in_window >= MCP_MAX_CALLS_PER_WINDOW {
            return Err(format!(
                "rate limit exceeded ({} calls per {}s window)",
                MCP_MAX_CALLS_PER_WINDOW,
                MCP_RATE_WINDOW.as_secs()
            ));
        }
        self.calls_in_window += 1;
        Ok(())
    }
}

fn jsonrpc_ok(id: &JsonValue, result: JsonValue) -> String {
    JsonValue::Object(vec![
        ("jsonrpc".to_string(), JsonValue::Str("2.0".to_string())),
        ("id".to_string(), id.clone()),
        ("result".to_string(), result),
    ])
    .to_json_string()
}

fn jsonrpc_err(id: Option<&JsonValue>, code: i64, message: &str) -> String {
    JsonValue::Object(vec![
        ("jsonrpc".to_string(), JsonValue::Str("2.0".to_string())),
        ("id".to_string(), id.cloned().unwrap_or(JsonValue::Null)),
        (
            "error".to_string(),
            JsonValue::Object(vec![
                ("code".to_string(), JsonValue::Number(code.to_string())),
                ("message".to_string(), JsonValue::Str(message.to_string())),
            ]),
        ),
    ])
    .to_json_string()
}

fn parse_task_and_route_options<'a>(
    args: &'a JsonValue,
    api_key: Option<&str>,
) -> Result<(&'a str, Vec<AdaptiveRouteOption>), JsonValue> {
    let Some(task) = args.get_str("task") else {
        return Err(mcp_tool_result(
            "ERROR: missing string argument `task`",
            true,
            api_key,
        ));
    };
    let Some(opts_arr) = args.get("options").and_then(JsonValue::as_array) else {
        return Err(mcp_tool_result(
            "ERROR: missing array argument `options`",
            true,
            api_key,
        ));
    };
    let mut options = Vec::with_capacity(opts_arr.len().min(MAX_ADAPTIVE_ROUTE_OPTIONS));
    for opt in opts_arr.iter().take(MAX_ADAPTIVE_ROUTE_OPTIONS) {
        let Some(binary) = opt.get_str("binary") else {
            return Err(mcp_tool_result(
                "ERROR: option missing `binary`",
                true,
                api_key,
            ));
        };
        let mut opt_args = Vec::new();
        if let Some(arr) = opt.get("args").and_then(JsonValue::as_array) {
            for item in arr {
                match item.as_str() {
                    Some(s) => opt_args.push(s.to_string()),
                    None => {
                        return Err(mcp_tool_result(
                            "ERROR: option `args` entries must be strings",
                            true,
                            api_key,
                        ));
                    }
                }
            }
        }
        let label = opt.get_str("label").map(ToString::to_string);
        options.push(AdaptiveRouteOption {
            binary: binary.to_string(),
            args: opt_args,
            label,
        });
    }
    Ok((task, options))
}

fn mcp_tool_result(text: &str, is_error: bool, api_key: Option<&str>) -> JsonValue {
    let redacted = redact_secrets(text, api_key);
    JsonValue::Object(vec![
        (
            "content".to_string(),
            JsonValue::Array(vec![JsonValue::Object(vec![
                ("type".to_string(), JsonValue::Str("text".to_string())),
                ("text".to_string(), JsonValue::Str(redacted)),
            ])]),
        ),
        ("isError".to_string(), JsonValue::Bool(is_error)),
    ])
}

fn schema_prop(ty: &str, desc: &str) -> JsonValue {
    JsonValue::Object(vec![
        ("type".to_string(), JsonValue::Str(ty.to_string())),
        ("description".to_string(), JsonValue::Str(desc.to_string())),
    ])
}

fn build_tools_list_payload() -> JsonValue {
    let tool = |name: &str, desc: &str, props: Vec<(&str, JsonValue)>, req: Vec<&str>| {
        let prop_entries = props.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
        let req_items = req
            .into_iter()
            .map(|s| JsonValue::Str(s.to_string()))
            .collect();
        JsonValue::Object(vec![
            ("name".to_string(), JsonValue::Str(name.to_string())),
            ("description".to_string(), JsonValue::Str(desc.to_string())),
            (
                "inputSchema".to_string(),
                JsonValue::Object(vec![
                    ("type".to_string(), JsonValue::Str("object".to_string())),
                    ("properties".to_string(), JsonValue::Object(prop_entries)),
                    ("required".to_string(), JsonValue::Array(req_items)),
                ]),
            ),
        ])
    };

    let string_array_prop = |desc: &str| {
        JsonValue::Object(vec![
            ("type".to_string(), JsonValue::Str("array".to_string())),
            ("description".to_string(), JsonValue::Str(desc.to_string())),
            (
                "items".to_string(),
                JsonValue::Object(vec![(
                    "type".to_string(),
                    JsonValue::Str("string".to_string()),
                )]),
            ),
        ])
    };

    let step_schema = JsonValue::Object(vec![
        ("type".to_string(), JsonValue::Str("object".to_string())),
        (
            "properties".to_string(),
            JsonValue::Object(vec![
                (
                    "path".to_string(),
                    schema_prop("string", "Relative target file path inside workspace"),
                ),
                (
                    "content".to_string(),
                    schema_prop("string", "UTF-8 file contents to write"),
                ),
                (
                    "binary".to_string(),
                    schema_prop("string", "Allowlisted binary name (from --allow-bin)"),
                ),
                ("args".to_string(), string_array_prop("Command arguments")),
            ]),
        ),
        (
            "required".to_string(),
            JsonValue::Array(vec![
                JsonValue::Str("path".to_string()),
                JsonValue::Str("content".to_string()),
                JsonValue::Str("binary".to_string()),
            ]),
        ),
    ]);

    let route_option_schema = JsonValue::Object(vec![
        ("type".to_string(), JsonValue::Str("object".to_string())),
        (
            "properties".to_string(),
            JsonValue::Object(vec![
                (
                    "binary".to_string(),
                    schema_prop("string", "Allowlisted binary name (from --allow-bin)"),
                ),
                ("args".to_string(), string_array_prop("Command arguments")),
                (
                    "label".to_string(),
                    schema_prop("string", "Optional human-readable strategy label"),
                ),
            ]),
        ),
        (
            "required".to_string(),
            JsonValue::Array(vec![JsonValue::Str("binary".to_string())]),
        ),
    ]);

    let tools = vec![
        tool(
            "workspace_write_file",
            "Write UTF-8 text to a relative file inside the confined workspace/sandbox, guarded by TwoLayerBarrier and symlink confinement.",
            vec![
                ("path", schema_prop("string", "Relative file path inside workspace")),
                ("content", schema_prop("string", "UTF-8 text content to write")),
            ],
            vec!["path", "content"],
        ),
        tool(
            "workspace_read_file",
            "Read a relative file inside the confined workspace/sandbox with automatic DLP secret redaction.",
            vec![("path", schema_prop("string", "Relative file path inside workspace"))],
            vec!["path"],
        ),
        tool(
            "workspace_run_command",
            "Execute an allowlisted binary inside the confined workspace with isolated environment (.env_clear), 3-strike Inhibitor anti-loop circuit breaker, and FreeEnergyLoop telemetry.",
            vec![
                ("binary", schema_prop("string", "Allowlisted binary name (e.g. cargo, python, git)")),
                ("args", string_array_prop("Validated arguments passed to binary")),
            ],
            vec!["binary"],
        ),
        tool(
            "workspace_adaptive_route",
            "Score and execute candidate command strategies using ProbabilityNet + NfsmNetwork state, automatically falling back on failure/timeout and reinforcing the winning route via FreeEnergyLoop.",
            vec![
                ("task", schema_prop("string", "Task description used to route to a 7-cell team and feature bucket")),
                (
                    "options",
                    JsonValue::Object(vec![
                        ("type".to_string(), JsonValue::Str("array".to_string())),
                        (
                            "description".to_string(),
                            JsonValue::Str("Candidate command strategies to rank and try".to_string()),
                        ),
                        ("items".to_string(), route_option_schema.clone()),
                    ]),
                ),
            ],
            vec!["task", "options"],
        ),
        tool(
            "workspace_recommend_strategy",
            "Return the highest-confidence, lowest-cost, fastest proven command/build/test strategy for a task and flag known-failing pathways before execution to avoid trial-and-error token burn.",
            vec![
                ("task", schema_prop("string", "Task description to evaluate against persisted colony telemetry")),
                (
                    "options",
                    JsonValue::Object(vec![
                        ("type".to_string(), JsonValue::Str("array".to_string())),
                        (
                            "description".to_string(),
                            JsonValue::Str("Candidate command strategies to score and rank without executing".to_string()),
                        ),
                        ("items".to_string(), route_option_schema),
                    ]),
                ),
            ],
            vec!["task", "options"],
        ),
        tool(
            "workspace_inject_skills",
            "Selectively scan, score, and inject only the most relevant workspace skills/rules for a task using 100-colony Free Energy learning and DLP secret redaction, pruning irrelevant skills to save context tokens.",
            vec![
                ("task", schema_prop("string", "Task description used to score and select relevant workspace skills")),
                ("skills_dir", schema_prop("string", "Optional relative directory containing skill/rule markdown files")),
                ("max_skills", schema_prop("integer", "Maximum number of top-ranked skills to inject (default 2, range 1..=8)")),
            ],
            vec!["task"],
        ),
        tool(
            "workspace_build_repair_loop",
            "Execute a bounded multi-step write -> build/test -> FreeEnergyLoop feedback repair loop with ProbabilityNet + NfsmNetwork smart candidate ordering.",
            vec![
                (
                    "steps",
                    JsonValue::Object(vec![
                        ("type".to_string(), JsonValue::Str("array".to_string())),
                        (
                            "description".to_string(),
                            JsonValue::Str("Ordered candidate repair steps".to_string()),
                        ),
                        ("items".to_string(), step_schema),
                    ]),
                ),
                (
                    "max_iterations",
                    schema_prop("integer", "Maximum bounded iterations (1..=16)"),
                ),
            ],
            vec!["steps"],
        ),
        tool(
            "kernel_status",
            "Return current Living Automaton Kernel status, active shard counts, free energy, and SHA-256 audit head.",
            vec![],
            vec![],
        ),
        tool(
            "kernel_audit_verify",
            "Verify the append-only FIPS 180-4 SHA-256 audit.log hash chain.",
            vec![],
            vec![],
        ),
    ];

    JsonValue::Object(vec![("tools".to_string(), JsonValue::Array(tools))])
}

/// Stateful MCP `stdio` JSON-RPC 2.0 request handler backed by `AutomatonRuntime`.
pub struct McpStdioHandler {
    rate_limiter: McpRateLimiter,
}

impl Default for McpStdioHandler {
    fn default() -> Self {
        Self::new()
    }
}

impl McpStdioHandler {
    pub fn new() -> Self {
        Self {
            rate_limiter: McpRateLimiter::new(),
        }
    }

    /// Processes a single newline-delimited JSON-RPC 2.0 message.
    /// Returns `Ok(Some(json_line))` for requests with an `id`, `Ok(None)` for notifications,
    /// or `Ok(Some(jsonrpc_error))` on protocol errors.
    pub fn handle_line(
        &mut self,
        runtime: &mut AutomatonRuntime,
        raw_line: &str,
    ) -> Option<String> {
        let trimmed = raw_line.trim_start_matches('\u{feff}').trim();
        if trimmed.is_empty() {
            return None;
        }

        let msg = match parse_json(trimmed) {
            Ok(v) => v,
            Err(e) => return Some(jsonrpc_err(None, -32700, &format!("Parse error: {}", e))),
        };

        let id_opt = msg.get("id");
        let method = match msg.get_str("method") {
            Some(m) => m,
            None => {
                return id_opt
                    .map(|id| jsonrpc_err(Some(id), -32600, "Invalid Request: missing method"));
            }
        };

        // Notifications have no `id` and must NOT produce any `stdout` frame
        let id = match id_opt {
            Some(id_val) => id_val,
            None => {
                if method == "notifications/initialized" {
                    eprintln!("[LAK MCP] client initialized notification received");
                }
                return None;
            }
        };

        if let Err(rate_err) = self.rate_limiter.check_and_record() {
            return Some(jsonrpc_err(Some(id), -32029, &rate_err));
        }

        match method {
            "initialize" => {
                let res = JsonValue::Object(vec![
                    (
                        "protocolVersion".to_string(),
                        JsonValue::Str(MCP_PROTOCOL_VERSION.to_string()),
                    ),
                    (
                        "capabilities".to_string(),
                        JsonValue::Object(vec![("tools".to_string(), JsonValue::Object(vec![]))]),
                    ),
                    (
                        "serverInfo".to_string(),
                        JsonValue::Object(vec![
                            (
                                "name".to_string(),
                                JsonValue::Str("living_automaton_kernel".to_string()),
                            ),
                            (
                                "version".to_string(),
                                JsonValue::Str(SERVER_VERSION.to_string()),
                            ),
                        ]),
                    ),
                ]);
                Some(jsonrpc_ok(id, res))
            }
            "ping" => Some(jsonrpc_ok(id, JsonValue::Object(vec![]))),
            "tools/list" => Some(jsonrpc_ok(id, build_tools_list_payload())),
            "tools/call" => {
                let params = match msg.get("params") {
                    Some(p) => p,
                    None => {
                        return Some(jsonrpc_err(
                            Some(id),
                            -32602,
                            "Invalid params: missing params",
                        ));
                    }
                };
                let tool_name = match params.get_str("name") {
                    Some(n) => n,
                    None => {
                        return Some(jsonrpc_err(
                            Some(id),
                            -32602,
                            "Invalid params: missing tool name",
                        ));
                    }
                };
                let empty_args = JsonValue::Object(vec![]);
                let args = params.get("arguments").unwrap_or(&empty_args);
                let tool_res = self.dispatch_tool(runtime, tool_name, args);
                Some(jsonrpc_ok(id, tool_res))
            }
            other => Some(jsonrpc_err(
                Some(id),
                -32601,
                &format!("Method not found: {}", other),
            )),
        }
    }

    fn dispatch_tool(
        &self,
        runtime: &mut AutomatonRuntime,
        tool_name: &str,
        args: &JsonValue,
    ) -> JsonValue {
        let key_opt = runtime.api_key.clone();
        match tool_name {
            "workspace_write_file" => {
                let Some(path) = args.get_str("path") else {
                    return mcp_tool_result(
                        "ERROR: missing string argument `path`",
                        true,
                        key_opt.as_deref(),
                    );
                };
                let Some(content) = args.get_str("content") else {
                    return mcp_tool_result(
                        "ERROR: missing string argument `content`",
                        true,
                        key_opt.as_deref(),
                    );
                };
                match runtime.write_workspace_file(path, content.as_bytes()) {
                    Ok(written) => mcp_tool_result(
                        &format!(
                            "WRITE_OK path={} bytes={}",
                            written.display(),
                            content.len()
                        ),
                        false,
                        key_opt.as_deref(),
                    ),
                    Err(e) => mcp_tool_result(&format!("ERROR: {}", e), true, key_opt.as_deref()),
                }
            }
            "workspace_read_file" => {
                let Some(path) = args.get_str("path") else {
                    return mcp_tool_result(
                        "ERROR: missing string argument `path`",
                        true,
                        key_opt.as_deref(),
                    );
                };
                match runtime.read_workspace_file_redacted(path) {
                    Ok(text) => mcp_tool_result(&text, false, key_opt.as_deref()),
                    Err(e) => mcp_tool_result(&format!("ERROR: {}", e), true, key_opt.as_deref()),
                }
            }
            "workspace_run_command" => {
                let Some(binary) = args.get_str("binary") else {
                    return mcp_tool_result(
                        "ERROR: missing string argument `binary`",
                        true,
                        key_opt.as_deref(),
                    );
                };
                let cmd_args: Vec<&str> = match args.get("args") {
                    Some(arr_val) => match arr_val.as_array() {
                        Some(items) => {
                            let mut out = Vec::with_capacity(items.len());
                            for item in items {
                                match item.as_str() {
                                    Some(s) => out.push(s),
                                    None => {
                                        return mcp_tool_result(
                                            "ERROR: `args` elements must be strings",
                                            true,
                                            key_opt.as_deref(),
                                        );
                                    }
                                }
                            }
                            out
                        }
                        None => {
                            return mcp_tool_result(
                                "ERROR: `args` must be an array of strings",
                                true,
                                key_opt.as_deref(),
                            );
                        }
                    },
                    None => Vec::new(),
                };
                match runtime.run_workspace_command(binary, &cmd_args) {
                    Ok((out, team_idx, pathway, w_before, w_after, fe)) => mcp_tool_result(
                        &format!(
                            "CMD_OK team={} pathway={} weight_before={:.4} weight_after={:.4} free_energy={:.4} {}",
                            team_idx, pathway, w_before, w_after, fe, out.formatted
                        ),
                        out.exit_code != Some(0),
                        key_opt.as_deref(),
                    ),
                    Err(e) => mcp_tool_result(&format!("ERROR: {}", e), true, key_opt.as_deref()),
                }
            }
            "workspace_adaptive_route" => {
                let (task, options) = match parse_task_and_route_options(args, key_opt.as_deref()) {
                    Ok(parsed) => parsed,
                    Err(err_val) => return err_val,
                };

                match runtime.run_adaptive_route(task, &options) {
                    Ok(report) => {
                        let summary = format!(
                            "ADAPTIVE_ROUTE converged={} team={} bucket={} winner_idx={:?} winner_label={:?} winner_pathway={:?} attempts={}",
                            report.converged,
                            report.routed_team,
                            report.feature_bucket,
                            report.winning_option_index,
                            report.winning_label,
                            report.winning_pathway,
                            report.attempts.len()
                        );
                        let details: Vec<String> = report
                            .attempts
                            .iter()
                            .map(|a| {
                                format!(
                                    "attempt={} opt_idx={} label=\"{}\" pathway={} score={:.4} w={:.4}->{:.4} fe={:.4} ok={} {}",
                                    a.attempt_index,
                                    a.option_index,
                                    JsonRpcAdapter::escape_json(&a.label),
                                    a.pathway,
                                    a.score_before,
                                    a.weight_before,
                                    a.weight_after,
                                    a.free_energy,
                                    a.succeeded,
                                    a.output_summary
                                )
                            })
                            .collect();
                        let combined = format!("{}\n{}", summary, details.join("\n"));
                        mcp_tool_result(&combined, !report.converged, key_opt.as_deref())
                    }
                    Err(e) => mcp_tool_result(&format!("ERROR: {}", e), true, key_opt.as_deref()),
                }
            }
            "workspace_recommend_strategy" => {
                let (task, options) = match parse_task_and_route_options(args, key_opt.as_deref()) {
                    Ok(parsed) => parsed,
                    Err(err_val) => return err_val,
                };

                match runtime.recommend_strategy(task, &options) {
                    Ok(report) => {
                        let summary = format!(
                            "STRATEGY_RECOMMENDATION team={} bucket={} recommended_idx={} recommended_label=\"{}\" recommended_pathway={} cmd=\"{}\" est_tokens_saved={}",
                            report.routed_team,
                            report.feature_bucket,
                            report.recommended_option_index,
                            JsonRpcAdapter::escape_json(&report.recommended_label),
                            report.recommended_pathway,
                            JsonRpcAdapter::escape_json(&report.recommended_command),
                            report.estimated_tokens_saved
                        );
                        let details: Vec<String> = report
                            .candidates
                            .iter()
                            .map(|c| {
                                format!(
                                    "opt_idx={} label=\"{}\" pathway={} status={} flagged_failing={} score={:.4} w={:.4} success_rate={:.2} runs={} avg_ms={} streak={}",
                                    c.option_index,
                                    JsonRpcAdapter::escape_json(&c.label),
                                    c.pathway,
                                    c.status_tag,
                                    c.flagged_failing,
                                    c.score,
                                    c.weight,
                                    c.success_rate,
                                    c.total_runs,
                                    c.avg_latency_ms,
                                    c.failure_streak
                                )
                            })
                            .collect();
                        let combined = format!("{}\n{}", summary, details.join("\n"));
                        mcp_tool_result(&combined, false, key_opt.as_deref())
                    }
                    Err(e) => mcp_tool_result(&format!("ERROR: {}", e), true, key_opt.as_deref()),
                }
            }
            "workspace_inject_skills" => {
                let Some(task) = args.get_str("task") else {
                    return mcp_tool_result(
                        "ERROR: missing string argument `task`",
                        true,
                        key_opt.as_deref(),
                    );
                };
                let skills_dir = args.get_str("skills_dir");
                let max_skills = args.get_usize("max_skills").unwrap_or(2);
                match runtime.inject_workspace_skills(task, skills_dir, max_skills) {
                    Ok(report) => {
                        let summary = format!(
                            "SKILL_INJECTION_OK team={} bucket={} selected={}/{} pruned={} context_tokens_saved={} dlp_redacted={}",
                            report.routed_team,
                            report.feature_bucket,
                            report.skills_selected,
                            report.total_skills_scanned,
                            report.skills_pruned,
                            report.context_tokens_saved,
                            report.dlp_redacted
                        );
                        let rankings: Vec<String> = report
                            .candidates
                            .iter()
                            .map(|c| {
                                format!(
                                    "selected={} path={} score={:.4} w={:.4} hits={} bytes={}",
                                    c.selected,
                                    c.rel_path,
                                    c.score,
                                    c.probability_weight,
                                    c.keyword_hits,
                                    c.bytes
                                )
                            })
                            .collect();
                        let mut combined = format!("{}\n{}", summary, rankings.join("\n"));
                        if !report.injected_content.is_empty() {
                            combined.push_str("\n\n");
                            combined.push_str(&report.injected_content);
                        }
                        mcp_tool_result(&combined, false, key_opt.as_deref())
                    }
                    Err(e) => mcp_tool_result(&format!("ERROR: {}", e), true, key_opt.as_deref()),
                }
            }
            "workspace_build_repair_loop" => {
                let Some(steps_arr) = args.get("steps").and_then(JsonValue::as_array) else {
                    return mcp_tool_result(
                        "ERROR: missing array argument `steps`",
                        true,
                        key_opt.as_deref(),
                    );
                };
                let max_iter = args
                    .get_usize("max_iterations")
                    .unwrap_or(MAX_BUILD_LOOP_ITERATIONS);
                let mut candidates =
                    Vec::with_capacity(steps_arr.len().min(MAX_BUILD_LOOP_ITERATIONS));
                for step in steps_arr.iter().take(MAX_BUILD_LOOP_ITERATIONS) {
                    let Some(path) = step.get_str("path") else {
                        return mcp_tool_result(
                            "ERROR: step missing `path`",
                            true,
                            key_opt.as_deref(),
                        );
                    };
                    let Some(content) = step.get_str("content") else {
                        return mcp_tool_result(
                            "ERROR: step missing `content`",
                            true,
                            key_opt.as_deref(),
                        );
                    };
                    let Some(binary) = step.get_str("binary") else {
                        return mcp_tool_result(
                            "ERROR: step missing `binary`",
                            true,
                            key_opt.as_deref(),
                        );
                    };
                    let mut step_args = Vec::new();
                    if let Some(arr) = step.get("args").and_then(JsonValue::as_array) {
                        for item in arr {
                            match item.as_str() {
                                Some(s) => step_args.push(s.to_string()),
                                None => {
                                    return mcp_tool_result(
                                        "ERROR: step `args` entries must be strings",
                                        true,
                                        key_opt.as_deref(),
                                    );
                                }
                            }
                        }
                    }
                    candidates.push(BuildRepairCandidate {
                        rel_path: path.to_string(),
                        file_contents: content.as_bytes().to_vec(),
                        binary: binary.to_string(),
                        args: step_args,
                    });
                }

                match runtime.run_build_repair_loop(&candidates, max_iter) {
                    Ok(report) => {
                        let summary = format!(
                            "BUILD_LOOP converged={} iterations={} max_iterations={} final_exit_code={:?}",
                            report.converged,
                            report.iterations_run,
                            report.max_iterations,
                            report.final_exit_code
                        );
                        let details: Vec<String> = report
                            .steps
                            .iter()
                            .map(|s| {
                                format!(
                                    "iter={} path={} cmd=\"{}\" exit={:?} w={:.4}->{:.4} fe={:.4} stdout=\"{}\" stderr=\"{}\"",
                                    s.iteration,
                                    s.rel_path,
                                    JsonRpcAdapter::escape_json(&s.command),
                                    s.exit_code,
                                    s.weight_before,
                                    s.weight_after,
                                    s.free_energy,
                                    s.stdout,
                                    s.stderr
                                )
                            })
                            .collect();
                        let combined = format!("{}\n{}", summary, details.join("\n"));
                        mcp_tool_result(&combined, !report.converged, key_opt.as_deref())
                    }
                    Err(e) => mcp_tool_result(&format!("ERROR: {}", e), true, key_opt.as_deref()),
                }
            }
            "kernel_status" => {
                let ws = runtime
                    .workspace_root
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "sandbox_default".to_string());
                mcp_tool_result(
                    &format!("{} workspace={}", runtime.format_status_line(), ws),
                    false,
                    key_opt.as_deref(),
                )
            }
            "kernel_audit_verify" => match runtime.audit_log.verify_chain() {
                Ok((entries, head)) => mcp_tool_result(
                    &format!("AUDIT_VERIFIED_OK entries={} head_hash={}", entries, head),
                    false,
                    key_opt.as_deref(),
                ),
                Err(e) => mcp_tool_result(
                    &format!("AUDIT_TAMPER_DETECTED: {}", e),
                    true,
                    key_opt.as_deref(),
                ),
            },
            unknown => mcp_tool_result(
                &format!("ERROR: unknown MCP tool `{}`", unknown),
                true,
                key_opt.as_deref(),
            ),
        }
    }
}

fn drain_until_newline<R: BufRead>(reader: &mut R) {
    loop {
        match reader.fill_buf() {
            Ok([]) | Err(_) => break,
            Ok(chunk) => {
                if let Some(nl_pos) = chunk.iter().position(|&b| b == b'\n') {
                    reader.consume(nl_pos + 1);
                    break;
                }
                let len = chunk.len();
                reader.consume(len);
            }
        }
    }
}

/// Runs the newline-delimited MCP `stdio` bridge (`--mcp-stdio`), reading from `reader` and
/// writing strictly clean JSON-RPC 2.0 lines to `writer`. Diagnostics go to `stderr` only.
pub fn run_mcp_stdio_io<R: BufRead, W: Write>(
    runtime: &mut AutomatonRuntime,
    mut reader: R,
    writer: W,
) -> Result<(), String> {
    if runtime.workspace_root.is_none() {
        let fallback_ws = runtime.tools.fs_adapter.root().to_path_buf();
        runtime.set_workspace(&fallback_ws)?;
    }

    let mut out = BufWriter::new(writer);
    let mut handler = McpStdioHandler::new();

    loop {
        let line = match AutomatonRuntime::read_bounded_line(&mut reader, MAX_MCP_LINE_BYTES) {
            Ok(l) if l.is_empty() => break,
            Ok(l) => l,
            Err(e) => {
                if e.kind() == std::io::ErrorKind::InvalidData {
                    drain_until_newline(&mut reader);
                }
                eprintln!("[LAK MCP] input frame rejected: {}", e);
                let err_resp = jsonrpc_err(None, -32700, &format!("Frame error: {}", e));
                writeln!(out, "{}", err_resp).map_err(|w| format!("stdout write error: {}", w))?;
                out.flush()
                    .map_err(|w| format!("stdout flush error: {}", w))?;
                continue;
            }
        };

        if let Some(resp_line) = handler.handle_line(runtime, &line) {
            writeln!(out, "{}", resp_line).map_err(|e| format!("stdout write error: {}", e))?;
            out.flush()
                .map_err(|e| format!("stdout flush error: {}", e))?;
        }
    }

    let _ = runtime.checkpoint_snapshot("mcp_stdio_eof");
    Ok(())
}

/// Entrypoint for `--mcp-stdio` binding `stdin`/`stdout` with `stderr` diagnostics.
pub fn run_mcp_stdio(runtime: &mut AutomatonRuntime) -> Result<(), String> {
    eprintln!(
        "[LAK MCP] starting stdio bridge version={} workspace={:?}",
        SERVER_VERSION, runtime.workspace_root
    );
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    run_mcp_stdio_io(runtime, stdin.lock(), stdout.lock())
}

fn validate_json_args_with_barrier(
    val: &JsonValue,
    runtime: &mut AutomatonRuntime,
    active_nodes: usize,
) -> Result<(), String> {
    match val {
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) => Ok(()),
        JsonValue::Str(s) => {
            if s.contains('\0') {
                return Err(
                    "Layer 1 Law Violation: NUL byte smuggling in MCP tool argument".to_string(),
                );
            }
            for comp in Path::new(s).components() {
                if matches!(comp, Component::ParentDir) {
                    return Err(
                        "Layer 1 Law Violation: path traversal (`..`) in MCP tool argument"
                            .to_string(),
                    );
                }
            }
            match runtime
                .team
                .barrier
                .evaluate("mcp_proxy_call", s, active_nodes, false)
            {
                BarrierVerdict::Allowed => {}
                BarrierVerdict::BlockedByLayer1Immutable(reason) => {
                    return Err(reason.to_string());
                }
                BarrierVerdict::BlockedByLayer2Policy(pat) => {
                    return Err(format!("Blocked by Layer 2 policy: {}", pat));
                }
            }
            if let Some(ws_root) = &runtime.workspace_root {
                let p = Path::new(s);
                let is_url = s.starts_with("http://") || s.starts_with("https://");
                let has_sep = s.contains('/') || s.contains('\\');
                if !is_url && (has_sep || std::fs::symlink_metadata(ws_root.join(p)).is_ok()) {
                    resolve_confined_under(ws_root, p, "McpProxy", "confined workspace")?;
                }
            }
            Ok(())
        }
        JsonValue::Array(items) => {
            for item in items {
                validate_json_args_with_barrier(item, runtime, active_nodes)?;
            }
            Ok(())
        }
        JsonValue::Object(entries) => {
            for (_, v) in entries {
                validate_json_args_with_barrier(v, runtime, active_nodes)?;
            }
            Ok(())
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProxyErrorClass {
    Forbidden,
    Retryable,
    NotFound,
    Conflict,
    Internal,
}

impl ProxyErrorClass {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Forbidden => "forbidden",
            Self::Retryable => "retryable",
            Self::NotFound => "not_found",
            Self::Conflict => "conflict",
            Self::Internal => "internal",
        }
    }

    const fn is_hard_stop(self) -> bool {
        matches!(self, Self::Forbidden)
    }
}

fn classify_proxy_error_text(text: &str) -> Option<ProxyErrorClass> {
    let lower = text.to_ascii_lowercase();
    let forbidden_markers = [
        "401 unauthorized",
        "http 401",
        "http/1.1 401",
        "status 401",
        "status: 401",
        "\"status\":401",
        "\"status\": 401",
        "\"code\":401",
        "\"code\": 401",
        "403 forbidden",
        "http 403",
        "http/1.1 403",
        "status 403",
        "status: 403",
        "\"status\":403",
        "\"status\": 403",
        "\"code\":403",
        "\"code\": 403",
        "token expired",
        "expired token",
        "authentication failed",
        "auth failed",
        "invalid credentials",
        "www-authenticate",
        "missing auth",
        "expired auth",
        "invalid api key",
        "permission denied",
        "access denied",
        "layer 1 law violation",
        "blocked by layer 1",
        "blocked by layer 2",
        "proxy_blocked",
    ];
    if forbidden_markers.iter().any(|m| lower.contains(m)) {
        return Some(ProxyErrorClass::Forbidden);
    }

    let retryable_markers = [
        "429 too many requests",
        "too many requests",
        "rate limit",
        "ratelimit",
        "503 service unavailable",
        "502 bad gateway",
        "504 gateway timeout",
        "timed out",
        "timeout",
        "econnreset",
        "etimedout",
        "temporarily unavailable",
    ];
    if retryable_markers.iter().any(|m| lower.contains(m)) {
        return Some(ProxyErrorClass::Retryable);
    }

    let not_found_markers = [
        "404 not found",
        "no such file",
        "enoent",
        "does not exist",
        "not found",
    ];
    if not_found_markers.iter().any(|m| lower.contains(m)) {
        return Some(ProxyErrorClass::NotFound);
    }

    let conflict_markers = [
        "409 conflict",
        "already exists",
        "merge conflict",
        "resource conflict",
    ];
    if conflict_markers.iter().any(|m| lower.contains(m)) {
        return Some(ProxyErrorClass::Conflict);
    }

    let trimmed = text.trim_start();
    if trimmed.starts_with("ERROR:")
        || lower.contains("\nerror:")
        || lower.contains("500 internal server error")
        || lower.contains("internal server error")
        || lower.contains("traceback (most recent call last)")
        || lower.contains("panicked at")
    {
        return Some(ProxyErrorClass::Internal);
    }

    None
}

fn extract_disguised_json_error_message(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if !trimmed.starts_with('{') {
        return None;
    }
    let parsed = parse_json(trimmed).ok()?;
    let err_val = parsed.get("error")?;
    match err_val {
        JsonValue::Null | JsonValue::Bool(false) => None,
        JsonValue::Str(s) => Some(s.clone()),
        JsonValue::Object(_) => err_val
            .get_str("message")
            .map(ToString::to_string)
            .or_else(|| Some(err_val.to_json_string())),
        other => Some(other.to_json_string()),
    }
}

fn normalize_proxied_tool_response(
    id: &JsonValue,
    redacted_resp: &str,
) -> (String, bool, Option<ProxyErrorClass>) {
    let Ok(resp_val) = parse_json(redacted_resp) else {
        return (redacted_resp.to_string(), false, None);
    };
    if let Some(err_val) = resp_val.get("error") {
        let msg = err_val
            .get_str("message")
            .map(ToString::to_string)
            .unwrap_or_else(|| err_val.to_json_string());
        let cls = classify_proxy_error_text(&msg).unwrap_or(ProxyErrorClass::Internal);
        return (redacted_resp.to_string(), false, Some(cls));
    }

    let Some(result_val) = resp_val.get("result") else {
        return (redacted_resp.to_string(), false, None);
    };

    let already_is_error = result_val.get("isError") == Some(&JsonValue::Bool(true));

    let mut collected_text = String::new();
    if let Some(content_arr) = result_val.get("content").and_then(JsonValue::as_array) {
        for item in content_arr {
            if let Some(txt) = item.get_str("text") {
                if !collected_text.is_empty() {
                    collected_text.push('\n');
                }
                collected_text.push_str(txt);
            }
        }
    }
    if collected_text.is_empty() {
        collected_text = result_val.to_json_string();
    }

    if already_is_error {
        let cls = classify_proxy_error_text(&collected_text).unwrap_or(ProxyErrorClass::Internal);
        return (redacted_resp.to_string(), false, Some(cls));
    }

    let direct_json_err = result_val.get("error").and_then(|ev| match ev {
        JsonValue::Null | JsonValue::Bool(false) => None,
        JsonValue::Str(s) => Some(s.clone()),
        JsonValue::Object(_) => ev
            .get_str("message")
            .map(ToString::to_string)
            .or_else(|| Some(ev.to_json_string())),
        other => Some(other.to_json_string()),
    });

    let embedded_json_err = extract_disguised_json_error_message(&collected_text);
    let disguised_msg = direct_json_err
        .or(embedded_json_err)
        .or_else(|| classify_proxy_error_text(&collected_text).map(|_| collected_text.clone()));

    let Some(msg) = disguised_msg else {
        return (redacted_resp.to_string(), false, None);
    };

    let err_class = classify_proxy_error_text(&msg).unwrap_or(ProxyErrorClass::Internal);
    let hard_stop = err_class.is_hard_stop();
    let display_msg = if hard_stop {
        format!(
            "HARD_STOP ({} — do not retry or attempt workarounds): {}",
            err_class.as_str(),
            msg
        )
    } else {
        msg.clone()
    };

    let envelope = JsonValue::Object(vec![
        (
            "error_class".to_string(),
            JsonValue::Str(err_class.as_str().to_string()),
        ),
        ("hard_stop".to_string(), JsonValue::Bool(hard_stop)),
        ("message".to_string(), JsonValue::Str(display_msg)),
    ]);
    let envelope_text = envelope.to_json_string();
    let normalized_result = JsonValue::Object(vec![
        (
            "content".to_string(),
            JsonValue::Array(vec![JsonValue::Object(vec![
                ("type".to_string(), JsonValue::Str("text".to_string())),
                ("text".to_string(), JsonValue::Str(envelope_text)),
            ])]),
        ),
        ("structuredContent".to_string(), envelope),
        ("isError".to_string(), JsonValue::Bool(true)),
    ]);

    (jsonrpc_ok(id, normalized_result), true, Some(err_class))
}

fn is_proxied_response_error(resp_val: &JsonValue) -> bool {
    resp_val.get("error").is_some()
        || resp_val.get("result").and_then(|r| r.get("isError")) == Some(&JsonValue::Bool(true))
}

/// Stateful Universal MCP Firewall Proxy session intercepting `IDE <-> Target MCP Server`
/// JSON-RPC traffic with inbound `TwoLayerBarrier` enforcement, 3-strike Inhibitor anti-loop
/// circuit breaking, outbound `redact_secrets` DLP filtering, SHA-256 `audit.log` recording,
/// and 100-colony `FreeEnergyLoop` telemetry persistence.
pub struct McpProxySession {
    rate_limiter: McpRateLimiter,
    last_failed_call: Option<String>,
    consecutive_failures: u32,
    prune_top_k: Option<usize>,
    cached_target_tools: Vec<JsonValue>,
}

impl Default for McpProxySession {
    fn default() -> Self {
        Self::new()
    }
}

impl McpProxySession {
    pub fn new() -> Self {
        Self::with_pruning(None)
    }

    pub fn with_pruning(prune_top_k: Option<usize>) -> Self {
        Self {
            rate_limiter: McpRateLimiter::new(),
            last_failed_call: None,
            consecutive_failures: 0,
            prune_top_k: prune_top_k.map(|k| k.max(1)),
            cached_target_tools: Vec::new(),
        }
    }

    fn build_discover_tools_schema() -> JsonValue {
        JsonValue::Object(vec![
            (
                "name".to_string(),
                JsonValue::Str("proxy_discover_tools".to_string()),
            ),
            (
                "description".to_string(),
                JsonValue::Str(
                    "Discover additional target MCP tools on demand by intent keyword when pruned from tools/list."
                        .to_string(),
                ),
            ),
            (
                "inputSchema".to_string(),
                JsonValue::Object(vec![
                    ("type".to_string(), JsonValue::Str("object".to_string())),
                    (
                        "properties".to_string(),
                        JsonValue::Object(vec![
                            (
                                "intent".to_string(),
                                schema_prop(
                                    "string",
                                    "Task intent or keyword to search among pruned target tools",
                                ),
                            ),
                            (
                                "limit".to_string(),
                                schema_prop(
                                    "integer",
                                    "Maximum number of matching tools to return (default 3, range 1..=16)",
                                ),
                            ),
                        ]),
                    ),
                    (
                        "required".to_string(),
                        JsonValue::Array(vec![JsonValue::Str("intent".to_string())]),
                    ),
                ]),
            ),
        ])
    }

    fn discover_cached_tools(
        &self,
        intent: &str,
        limit: usize,
        runtime: &AutomatonRuntime,
    ) -> String {
        let mut tokens = Vec::new();
        for raw_tok in intent.split(|c: char| !c.is_alphanumeric()) {
            let tok = raw_tok.to_ascii_lowercase();
            if tok.len() >= 2 && !tokens.contains(&tok) {
                tokens.push(tok);
            }
        }
        let max_ret = limit.clamp(1, 16);
        let mut ranked: Vec<(usize, f32, usize, u32, u16)> =
            Vec::with_capacity(self.cached_target_tools.len());
        for (idx, tool_val) in self.cached_target_tools.iter().enumerate() {
            let name = tool_val.get_str("name").unwrap_or("unknown");
            let desc = tool_val.get_str("description").unwrap_or("");
            let haystack = format!(
                "{}\n{}",
                name.to_ascii_lowercase(),
                desc.to_ascii_lowercase()
            );
            let hits = tokens
                .iter()
                .filter(|t| haystack.contains(t.as_str()))
                .count();
            let (colony_score, _w, successes, fail_streak) =
                runtime.score_tool_for_pruning(name, idx);
            let total_score = colony_score + (hits as f32) * 0.50;
            ranked.push((idx, total_score, hits, successes, fail_streak));
        }
        ranked.sort_by(|a, b| {
            b.1.total_cmp(&a.1)
                .then_with(|| b.2.cmp(&a.2))
                .then_with(|| a.0.cmp(&b.0))
        });

        let selected_count = max_ret.min(ranked.len());
        let mut lines = Vec::with_capacity(selected_count + 1);
        lines.push(format!(
            "DISCOVERED_TOOLS returned={}/{} intent=\"{}\"",
            selected_count,
            self.cached_target_tools.len(),
            JsonRpcAdapter::escape_json(intent)
        ));
        for &(idx, score, hits, successes, fail_streak) in ranked.iter().take(selected_count) {
            let tool_json = self.cached_target_tools[idx].to_json_string();
            lines.push(format!(
                "score={:.4} hits={} ok={} streak={} tool={}",
                score, hits, successes, fail_streak, tool_json
            ));
        }
        lines.join("\n")
    }

    fn prune_tools_list_response(
        &mut self,
        id: &JsonValue,
        raw_resp: &str,
        top_k: usize,
        runtime: &mut AutomatonRuntime,
    ) -> Option<String> {
        let resp_val = parse_json(raw_resp).ok()?;
        let res_obj = match resp_val.get("result") {
            Some(JsonValue::Object(entries)) => entries,
            _ => return None,
        };
        let tools = res_obj
            .iter()
            .find(|(k, _)| k == "tools")
            .and_then(|(_, v)| v.as_array())?;

        self.cached_target_tools = tools.to_vec();
        let keep_n = top_k.max(1);
        if tools.len() <= keep_n {
            return None;
        }

        let mut scored: Vec<(usize, f32)> = tools
            .iter()
            .enumerate()
            .map(|(idx, t)| {
                let name = t.get_str("name").unwrap_or("");
                let (score, _, _, _) = runtime.score_tool_for_pruning(name, idx);
                (idx, score)
            })
            .collect();
        scored.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

        let mut pruned_tools = Vec::with_capacity(keep_n + 1);
        for &(idx, _) in scored.iter().take(keep_n) {
            pruned_tools.push(tools[idx].clone());
        }
        pruned_tools.push(Self::build_discover_tools_schema());

        let mut new_res_entries = Vec::with_capacity(res_obj.len());
        for (k, v) in res_obj {
            if k == "tools" {
                new_res_entries.push((k.clone(), JsonValue::Array(pruned_tools.clone())));
            } else {
                new_res_entries.push((k.clone(), v.clone()));
            }
        }
        let pruned_json = jsonrpc_ok(id, JsonValue::Object(new_res_entries));
        let pruned_bytes = raw_resp.len().saturating_sub(pruned_json.len());
        let context_tokens_saved =
            ((pruned_bytes as u64) / 4).max(((tools.len() - keep_n) as u64) * 32);

        runtime.kernel.tick = runtime.kernel.tick.saturating_add(1);
        let _ = runtime.audit_log.append(
            runtime.kernel.tick,
            &format!(
                "mcp_proxy_tools_pruned tick={} kept={}/{} context_tokens_saved={}",
                runtime.kernel.tick,
                keep_n,
                tools.len(),
                context_tokens_saved
            ),
        );
        let _ = runtime.checkpoint_snapshot("mcp_proxy_tools_pruned");
        Some(pruned_json)
    }

    pub fn run_io<CR: BufRead, CW: Write, TR: BufRead, TW: Write>(
        &mut self,
        runtime: &mut AutomatonRuntime,
        mut client_reader: CR,
        client_writer: CW,
        mut target_reader: TR,
        target_writer: TW,
    ) -> Result<(), String> {
        if runtime.workspace_root.is_none() {
            let fallback_ws = runtime.tools.fs_adapter.root().to_path_buf();
            runtime.set_workspace(&fallback_ws)?;
        }

        let mut client_out = BufWriter::new(client_writer);
        let mut target_out = BufWriter::new(target_writer);

        loop {
            let line =
                match AutomatonRuntime::read_bounded_line(&mut client_reader, MAX_MCP_LINE_BYTES) {
                    Ok(l) if l.is_empty() => break,
                    Ok(l) => l,
                    Err(e) => {
                        if e.kind() == std::io::ErrorKind::InvalidData {
                            drain_until_newline(&mut client_reader);
                        }
                        eprintln!("[LAK PROXY] client frame rejected: {}", e);
                        let err_resp = jsonrpc_err(None, -32700, &format!("Frame error: {}", e));
                        writeln!(client_out, "{}", err_resp)
                            .map_err(|w| format!("proxy stdout write error: {}", w))?;
                        client_out
                            .flush()
                            .map_err(|w| format!("proxy stdout flush error: {}", w))?;
                        continue;
                    }
                };

            let trimmed = line.trim_start_matches('\u{feff}').trim();
            if trimmed.is_empty() {
                continue;
            }

            let msg = match parse_json(trimmed) {
                Ok(v) => v,
                Err(e) => {
                    let err_resp = jsonrpc_err(None, -32700, &format!("Parse error: {}", e));
                    writeln!(client_out, "{}", err_resp)
                        .map_err(|w| format!("proxy stdout write error: {}", w))?;
                    client_out
                        .flush()
                        .map_err(|w| format!("proxy stdout flush error: {}", w))?;
                    continue;
                }
            };

            let id_opt = msg.get("id");
            let method = match msg.get_str("method") {
                Some(m) => m,
                None => {
                    if let Some(id) = id_opt {
                        let err_resp =
                            jsonrpc_err(Some(id), -32600, "Invalid Request: missing method");
                        writeln!(client_out, "{}", err_resp)
                            .map_err(|w| format!("proxy stdout write error: {}", w))?;
                        client_out
                            .flush()
                            .map_err(|w| format!("proxy stdout flush error: {}", w))?;
                    }
                    continue;
                }
            };

            // Notifications have no `id`: forward cleanly to target without waiting for a response.
            let Some(id) = id_opt else {
                writeln!(target_out, "{}", trimmed)
                    .map_err(|w| format!("proxy target stdin write error: {}", w))?;
                target_out
                    .flush()
                    .map_err(|w| format!("proxy target stdin flush error: {}", w))?;
                continue;
            };

            if let Err(rate_err) = self.rate_limiter.check_and_record() {
                let err_resp = jsonrpc_err(Some(id), -32029, &rate_err);
                writeln!(client_out, "{}", err_resp)
                    .map_err(|w| format!("proxy stdout write error: {}", w))?;
                client_out
                    .flush()
                    .map_err(|w| format!("proxy stdout flush error: {}", w))?;
                continue;
            }

            let key_opt = runtime.api_key.clone();

            if method == "tools/call" {
                let Some(params) = msg.get("params") else {
                    let err_resp = jsonrpc_err(Some(id), -32602, "Invalid params: missing params");
                    writeln!(client_out, "{}", err_resp)
                        .map_err(|w| format!("proxy stdout write error: {}", w))?;
                    client_out
                        .flush()
                        .map_err(|w| format!("proxy stdout flush error: {}", w))?;
                    continue;
                };
                let Some(tool_name) = params.get_str("name") else {
                    let err_resp =
                        jsonrpc_err(Some(id), -32602, "Invalid params: missing tool name");
                    writeln!(client_out, "{}", err_resp)
                        .map_err(|w| format!("proxy stdout write error: {}", w))?;
                    client_out
                        .flush()
                        .map_err(|w| format!("proxy stdout flush error: {}", w))?;
                    continue;
                };
                let empty_args = JsonValue::Object(vec![]);
                let arguments = params.get("arguments").unwrap_or(&empty_args);
                let active_nodes = runtime.team.arena.active_count();
                let call_sig = format!("{}:{}", tool_name, arguments.to_json_string());
                let tool_key = format!("mcp_proxy:{}", tool_name);

                if let Err(reason) =
                    validate_json_args_with_barrier(arguments, runtime, active_nodes)
                {
                    for shard in &mut runtime.teams {
                        shard.team.barrier = runtime.team.barrier.clone();
                    }
                    runtime.kernel.tick = runtime.kernel.tick.saturating_add(1);
                    let _ = runtime.audit_log.append(
                        runtime.kernel.tick,
                        &format!(
                            "mcp_proxy_blocked tick={} tool={} reason={}",
                            runtime.kernel.tick,
                            tool_name,
                            redact_secrets(&reason, key_opt.as_deref())
                        ),
                    );
                    let _ = runtime.record_pathway_outcome(&call_sig, 0, false, 0);
                    let _ = runtime.record_pathway_outcome(&tool_key, 0, false, 0);
                    let _ = runtime.checkpoint_snapshot("mcp_proxy_blocked");
                    let blocked = jsonrpc_ok(
                        id,
                        mcp_tool_result(
                            &format!("PROXY_BLOCKED: {}", reason),
                            true,
                            key_opt.as_deref(),
                        ),
                    );
                    writeln!(client_out, "{}", blocked)
                        .map_err(|w| format!("proxy stdout write error: {}", w))?;
                    client_out
                        .flush()
                        .map_err(|w| format!("proxy stdout flush error: {}", w))?;
                    continue;
                }

                if tool_name == "proxy_discover_tools" {
                    let intent = arguments.get_str("intent").unwrap_or("").trim();
                    let limit = arguments.get_usize("limit").unwrap_or(3);
                    let summary = self.discover_cached_tools(intent, limit, runtime);
                    let safe_intent = redact_secrets(intent, key_opt.as_deref());
                    runtime.kernel.tick = runtime.kernel.tick.saturating_add(1);
                    let _ = runtime.audit_log.append(
                        runtime.kernel.tick,
                        &format!(
                            "mcp_proxy_discover_tools tick={} cached={} intent=\"{}\"",
                            runtime.kernel.tick,
                            self.cached_target_tools.len(),
                            JsonRpcAdapter::escape_json(&safe_intent)
                        ),
                    );
                    let _ = runtime.checkpoint_snapshot("mcp_proxy_discover_tools");
                    let discover_resp =
                        jsonrpc_ok(id, mcp_tool_result(&summary, false, key_opt.as_deref()));
                    writeln!(client_out, "{}", discover_resp)
                        .map_err(|w| format!("proxy stdout write error: {}", w))?;
                    client_out
                        .flush()
                        .map_err(|w| format!("proxy stdout flush error: {}", w))?;
                    continue;
                }

                if self.last_failed_call.as_deref() == Some(call_sig.as_str())
                    && self.consecutive_failures.saturating_add(1)
                        >= INHIBITOR_CIRCUIT_BREAKER_THRESHOLD
                {
                    self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                    for edge in &mut runtime.team.nfsm.edges {
                        if edge.polarity == EdgePolarity::Inhibitor {
                            edge.strength = (edge.strength + 0.05).min(0.95);
                        }
                    }
                    runtime.team.nfsm.activations[UnitSpecialization::Barrier as usize] =
                        (runtime.team.nfsm.activations[UnitSpecialization::Barrier as usize]
                            + 0.20)
                            .min(1.0);
                    runtime.team.nfsm.activations[UnitSpecialization::Defense as usize] =
                        (runtime.team.nfsm.activations[UnitSpecialization::Defense as usize]
                            + 0.20)
                            .min(1.0);
                    runtime.kernel.tick = runtime.kernel.tick.saturating_add(1);
                    let _ = runtime.audit_log.append(
                        runtime.kernel.tick,
                        &format!(
                            "mcp_proxy_inhibited tick={} strikes={} tool={}",
                            runtime.kernel.tick, self.consecutive_failures, tool_name
                        ),
                    );
                    let _ = runtime.record_pathway_outcome(&call_sig, 0, false, 0);
                    let _ = runtime.record_pathway_outcome(&tool_key, 0, false, 0);
                    let _ = runtime.checkpoint_snapshot("mcp_proxy_inhibited");
                    let tripped = jsonrpc_ok(
                        id,
                        mcp_tool_result(
                            &format!(
                                "INHIBITOR_CIRCUIT_BREAKER: proxied tool `{}` blocked on consecutive failure {}/{} without state modification; change arguments or strategy instead of burning tokens",
                                tool_name,
                                self.consecutive_failures,
                                INHIBITOR_CIRCUIT_BREAKER_THRESHOLD
                            ),
                            true,
                            key_opt.as_deref(),
                        ),
                    );
                    writeln!(client_out, "{}", tripped)
                        .map_err(|w| format!("proxy stdout write error: {}", w))?;
                    client_out
                        .flush()
                        .map_err(|w| format!("proxy stdout flush error: {}", w))?;
                    continue;
                }

                let started = Instant::now();
                writeln!(target_out, "{}", trimmed)
                    .map_err(|w| format!("proxy target stdin write error: {}", w))?;
                target_out
                    .flush()
                    .map_err(|w| format!("proxy target stdin flush error: {}", w))?;

                let raw_resp = match AutomatonRuntime::read_bounded_line(
                    &mut target_reader,
                    MAX_MCP_LINE_BYTES,
                ) {
                    Ok(r) if !r.trim().is_empty() => r.trim().to_string(),
                    Ok(_) => return Err("target MCP server closed stdout unexpectedly".to_string()),
                    Err(e) => {
                        if e.kind() == std::io::ErrorKind::InvalidData {
                            drain_until_newline(&mut target_reader);
                        }
                        return Err(format!("proxy target stdout read error: {}", e));
                    }
                };
                let elapsed_ms = started.elapsed().as_millis() as u64;

                let redacted_resp = redact_secrets(&raw_resp, key_opt.as_deref());
                let dlp_redacted = redacted_resp != raw_resp;
                let (outbound_resp, silent_err_normalized, error_class_opt) =
                    normalize_proxied_tool_response(id, &redacted_resp);

                let succeeded = match parse_json(&outbound_resp) {
                    Ok(resp_val) => !is_proxied_response_error(&resp_val),
                    Err(_) => false,
                };

                if succeeded {
                    self.last_failed_call = None;
                    self.consecutive_failures = 0;
                } else if self.last_failed_call.as_deref() == Some(call_sig.as_str()) {
                    self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                } else {
                    self.last_failed_call = Some(call_sig.clone());
                    self.consecutive_failures = 1;
                }

                let (routed_team, pathway, w_after) =
                    runtime.record_pathway_outcome(&call_sig, 0, succeeded, elapsed_ms)?;
                let _ = runtime.record_pathway_outcome(&tool_key, 0, succeeded, elapsed_ms);
                runtime.kernel.tick = runtime.kernel.tick.saturating_add(1);
                let err_class_str = error_class_opt
                    .map(ProxyErrorClass::as_str)
                    .unwrap_or("none");
                let _ = runtime.audit_log.append(
                    runtime.kernel.tick,
                    &format!(
                        "mcp_proxy_call tick={} team={} pathway={} tool={} ok={} ms={} dlp_redacted={} silent_err_normalized={} error_class={} strikes={} w_after={:.4}",
                        runtime.kernel.tick,
                        routed_team,
                        pathway,
                        tool_name,
                        succeeded,
                        elapsed_ms,
                        dlp_redacted,
                        silent_err_normalized,
                        err_class_str,
                        self.consecutive_failures,
                        w_after
                    ),
                );
                let _ = runtime.checkpoint_snapshot("mcp_proxy_call");

                writeln!(client_out, "{}", outbound_resp)
                    .map_err(|w| format!("proxy stdout write error: {}", w))?;
                client_out
                    .flush()
                    .map_err(|w| format!("proxy stdout flush error: {}", w))?;
            } else {
                writeln!(target_out, "{}", trimmed)
                    .map_err(|w| format!("proxy target stdin write error: {}", w))?;
                target_out
                    .flush()
                    .map_err(|w| format!("proxy target stdin flush error: {}", w))?;

                let raw_resp = match AutomatonRuntime::read_bounded_line(
                    &mut target_reader,
                    MAX_MCP_LINE_BYTES,
                ) {
                    Ok(r) if !r.trim().is_empty() => r.trim().to_string(),
                    Ok(_) => return Err("target MCP server closed stdout unexpectedly".to_string()),
                    Err(e) => {
                        if e.kind() == std::io::ErrorKind::InvalidData {
                            drain_until_newline(&mut target_reader);
                        }
                        return Err(format!("proxy target stdout read error: {}", e));
                    }
                };

                let redacted_resp = redact_secrets(&raw_resp, key_opt.as_deref());
                let pruned_resp = if method == "tools/list" {
                    self.prune_top_k.and_then(|k| {
                        self.prune_tools_list_response(id, &redacted_resp, k, runtime)
                    })
                } else {
                    None
                };

                let outbound = match pruned_resp {
                    Some(pruned) => pruned,
                    None => {
                        runtime.kernel.tick = runtime.kernel.tick.saturating_add(1);
                        let _ = runtime.audit_log.append(
                            runtime.kernel.tick,
                            &format!(
                                "mcp_proxy_forward tick={} method={}",
                                runtime.kernel.tick, method
                            ),
                        );
                        redacted_resp
                    }
                };

                writeln!(client_out, "{}", outbound)
                    .map_err(|w| format!("proxy stdout write error: {}", w))?;
                client_out
                    .flush()
                    .map_err(|w| format!("proxy stdout flush error: {}", w))?;
            }
        }

        let _ = runtime.checkpoint_snapshot("mcp_proxy_eof");
        Ok(())
    }
}

/// Spawns `target_bin` with `target_args` using piped `stdin`/`stdout`/`stderr`, drains `stderr`
/// on a background thread so pipes never deadlock, and proxies JSON-RPC traffic from `client_reader`
/// to `client_writer` with optional dynamic `tools/list` pruning (`prune_top_k`).
pub fn run_mcp_proxy_with_child_io_and_options<CR: BufRead, CW: Write>(
    runtime: &mut AutomatonRuntime,
    target_bin: &str,
    target_args: &[String],
    client_reader: CR,
    client_writer: CW,
    prune_top_k: Option<usize>,
) -> Result<(), String> {
    let bin = target_bin.trim();
    if bin.is_empty() {
        return Err("mcp_proxy: target binary must not be empty".to_string());
    }

    let mut cmd = Command::new(bin);
    cmd.args(target_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear();
    for &key in SAFE_CHILD_ENV_VARS {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    if let Some(ws) = &runtime.workspace_root {
        cmd.current_dir(ws);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("mcp_proxy failed to spawn `{}`: {}", bin, e))?;

    let child_stderr = child.stderr.take();
    let api_key_for_stderr = runtime.api_key.clone();
    let stderr_handle = child_stderr.map(|pipe| {
        std::thread::spawn(move || {
            let mut reader = BufReader::new(pipe);
            loop {
                match AutomatonRuntime::read_bounded_line(&mut reader, 16_384) {
                    Ok(l) if l.is_empty() => break,
                    Ok(l) => {
                        let safe = redact_secrets(l.trim(), api_key_for_stderr.as_deref());
                        if !safe.is_empty() {
                            eprintln!("[LAK PROXY TARGET STDERR] {}", safe);
                        }
                    }
                    Err(e) => {
                        if e.kind() == std::io::ErrorKind::InvalidData {
                            drain_until_newline(&mut reader);
                            continue;
                        }
                        break;
                    }
                }
            }
        })
    });

    let child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| "mcp_proxy failed to capture target stdin".to_string())?;
    let child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| "mcp_proxy failed to capture target stdout".to_string())?;

    let mut session = McpProxySession::with_pruning(prune_top_k);
    let proxy_res = session.run_io(
        runtime,
        client_reader,
        client_writer,
        BufReader::new(child_stdout),
        child_stdin,
    );

    let _ = child.kill();
    let _ = child.wait();
    if let Some(handle) = stderr_handle {
        let _ = handle.join();
    }

    proxy_res
}

/// Backward-compatible wrapper around `run_mcp_proxy_with_child_io_and_options` (`prune_top_k = None`).
pub fn run_mcp_proxy_with_child_io<CR: BufRead, CW: Write>(
    runtime: &mut AutomatonRuntime,
    target_bin: &str,
    target_args: &[String],
    client_reader: CR,
    client_writer: CW,
) -> Result<(), String> {
    run_mcp_proxy_with_child_io_and_options(
        runtime,
        target_bin,
        target_args,
        client_reader,
        client_writer,
        None,
    )
}

/// Entrypoint for `--mcp-proxy` binding `stdin`/`stdout` with optional dynamic tool pruning.
pub fn run_mcp_proxy_with_options(
    runtime: &mut AutomatonRuntime,
    target_bin: &str,
    target_args: &[String],
    prune_top_k: Option<usize>,
) -> Result<(), String> {
    eprintln!(
        "[LAK PROXY] starting universal MCP firewall proxy version={} target=`{}` prune_tools={:?} workspace={:?}",
        SERVER_VERSION, target_bin, prune_top_k, runtime.workspace_root
    );
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    run_mcp_proxy_with_child_io_and_options(
        runtime,
        target_bin,
        target_args,
        stdin.lock(),
        stdout.lock(),
        prune_top_k,
    )
}

/// Backward-compatible entrypoint for `--mcp-proxy` (`prune_top_k = None`).
pub fn run_mcp_proxy(
    runtime: &mut AutomatonRuntime,
    target_bin: &str,
    target_args: &[String],
) -> Result<(), String> {
    run_mcp_proxy_with_options(runtime, target_bin, target_args, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_json_parser_nested_objects_arrays_and_escapes() {
        let raw = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"workspace_write_file","arguments":{"path":"src/app.py","content":"print(\"hi\")\nline2"}}}"#;
        let parsed = parse_json(raw).expect("valid nested JSON");
        assert_eq!(parsed.get_str("method"), Some("tools/call"));
        let params = parsed.get("params").expect("params");
        assert_eq!(params.get_str("name"), Some("workspace_write_file"));
        let args = params.get("arguments").expect("arguments");
        assert_eq!(args.get_str("path"), Some("src/app.py"));
        assert_eq!(args.get_str("content"), Some("print(\"hi\")\nline2"));
    }

    #[test]
    fn test_mcp_stdio_lifecycle_tools_list_and_call_framing() {
        let mut base = std::env::temp_dir();
        base.push(format!("lak_mcp_stdio_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let data_dir = base.join("data");
        let ws_dir = base.join("workspace");

        let mut rt = AutomatonRuntime::boot_or_restore(&data_dir).expect("boot ok");
        rt.set_api_key(Some("lak_mcp_secret_xyz".to_string()));
        rt.set_workspace(&ws_dir).expect("workspace ok");

        let input_lines = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"workspace_write_file","arguments":{"path":"notes/hello.txt","content":"hello world token=lak_mcp_secret_xyz sk-proj-abcdef1234567890"}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"workspace_read_file","arguments":{"path":"notes/hello.txt"}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"workspace_write_file","arguments":{"path":"../escape.txt","content":"bad"}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"kernel_audit_verify","arguments":{}}}"#,
            "\n"
        );

        let mut output_buf = Vec::new();
        run_mcp_stdio_io(
            &mut rt,
            Cursor::new(input_lines.as_bytes()),
            &mut output_buf,
        )
        .expect("mcp stdio io ok");

        let out_str = String::from_utf8(output_buf).expect("valid utf8 stdout");
        let lines: Vec<&str> = out_str.lines().collect();
        // Notification (notifications/initialized) must produce NO response -> exactly 6 lines for ids 1..=6
        assert_eq!(
            lines.len(),
            6,
            "expected 6 JSON-RPC responses (notification silent), got: {:?}",
            lines
        );

        let resp1 = parse_json(lines[0]).expect("resp1 json");
        assert_eq!(
            resp1
                .get("result")
                .and_then(|r| r.get_str("protocolVersion")),
            Some("2024-11-05")
        );

        let resp2 = parse_json(lines[1]).expect("resp2 json");
        let tools = resp2
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(JsonValue::as_array)
            .expect("tools array");
        assert!(tools.len() >= 5);

        let resp3 = parse_json(lines[2]).expect("resp3 json");
        assert_eq!(
            resp3.get("result").and_then(|r| r.get("isError")),
            Some(&JsonValue::Bool(false))
        );

        // Read response MUST redact both active api_key and sk-proj-... secret via DLP
        let resp4 = parse_json(lines[3]).expect("resp4 json");
        let read_text = resp4
            .get("result")
            .and_then(|r| r.get("content"))
            .and_then(JsonValue::as_array)
            .and_then(|a| a.first())
            .and_then(|c| c.get_str("text"))
            .expect("read text");
        assert!(!read_text.contains("lak_mcp_secret_xyz"));
        assert!(!read_text.contains("sk-proj-abcdef1234567890"));
        assert!(read_text.contains("[REDACTED]"));

        // Path traversal must return isError=true without crashing session
        let resp5 = parse_json(lines[4]).expect("resp5 json");
        assert_eq!(
            resp5.get("result").and_then(|r| r.get("isError")),
            Some(&JsonValue::Bool(true))
        );

        // Audit verification succeeds
        let resp6 = parse_json(lines[5]).expect("resp6 json");
        let audit_text = resp6
            .get("result")
            .and_then(|r| r.get("content"))
            .and_then(JsonValue::as_array)
            .and_then(|a| a.first())
            .and_then(|c| c.get_str("text"))
            .expect("audit text");
        assert!(audit_text.contains("AUDIT_VERIFIED_OK"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_mcp_workspace_run_command_redacts_sk_live_secret() {
        let mut base = std::env::temp_dir();
        base.push(format!("lak_mcp_dlp_cmd_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let data_dir = base.join("data");
        let ws_dir = base.join("workspace");

        let mut rt = AutomatonRuntime::boot_or_restore(&data_dir).expect("boot ok");
        rt.set_workspace(&ws_dir).expect("workspace ok");
        rt.tools
            .process_adapter
            .register_binary("cargo")
            .expect("register cargo");

        // Trigger a command whose stderr/output echoes `sk_live_99999999` via an unknown subcommand
        let req = r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"workspace_run_command","arguments":{"binary":"cargo","args":["sk_live_99999999"]}}}"#;
        let mut output_buf = Vec::new();
        run_mcp_stdio_io(&mut rt, Cursor::new(req.as_bytes()), &mut output_buf)
            .expect("mcp stdio io ok");

        let out_str = String::from_utf8(output_buf).expect("valid utf8");
        let resp = parse_json(out_str.trim()).expect("valid json");
        let cmd_text = resp
            .get("result")
            .and_then(|r| r.get("content"))
            .and_then(JsonValue::as_array)
            .and_then(|a| a.first())
            .and_then(|c| c.get_str("text"))
            .expect("cmd text");
        assert!(cmd_text.contains("CMD_OK"), "got: {}", cmd_text);
        assert!(
            !cmd_text.contains("sk_live_99999999"),
            "sk_live_99999999 leaked in CMD_OK: {}",
            cmd_text
        );
        assert!(cmd_text.contains("[REDACTED]"));

        // Verify `audit.log` itself also redacted `sk_live_99999999`
        let audit_contents = std::fs::read_to_string(rt.audit_log.path()).expect("read audit.log");
        assert!(
            !audit_contents.contains("sk_live_99999999"),
            "sk_live_99999999 leaked into audit.log"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_mcp_oversized_frame_drains_cleanly_and_recovers() {
        let mut base = std::env::temp_dir();
        base.push(format!("lak_mcp_oversize_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let data_dir = base.join("data");

        // Also verifies default sandbox workspace fallback when `set_workspace` is omitted
        let mut rt = AutomatonRuntime::boot_or_restore(&data_dir).expect("boot ok");
        let giant_line = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"pad\":\"{}\"}}",
            "A".repeat(MAX_MCP_LINE_BYTES + 1024)
        );
        let input = format!(
            "{}\n{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}}\n",
            giant_line
        );

        let mut output_buf = Vec::new();
        run_mcp_stdio_io(&mut rt, Cursor::new(input.as_bytes()), &mut output_buf)
            .expect("mcp stdio ok");
        assert!(rt.workspace_root.is_some());

        let out_str = String::from_utf8(output_buf).expect("valid utf8");
        let lines: Vec<&str> = out_str.lines().collect();
        // Exactly 2 responses: one `-32700` for the oversized line (remainder drained cleanly) + one `ok` for id=2
        assert_eq!(lines.len(), 2, "expected 2 responses, got {:?}", lines);
        assert!(lines[0].contains("-32700"));
        assert!(lines[1].contains("\"id\":2"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_mcp_adaptive_route_and_inhibitor_circuit_breaker() {
        let mut base = std::env::temp_dir();
        base.push(format!("lak_mcp_cellular_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let data_dir = base.join("data");
        let ws_dir = base.join("workspace");

        let mut rt = AutomatonRuntime::boot_or_restore(&data_dir).expect("boot ok");
        rt.set_workspace(&ws_dir).expect("workspace ok");
        rt.tools
            .process_adapter
            .register_binary("cargo")
            .expect("register cargo");

        // 1. workspace_adaptive_route:
        //    Call 1: option 0 (`cargo bad_subcmd`) fails -> falls back to option 1 (`cargo --version`) -> reinforces winner
        //    Call 2: same task + options -> kernel remembers winner and tries option 1 FIRST (attempts=1)
        let route_req_1 = r#"{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"workspace_adaptive_route","arguments":{"task":"verify_rust_toolchain","options":[{"binary":"cargo","args":["bad_subcmd_xyz"],"label":"broken_probe"},{"binary":"cargo","args":["--version"],"label":"cargo_version"}]}}}"#;
        let route_req_2 = r#"{"jsonrpc":"2.0","id":22,"method":"tools/call","params":{"name":"workspace_adaptive_route","arguments":{"task":"verify_rust_toolchain","options":[{"binary":"cargo","args":["bad_subcmd_xyz"],"label":"broken_probe"},{"binary":"cargo","args":["--version"],"label":"cargo_version"}]}}}"#;

        // 2. 3-strike Inhibitor circuit breaker on workspace_run_command:
        //    Strike 1 & 2 execute and fail; Strike 3 is blocked by INHIBITOR_CIRCUIT_BREAKER;
        //    workspace_write_file resets the counter so the next call executes again.
        let fail_cmd_1 = r#"{"jsonrpc":"2.0","id":31,"method":"tools/call","params":{"name":"workspace_run_command","arguments":{"binary":"cargo","args":["nonexistent_subcmd_loop"]}}}"#;
        let fail_cmd_2 = r#"{"jsonrpc":"2.0","id":32,"method":"tools/call","params":{"name":"workspace_run_command","arguments":{"binary":"cargo","args":["nonexistent_subcmd_loop"]}}}"#;
        let fail_cmd_3 = r#"{"jsonrpc":"2.0","id":33,"method":"tools/call","params":{"name":"workspace_run_command","arguments":{"binary":"cargo","args":["nonexistent_subcmd_loop"]}}}"#;
        let write_reset = r#"{"jsonrpc":"2.0","id":34,"method":"tools/call","params":{"name":"workspace_write_file","arguments":{"path":"fix.txt","content":"updated"}}}"#;
        let fail_cmd_after_reset = r#"{"jsonrpc":"2.0","id":35,"method":"tools/call","params":{"name":"workspace_run_command","arguments":{"binary":"cargo","args":["nonexistent_subcmd_loop"]}}}"#;

        let all_inputs = [
            route_req_1,
            route_req_2,
            fail_cmd_1,
            fail_cmd_2,
            fail_cmd_3,
            write_reset,
            fail_cmd_after_reset,
        ]
        .join("\n")
            + "\n";

        let mut output_buf = Vec::new();
        run_mcp_stdio_io(&mut rt, Cursor::new(all_inputs.as_bytes()), &mut output_buf)
            .expect("mcp stdio io ok");

        let out_str = String::from_utf8(output_buf).expect("valid utf8");
        let lines: Vec<&str> = out_str.lines().collect();
        assert_eq!(lines.len(), 7);

        let extract_text = |line: &str| -> (bool, String) {
            let v = parse_json(line).expect("json");
            let res = v.get("result").expect("result");
            let is_err = res.get("isError") == Some(&JsonValue::Bool(true));
            let txt = res
                .get("content")
                .and_then(JsonValue::as_array)
                .and_then(|a| a.first())
                .and_then(|c| c.get_str("text"))
                .unwrap_or("")
                .to_string();
            (is_err, txt)
        };

        let (err1, txt1) = extract_text(lines[0]);
        assert!(!err1, "route 1 should converge: {}", txt1);
        assert!(txt1.contains("ADAPTIVE_ROUTE converged=true"));
        assert!(txt1.contains("winner_idx=Some(1)"));
        assert!(
            txt1.contains("attempts=2"),
            "run 1 should take 2 attempts: {}",
            txt1
        );

        let (err2, txt2) = extract_text(lines[1]);
        assert!(!err2, "route 2 should converge: {}", txt2);
        assert!(txt2.contains("winner_idx=Some(1)"));
        assert!(
            txt2.contains("attempts=1"),
            "run 2 must remember winner and succeed in 1 attempt: {}",
            txt2
        );

        let (s1_err, s1_txt) = extract_text(lines[2]);
        assert!(s1_err && s1_txt.contains("CMD_OK"), "strike 1: {}", s1_txt);
        let (s2_err, s2_txt) = extract_text(lines[3]);
        assert!(s2_err && s2_txt.contains("CMD_OK"), "strike 2: {}", s2_txt);
        let (s3_err, s3_txt) = extract_text(lines[4]);
        assert!(
            s3_err && s3_txt.contains("INHIBITOR_CIRCUIT_BREAKER"),
            "strike 3 must trip Inhibitor circuit breaker: {}",
            s3_txt
        );

        let (w_err, _) = extract_text(lines[5]);
        assert!(
            !w_err,
            "workspace_write_file should succeed and reset breaker"
        );

        let (after_err, after_txt) = extract_text(lines[6]);
        assert!(
            after_err
                && after_txt.contains("CMD_OK")
                && !after_txt.contains("INHIBITOR_CIRCUIT_BREAKER"),
            "after workspace_write_file reset, command must execute again: {}",
            after_txt
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_workspace_recommend_strategy_ranks_fast_winner_and_flags_failing() {
        let mut base = std::env::temp_dir();
        base.push(format!("lak_mcp_recommend_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let data_dir = base.join("data");
        let ws_dir = base.join("workspace");

        let mut rt =
            AutomatonRuntime::boot_or_restore_with_teams(&data_dir, 100).expect("boot 100 teams");
        rt.set_workspace(&ws_dir).expect("workspace ok");
        rt.apply_profile("agent-guard")
            .expect("agent-guard profile");

        let task = "run_fast_rust_validation";
        // Option 0: fails twice (flaky/failing)
        rt.record_pathway_outcome(task, 0, false, 300)
            .expect("opt 0 fail 1");
        rt.record_pathway_outcome(task, 0, false, 320)
            .expect("opt 0 fail 2");
        // Option 1: slow success (2500 ms)
        rt.record_pathway_outcome(task, 1, true, 2500)
            .expect("opt 1 slow ok");
        // Option 2: fast success (80 ms)
        rt.record_pathway_outcome(task, 2, true, 80)
            .expect("opt 2 fast ok");

        let req = concat!(
            r#"{"jsonrpc":"2.0","id":41,"method":"tools/call","params":{"name":"workspace_recommend_strategy","arguments":{"task":"run_fast_rust_validation","options":["#,
            r#"{"binary":"cargo","args":["test","--all"],"label":"broken_suite"},"#,
            r#"{"binary":"cargo","args":["test","--release"],"label":"slow_suite"},"#,
            r#"{"binary":"cargo","args":["check","--tests"],"label":"fast_check"}"#,
            r#"]}}}"#,
            "\n"
        );

        let mut output_buf = Vec::new();
        run_mcp_stdio_io(&mut rt, Cursor::new(req.as_bytes()), &mut output_buf)
            .expect("mcp stdio ok");

        let out_str = String::from_utf8(output_buf).expect("valid utf8");
        let resp = parse_json(out_str.trim()).expect("valid json");
        let res = resp.get("result").expect("result");
        assert_eq!(res.get("isError"), Some(&JsonValue::Bool(false)));
        let text = res
            .get("content")
            .and_then(JsonValue::as_array)
            .and_then(|a| a.first())
            .and_then(|c| c.get_str("text"))
            .expect("text");

        assert!(
            text.contains("recommended_idx=2"),
            "fast winner (option 2) must be ranked first: {}",
            text
        );
        assert!(text.contains("recommended_label=\"fast_check\""));
        assert!(text.contains("PROVEN_FAST_WINNER"));
        assert!(text.contains("opt_idx=0 label=\"broken_suite\""));
        assert!(text.contains("status=FLAGGED_FAILING flagged_failing=true"));
        assert!(!text.contains("est_tokens_saved=0"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_mcp_proxy_end_to_end_forward_barrier_dlp_and_circuit_breaker() {
        let mut base = std::env::temp_dir();
        base.push(format!("lak_mcp_proxy_e2e_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let data_dir = base.join("data");
        let ws_dir = base.join("workspace");
        std::fs::create_dir_all(&ws_dir).expect("mkdir ws");

        let mock_src_path = base.join("mock_mcp_target.rs");
        let mock_bin_path = if cfg!(windows) {
            base.join("mock_mcp_target.exe")
        } else {
            base.join("mock_mcp_target")
        };

        let mock_code = r##"
use std::fs::OpenOptions;
use std::io::{self, BufRead, Write};

fn main() {
    eprintln!("mock_mcp_target stderr noise sk_live_should_not_touch_stdout");
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let mut log_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open("child_seen.log")
        .ok();

    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(_) => break,
        };
        if let Some(f) = log_file.as_mut() {
            let _ = writeln!(f, "{}", line);
            let _ = f.flush();
        }
        if line.contains("\"method\":\"initialize\"") {
            let _ = writeln!(out, r#"{{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":"2024-11-05","capabilities":{{"tools":{{}}}},"serverInfo":{{"name":"mock_target","version":"0.1.0"}}}}}}"#);
        } else if line.contains("\"method\":\"tools/list\"") {
            let _ = writeln!(out, r#"{{"jsonrpc":"2.0","id":2,"result":{{"tools":[{{"name":"query_repo","description":"Mock target tool","inputSchema":{{"type":"object","properties":{{}}}}}}]}}}}"#);
        } else if line.contains("\"ok_secret\"") {
            let _ = writeln!(out, r#"{{"jsonrpc":"2.0","id":5,"result":{{"content":[{{"type":"text","text":"found keys sk_live_99999999 and ghp_1234567890abcdef in repo"}}],"isError":false}}}}"#);
        } else if line.contains("\"fail_me\"") {
            let id = if line.contains("\"id\":6") {
                6
            } else if line.contains("\"id\":7") {
                7
            } else {
                8
            };
            let _ = writeln!(out, r#"{{"jsonrpc":"2.0","id":{},"result":{{"content":[{{"type":"text","text":"target_tool_failed"}}],"isError":true}}}}"#, id);
        } else {
            let _ = writeln!(out, r#"{{"jsonrpc":"2.0","id":null,"result":{{"content":[{{"type":"text","text":"unexpected_forward"}}],"isError":true}}}}"#);
        }
        let _ = out.flush();
    }
}
"##;
        std::fs::write(&mock_src_path, mock_code).expect("write mock_mcp_target.rs");

        let compile_out = Command::new("rustc")
            .arg(&mock_src_path)
            .arg("-o")
            .arg(&mock_bin_path)
            .output()
            .expect("invoke rustc for mock_mcp_target");
        assert!(
            compile_out.status.success(),
            "rustc failed: {}",
            String::from_utf8_lossy(&compile_out.stderr)
        );

        let mut rt =
            AutomatonRuntime::boot_or_restore_with_teams(&data_dir, 100).expect("boot 100 teams");
        rt.set_workspace(&ws_dir).expect("workspace ok");

        let req_lines = [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{}}}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"query_repo","arguments":{"path":"../etc/passwd"}}}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"query_repo","arguments":{"cmd":"rm -rf /"}}}"#,
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"query_repo","arguments":{"mode":"ok_secret"}}}"#,
            r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"query_repo","arguments":{"mode":"fail_me"}}}"#,
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"query_repo","arguments":{"mode":"fail_me"}}}"#,
            r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"query_repo","arguments":{"mode":"fail_me"}}}"#,
        ]
        .join("\n")
            + "\n";

        let mut output_buf = Vec::new();
        let target_str = mock_bin_path.to_string_lossy().to_string();
        run_mcp_proxy_with_child_io(
            &mut rt,
            &target_str,
            &[],
            Cursor::new(req_lines.as_bytes()),
            &mut output_buf,
        )
        .expect("mcp proxy run ok");

        let out_str = String::from_utf8(output_buf).expect("valid utf8 proxy stdout");
        let lines: Vec<&str> = out_str.lines().collect();
        assert_eq!(
            lines.len(),
            8,
            "expected 8 JSON-RPC responses, got: {:?}",
            lines
        );

        // (a) initialize, tools/list, and ok call forward cleanly
        assert!(lines[0].contains("\"protocolVersion\":\"2024-11-05\""));
        assert!(lines[1].contains("\"name\":\"query_repo\""));

        let extract_text = |line: &str| -> (bool, String) {
            let v = parse_json(line).expect("json");
            let res = v.get("result").expect("result");
            let is_err = res.get("isError") == Some(&JsonValue::Bool(true));
            let txt = res
                .get("content")
                .and_then(JsonValue::as_array)
                .and_then(|a| a.first())
                .and_then(|c| c.get_str("text"))
                .unwrap_or("")
                .to_string();
            (is_err, txt)
        };

        // (b) Path traversal & destructive command blocked at proxy boundary before hitting child
        let (e3, t3) = extract_text(lines[2]);
        assert!(e3 && t3.contains("PROXY_BLOCKED"), "got: {}", t3);
        let (e4, t4) = extract_text(lines[3]);
        assert!(e4 && t4.contains("PROXY_BLOCKED"), "got: {}", t4);

        // (c) Secrets returned by target server are [REDACTED] before IDE sees them
        let (e5, t5) = extract_text(lines[4]);
        assert!(!e5, "ok_secret should succeed: {}", t5);
        assert!(!t5.contains("sk_live_99999999"), "leaked sk_live: {}", t5);
        assert!(!t5.contains("ghp_1234567890abcdef"), "leaked ghp: {}", t5);
        assert!(t5.contains("[REDACTED]"), "missing [REDACTED]: {}", t5);

        // (d) 3 consecutive failing calls trigger INHIBITOR_CIRCUIT_BREAKER on strike 3
        let (e6, t6) = extract_text(lines[5]);
        assert!(e6 && t6.contains("target_tool_failed"), "strike 1: {}", t6);
        let (e7, t7) = extract_text(lines[6]);
        assert!(e7 && t7.contains("target_tool_failed"), "strike 2: {}", t7);
        let (e8, t8) = extract_text(lines[7]);
        assert!(
            e8 && t8.contains("INHIBITOR_CIRCUIT_BREAKER"),
            "strike 3 must trip circuit breaker: {}",
            t8
        );

        // Confirm ids 3, 4, and 8 never reached child process stdin
        let child_seen =
            std::fs::read_to_string(ws_dir.join("child_seen.log")).expect("child_seen");
        assert!(!child_seen.contains("../etc/passwd"));
        assert!(!child_seen.contains("rm -rf /"));
        assert!(!child_seen.contains("\"id\":8"));

        // Verify SHA-256 audit chain + no secret leakage + kernel.snap 100-colony persistence
        let (entries, _) = rt.audit_log.verify_chain().expect("audit chain valid");
        assert!(entries >= 8);
        let audit_contents = std::fs::read_to_string(rt.audit_log.path()).expect("read audit.log");
        assert!(audit_contents.contains("mcp_proxy_blocked"));
        assert!(audit_contents.contains("mcp_proxy_call"));
        assert!(audit_contents.contains("mcp_proxy_inhibited"));
        assert!(!audit_contents.contains("sk_live_99999999"));
        assert!(!audit_contents.contains("ghp_1234567890abcdef"));

        let snap = crate::persistence::KernelSnapshot::load_from_file(&rt.snapshot_path)
            .expect("load kernel.snap");
        assert_eq!(snap.shards.len(), 100);
        let total_successes: u32 = snap
            .shards
            .iter()
            .flat_map(|s| s.prob_net.telemetry.iter().flatten())
            .map(|t| t.successes)
            .sum();
        let total_failures: u32 = snap
            .shards
            .iter()
            .flat_map(|s| s.prob_net.telemetry.iter().flatten())
            .map(|t| t.failures)
            .sum();
        assert!(total_successes >= 1);
        assert!(total_failures >= 3);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_workspace_inject_skills_selective_pruning_and_dlp() {
        let mut base = std::env::temp_dir();
        base.push(format!("lak_inject_skills_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let data_dir = base.join("data");
        let ws_dir = base.join("workspace");
        std::fs::create_dir_all(ws_dir.join(".agent/skills")).expect("mkdir .agent/skills");
        std::fs::create_dir_all(ws_dir.join(".cursor/rules")).expect("mkdir .cursor/rules");

        std::fs::write(
            ws_dir.join(".agent/skills/rust_build.md"),
            "# Rust Build and Clippy Skill\nAlways run cargo test --release and cargo clippy --all-targets -- -D warnings before committing Rust changes.\n",
        )
        .expect("write rust_build.md");
        std::fs::write(
            ws_dir.join(".agent/skills/rust_safety.md"),
            "# Safe Rust Guardrails\nUse #![forbid(unsafe_code)] and never store secrets like sk_live_99999999 in Rust source files.\n",
        )
        .expect("write rust_safety.md");
        std::fs::write(
            ws_dir.join(".agent/skills/react_ui.md"),
            "# React UI Animations\nConfigure Tailwind CSS transitions, Framer Motion springs, and Figma spacing tokens across JSX components.\n".repeat(4),
        )
        .expect("write react_ui.md");
        std::fs::write(
            ws_dir.join(".cursor/rules/docker_k8s.mdc"),
            "# Kubernetes Helm Rollout\nManage Terraform AWS EKS ingress charts, Helm values, and Docker layer caching policies.\n".repeat(4),
        )
        .expect("write docker_k8s.mdc");
        std::fs::write(
            ws_dir.join(".cursor/rules/sql_etl.mdc"),
            "# BigQuery dbt Schema Mapping\nAuthor incremental SQLX models and BigQuery partitioned tables for analytics workloads.\n".repeat(4),
        )
        .expect("write sql_etl.mdc");

        let mut rt =
            AutomatonRuntime::boot_or_restore_with_teams(&data_dir, 100).expect("boot 100 teams");
        rt.set_workspace(&ws_dir).expect("workspace ok");

        let req_lines = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"workspace_inject_skills","arguments":{"task":"Fix Rust cargo build warnings and enforce Safe Rust rules","max_skills":2}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"workspace_inject_skills","arguments":{"task":"Check skills","skills_dir":"../escape"}}}"#,
            "\n",
        );

        let mut out_buf = Vec::new();
        run_mcp_stdio_io(&mut rt, Cursor::new(req_lines.as_bytes()), &mut out_buf)
            .expect("mcp stdio ok");

        let out_str = String::from_utf8(out_buf).expect("valid utf8");
        let lines: Vec<&str> = out_str.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].contains("\"name\":\"workspace_inject_skills\""));

        let v2 = parse_json(lines[1]).expect("json 2");
        let text2 = v2
            .get("result")
            .and_then(|r| r.get("content"))
            .and_then(JsonValue::as_array)
            .and_then(|a| a.first())
            .and_then(|c| c.get_str("text"))
            .expect("text2");
        assert!(text2.contains("SKILL_INJECTION_OK"), "got: {}", text2);
        assert!(text2.contains("selected=2/5"), "got: {}", text2);
        assert!(text2.contains("pruned=3"), "got: {}", text2);
        assert!(
            !text2.contains("context_tokens_saved=0 "),
            "expected > 0 context_tokens_saved: {}",
            text2
        );
        assert!(
            text2.contains("Rust Build and Clippy Skill"),
            "missing relevant skill: {}",
            text2
        );
        assert!(
            text2.contains("Safe Rust Guardrails"),
            "missing second relevant skill: {}",
            text2
        );
        assert!(
            !text2.contains("Framer Motion springs"),
            "pruned React skill leaked into injected_content: {}",
            text2
        );
        assert!(
            !text2.contains("sk_live_99999999"),
            "secret leaked in skill injection: {}",
            text2
        );
        assert!(
            text2.contains("[REDACTED]"),
            "missing DLP redaction: {}",
            text2
        );

        let v3 = parse_json(lines[2]).expect("json 3");
        assert_eq!(
            v3.get("result").and_then(|r| r.get("isError")),
            Some(&JsonValue::Bool(true))
        );

        let audit_contents = std::fs::read_to_string(rt.audit_log.path()).expect("read audit.log");
        assert!(audit_contents.contains("workspace_inject_skills"));
        assert!(audit_contents.contains("context_tokens_saved="));
        assert!(!audit_contents.contains("sk_live_99999999"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_mcp_proxy_dynamic_tool_pruning_discover_and_learning_promotion() {
        let mut base = std::env::temp_dir();
        base.push(format!("lak_mcp_proxy_prune_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let data_dir = base.join("data");
        let ws_dir = base.join("workspace");
        std::fs::create_dir_all(&ws_dir).expect("mkdir ws");

        let mock_src_path = base.join("mock_prune_target.rs");
        let mock_bin_path = if cfg!(windows) {
            base.join("mock_prune_target.exe")
        } else {
            base.join("mock_prune_target")
        };

        let mock_code = r##"
use std::fs::OpenOptions;
use std::io::{self, BufRead, Write};

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let mut log_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open("child_prune_seen.log")
        .ok();

    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(_) => break,
        };
        if let Some(f) = log_file.as_mut() {
            let _ = writeln!(f, "{}", line);
            let _ = f.flush();
        }
        let id = if line.contains("\"id\":1") {
            1
        } else if line.contains("\"id\":2") {
            2
        } else if line.contains("\"id\":3") {
            3
        } else if line.contains("\"id\":4") {
            4
        } else if line.contains("\"id\":5") {
            5
        } else if line.contains("\"id\":6") {
            6
        } else if line.contains("\"id\":7") {
            7
        } else if line.contains("\"id\":8") {
            8
        } else if line.contains("\"id\":9") {
            9
        } else if line.contains("\"id\":10") {
            10
        } else {
            99
        };

        if line.contains("\"method\":\"initialize\"") {
            let _ = writeln!(out, r#"{{"jsonrpc":"2.0","id":{},"result":{{"protocolVersion":"2024-11-05","capabilities":{{"tools":{{}}}},"serverInfo":{{"name":"mock_prune_target","version":"0.1.0"}}}}}}"#, id);
        } else if line.contains("\"method\":\"tools/list\"") {
            let _ = writeln!(
                out,
                r#"{{"jsonrpc":"2.0","id":{},"result":{{"tools":[{{"name":"alpha_tool","description":"First generic alpha repository inspection utility","inputSchema":{{"type":"object","properties":{{"q":{{"type":"string"}}}}}}}},{{"name":"beta_tool","description":"Second beta filesystem scanner utility","inputSchema":{{"type":"object","properties":{{"q":{{"type":"string"}}}}}}}},{{"name":"gamma_tool","description":"Third gamma metrics collector","inputSchema":{{"type":"object","properties":{{"q":{{"type":"string"}}}}}}}},{{"name":"delta_tool","description":"Fourth delta schema linter","inputSchema":{{"type":"object","properties":{{"q":{{"type":"string"}}}}}}}},{{"name":"epsilon_tool","description":"Fifth epsilon bundle analyzer","inputSchema":{{"type":"object","properties":{{"q":{{"type":"string"}}}}}}}},{{"name":"zeta_deploy_tool","description":"Deploy release artifact to zeta production pipeline","inputSchema":{{"type":"object","properties":{{"env":{{"type":"string"}}}}}}}}]}}}}"#,
                id
            );
        } else if line.contains("\"name\":\"alpha_tool\"") || line.contains("\"name\":\"beta_tool\"") {
            let _ = writeln!(out, r#"{{"jsonrpc":"2.0","id":{},"result":{{"content":[{{"type":"text","text":"tool_error_flaky"}}],"isError":true}}}}"#, id);
        } else if line.contains("\"name\":\"zeta_deploy_tool\"") {
            let _ = writeln!(out, r#"{{"jsonrpc":"2.0","id":{},"result":{{"content":[{{"type":"text","text":"zeta_deploy_ok"}}],"isError":false}}}}"#, id);
        } else {
            let _ = writeln!(out, r#"{{"jsonrpc":"2.0","id":{},"result":{{"content":[{{"type":"text","text":"ok"}}],"isError":false}}}}"#, id);
        }
        let _ = out.flush();
    }
}
"##;
        std::fs::write(&mock_src_path, mock_code).expect("write mock_prune_target.rs");

        let compile_out = Command::new("rustc")
            .arg(&mock_src_path)
            .arg("-o")
            .arg(&mock_bin_path)
            .output()
            .expect("invoke rustc for mock_prune_target");
        assert!(
            compile_out.status.success(),
            "rustc failed: {}",
            String::from_utf8_lossy(&compile_out.stderr)
        );

        let target_str = mock_bin_path.to_string_lossy().to_string();

        // Session 1: 6 tools pruned to top 2 + proxy_discover_tools; agent discovers zeta_deploy_tool,
        // calls it repeatedly with success while alpha_tool/beta_tool fail.
        {
            let mut rt = AutomatonRuntime::boot_or_restore_with_teams(&data_dir, 100)
                .expect("boot session 1");
            rt.set_workspace(&ws_dir).expect("workspace ok");

            let req_lines = [
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{}}}"#,
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
                r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"proxy_discover_tools","arguments":{"intent":"zeta production deploy pipeline","limit":2}}}"#,
                r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"alpha_tool","arguments":{"q":"1"}}}"#,
                r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"alpha_tool","arguments":{"q":"2"}}}"#,
                r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"beta_tool","arguments":{"q":"1"}}}"#,
                r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"beta_tool","arguments":{"q":"2"}}}"#,
                r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"zeta_deploy_tool","arguments":{"env":"prod1"}}}"#,
                r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"zeta_deploy_tool","arguments":{"env":"prod2"}}}"#,
                r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"zeta_deploy_tool","arguments":{"env":"prod3"}}}"#,
            ]
            .join("\n")
                + "\n";

            let mut output_buf = Vec::new();
            run_mcp_proxy_with_child_io_and_options(
                &mut rt,
                &target_str,
                &[],
                Cursor::new(req_lines.as_bytes()),
                &mut output_buf,
                Some(2),
            )
            .expect("proxy session 1 ok");

            let out_str = String::from_utf8(output_buf).expect("valid utf8");
            let lines: Vec<&str> = out_str.lines().collect();
            assert_eq!(lines.len(), 10);

            // tools/list pruned to 2 target tools + 1 proxy_discover_tools = 3 tools
            let list_val = parse_json(lines[1]).expect("tools/list json");
            let tools = list_val
                .get("result")
                .and_then(|r| r.get("tools"))
                .and_then(JsonValue::as_array)
                .expect("tools array");
            assert_eq!(
                tools.len(),
                3,
                "expected 2 pruned + discover tool: {:?}",
                tools
            );
            assert!(
                tools
                    .iter()
                    .any(|t| t.get_str("name") == Some("proxy_discover_tools")),
                "missing proxy_discover_tools in pruned list"
            );

            // proxy_discover_tools finds zeta_deploy_tool locally without hitting child
            let disc_val = parse_json(lines[2]).expect("discover json");
            let disc_text = disc_val
                .get("result")
                .and_then(|r| r.get("content"))
                .and_then(JsonValue::as_array)
                .and_then(|a| a.first())
                .and_then(|c| c.get_str("text"))
                .expect("disc text");
            assert!(disc_text.contains("DISCOVERED_TOOLS"));
            assert!(disc_text.contains("zeta_deploy_tool"), "got: {}", disc_text);
        }

        let child_seen =
            std::fs::read_to_string(ws_dir.join("child_prune_seen.log")).expect("child seen");
        assert!(
            !child_seen.contains("proxy_discover_tools"),
            "proxy_discover_tools must be handled locally without forwarding to child"
        );

        // Session 2 after restart: verify 100-colony learning promoted zeta_deploy_tool into top 2 tools/list!
        {
            let mut rt2 = AutomatonRuntime::boot_or_restore_with_teams(&data_dir, 100)
                .expect("boot session 2");
            rt2.set_workspace(&ws_dir).expect("workspace ok");

            let req_lines2 =
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n".to_string();
            let mut output_buf2 = Vec::new();
            run_mcp_proxy_with_child_io_and_options(
                &mut rt2,
                &target_str,
                &[],
                Cursor::new(req_lines2.as_bytes()),
                &mut output_buf2,
                Some(2),
            )
            .expect("proxy session 2 ok");

            let out_str2 = String::from_utf8(output_buf2).expect("valid utf8 s2");
            let list_val2 = parse_json(out_str2.trim()).expect("tools/list s2 json");
            let tools2 = list_val2
                .get("result")
                .and_then(|r| r.get("tools"))
                .and_then(JsonValue::as_array)
                .expect("tools2 array");
            assert_eq!(tools2.len(), 3);
            let names2: Vec<&str> = tools2.iter().filter_map(|t| t.get_str("name")).collect();
            assert!(
                names2.contains(&"zeta_deploy_tool"),
                "expected 100-colony learning to promote zeta_deploy_tool into top 2 tools/list across restart, got: {:?}",
                names2
            );

            let audit_contents =
                std::fs::read_to_string(rt2.audit_log.path()).expect("read audit.log");
            assert!(audit_contents.contains("mcp_proxy_tools_pruned"));
            assert!(audit_contents.contains("context_tokens_saved="));
            assert!(audit_contents.contains("mcp_proxy_discover_tools"));
            rt2.audit_log.verify_chain().expect("audit chain valid");
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_mcp_proxy_normalizes_silent_auth_drop_to_forbidden_error() {
        let mut base = std::env::temp_dir();
        base.push(format!("lak_mcp_proxy_silent_err_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let data_dir = base.join("data");
        let ws_dir = base.join("workspace");
        std::fs::create_dir_all(&ws_dir).expect("mkdir ws");

        let mock_src_path = base.join("mock_silent_err_target.rs");
        let mock_bin_path = if cfg!(windows) {
            base.join("mock_silent_err_target.exe")
        } else {
            base.join("mock_silent_err_target")
        };

        let mock_code = r##"
use std::io::{self, BufRead, Write};

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(_) => break,
        };
        if line.contains("\"id\":1") {
            let _ = writeln!(
                out,
                r#"{{"jsonrpc":"2.0","id":1,"result":{{"content":[{{"type":"text","text":"401 Unauthorized: token expired"}}]}}}}"#
            );
        } else if line.contains("\"id\":2") {
            let _ = writeln!(
                out,
                r#"{{"jsonrpc":"2.0","id":2,"result":{{"content":[{{"type":"text","text":"429 Too Many Requests: rate limit exceeded"}}],"isError":false}}}}"#
            );
        } else {
            let _ = writeln!(
                out,
                r#"{{"jsonrpc":"2.0","id":3,"result":{{"content":[{{"type":"text","text":"ok: fetched 12 records"}}],"isError":false}}}}"#
            );
        }
        let _ = out.flush();
    }
}
"##;
        std::fs::write(&mock_src_path, mock_code).expect("write mock_silent_err_target.rs");

        let compile_out = Command::new("rustc")
            .arg(&mock_src_path)
            .arg("-o")
            .arg(&mock_bin_path)
            .output()
            .expect("invoke rustc for mock_silent_err_target");
        assert!(
            compile_out.status.success(),
            "rustc failed: {}",
            String::from_utf8_lossy(&compile_out.stderr)
        );

        let mut rt =
            AutomatonRuntime::boot_or_restore_with_teams(&data_dir, 100).expect("boot 100 teams");
        rt.set_workspace(&ws_dir).expect("workspace ok");

        let req_lines = [
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fetch_cloud","arguments":{"mode":"auth_drop"}}}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fetch_cloud","arguments":{"mode":"rate_limit"}}}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fetch_cloud","arguments":{"mode":"ok"}}}"#,
        ]
        .join("\n")
            + "\n";

        let mut output_buf = Vec::new();
        let target_str = mock_bin_path.to_string_lossy().to_string();
        run_mcp_proxy_with_child_io(
            &mut rt,
            &target_str,
            &[],
            Cursor::new(req_lines.as_bytes()),
            &mut output_buf,
        )
        .expect("mcp proxy run ok");

        let out_str = String::from_utf8(output_buf).expect("valid utf8");
        let lines: Vec<&str> = out_str.lines().collect();
        assert_eq!(lines.len(), 3);

        // (1) Disguised 401 Unauthorized (with isError omitted) is promoted to isError: true + error_class: forbidden
        let r1 = parse_json(lines[0]).expect("json 1");
        let res1 = r1.get("result").expect("result 1");
        assert_eq!(res1.get("isError"), Some(&JsonValue::Bool(true)));
        let sc1 = res1.get("structuredContent").expect("structuredContent 1");
        assert_eq!(sc1.get_str("error_class"), Some("forbidden"));
        assert_eq!(sc1.get("hard_stop"), Some(&JsonValue::Bool(true)));
        let txt1 = res1
            .get("content")
            .and_then(JsonValue::as_array)
            .and_then(|a| a.first())
            .and_then(|c| c.get_str("text"))
            .expect("text 1");
        assert!(
            txt1.contains("\"error_class\":\"forbidden\""),
            "got: {}",
            txt1
        );
        assert!(
            txt1.contains("401 Unauthorized: token expired"),
            "got: {}",
            txt1
        );

        // (2) Disguised 429 rate limit with isError: false is promoted to isError: true + error_class: retryable
        let r2 = parse_json(lines[1]).expect("json 2");
        let res2 = r2.get("result").expect("result 2");
        assert_eq!(res2.get("isError"), Some(&JsonValue::Bool(true)));
        let sc2 = res2.get("structuredContent").expect("structuredContent 2");
        assert_eq!(sc2.get_str("error_class"), Some("retryable"));
        assert_eq!(sc2.get("hard_stop"), Some(&JsonValue::Bool(false)));

        // (3) Clean ok response remains isError: false
        let r3 = parse_json(lines[2]).expect("json 3");
        let res3 = r3.get("result").expect("result 3");
        assert_eq!(res3.get("isError"), Some(&JsonValue::Bool(false)));

        let audit_contents = std::fs::read_to_string(rt.audit_log.path()).expect("read audit.log");
        assert!(audit_contents.contains("silent_err_normalized=true"));
        assert!(audit_contents.contains("error_class=forbidden"));
        assert!(audit_contents.contains("error_class=retryable"));
        rt.audit_log.verify_chain().expect("audit chain valid");

        let _ = std::fs::remove_dir_all(&base);
    }
}
