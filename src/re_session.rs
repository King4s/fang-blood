use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use fang::json::{parse_json, JsonValue};

use crate::re_bridge::ReConfig;

/// Persistent stdio JSON-RPC 2.0 MCP client session that runs `initialize` once,
/// serves multiple `tools/call` requests, and cleanly closes stdin + reaps child on Drop.
pub struct McpClientSession {
    cmd_label: String,
    child: Child,
    stdin: Option<ChildStdin>,
    reader: BufReader<ChildStdout>,
    next_id: i64,
}

impl McpClientSession {
    pub fn spawn(
        cmd_path: &str,
        args: &[String],
        env_vars: &[(&str, &str)],
    ) -> Result<Self, String> {
        let mut cmd = Command::new(cmd_path);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        for (k, v) in env_vars {
            cmd.env(k, v);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to spawn MCP server '{}': {}", cmd_path, e))?;
        let stdin = child.stdin.take().ok_or("failed to open child stdin")?;
        let stdout = child.stdout.take().ok_or("failed to open child stdout")?;
        let mut session = Self {
            cmd_label: cmd_path.to_string(),
            child,
            stdin: Some(stdin),
            reader: BufReader::new(stdout),
            next_id: 2,
        };

        let init_req = JsonValue::obj(vec![
            ("jsonrpc", JsonValue::Str("2.0".into())),
            ("id", JsonValue::Int(1)),
            ("method", JsonValue::Str("initialize".into())),
            (
                "params",
                JsonValue::obj(vec![
                    ("protocolVersion", JsonValue::Str("2024-11-05".into())),
                    ("capabilities", JsonValue::obj(vec![])),
                    (
                        "clientInfo",
                        JsonValue::obj(vec![
                            ("name", JsonValue::Str("fang-blood".into())),
                            ("version", JsonValue::Str(env!("CARGO_PKG_VERSION").into())),
                        ]),
                    ),
                ]),
            ),
        ]);
        session.send(&init_req)?;
        let _ = session.read_response_id(1)?;
        let note = JsonValue::obj(vec![
            ("jsonrpc", JsonValue::Str("2.0".into())),
            ("method", JsonValue::Str("notifications/initialized".into())),
        ]);
        session.send(&note)?;
        Ok(session)
    }

    fn send(&mut self, msg: &JsonValue) -> Result<(), String> {
        let stdin = self
            .stdin
            .as_mut()
            .ok_or_else(|| format!("MCP session '{}' is closed", self.cmd_label))?;
        let line = format!("{}\n", msg.to_json());
        stdin
            .write_all(line.as_bytes())
            .and_then(|_| stdin.flush())
            .map_err(|e| format!("failed writing to '{}': {}", self.cmd_label, e))
    }

    fn read_response_id(&mut self, target_id: i64) -> Result<JsonValue, String> {
        let mut line = String::new();
        loop {
            line.clear();
            let n = self
                .reader
                .read_line(&mut line)
                .map_err(|e| format!("failed reading '{}': {}", self.cmd_label, e))?;
            if n == 0 {
                return Err(format!(
                    "MCP server '{}' closed stdout before id={}",
                    self.cmd_label, target_id
                ));
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(parsed) = parse_json(trimmed) else {
                continue;
            };
            if let Some(JsonValue::Int(id)) = parsed.get("id") {
                if *id == target_id {
                    return Ok(parsed);
                }
            }
        }
    }

    pub fn call_tool(&mut self, tool_name: &str, args: JsonValue) -> Result<JsonValue, String> {
        let id = self.next_id;
        self.next_id += 1;
        let req = JsonValue::obj(vec![
            ("jsonrpc", JsonValue::Str("2.0".into())),
            ("id", JsonValue::Int(id)),
            ("method", JsonValue::Str("tools/call".into())),
            (
                "params",
                JsonValue::obj(vec![
                    ("name", JsonValue::Str(tool_name.to_string())),
                    ("arguments", args),
                ]),
            ),
        ]);
        self.send(&req)?;
        let resp = self.read_response_id(id)?;
        Ok(extract_mcp_payload(&resp))
    }
}

impl Drop for McpClientSession {
    fn drop(&mut self) {
        self.stdin.take();
        for _ in 0..20 {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn extract_mcp_payload(resp: &JsonValue) -> JsonValue {
    if let Some(err) = resp.get("error") {
        return JsonValue::obj(vec![("error", err.clone())]);
    }
    let Some(result) = resp.get("result") else {
        return resp.clone();
    };
    if let Some(sc) = result.get("structuredContent") {
        return sc.clone();
    }
    if let Some(JsonValue::Array(content)) = result.get("content") {
        if let Some(first) = content.first() {
            if let Some(text) = first.get("text").and_then(|v| v.as_str()) {
                if let Ok(parsed) = parse_json(text) {
                    return parsed;
                }
                return JsonValue::Str(text.to_string());
            }
        }
    }
    result.clone()
}

/// Lazy persistent pool reusing one `zword-mcp` session (full tool surface,
/// no `--tools compact` so `analyze_function` & `emulate_function` work natively)
/// and one `rea mcp` session (preserving `open_binary` across calls).
#[derive(Default)]
pub struct PersistentRePool {
    zword_store: Option<String>,
    zword: Option<McpClientSession>,
    rea: Option<McpClientSession>,
}

impl PersistentRePool {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn zword_session(
        &mut self,
        cfg: &ReConfig,
        store_dir: &str,
    ) -> Result<&mut McpClientSession, String> {
        let needs_spawn = self.zword.is_none()
            || self.zword_store.as_deref() != Some(store_dir);
        if needs_spawn {
            self.zword = None;
            let args = vec![
                "--store".into(),
                store_dir.to_string(),
                "--allow-path-open".into(),
                "--structured-content".into(),
            ];
            let mut env_vars: Vec<(&str, &str)> = Vec::new();
            if let Some(sd) = &cfg.state_dir {
                env_vars.push(("ZWORD_STATE_DIR", sd.as_str()));
            }
            let session = McpClientSession::spawn(&cfg.zword_mcp_cmd, &args, &env_vars)?;
            self.zword_store = Some(store_dir.to_string());
            self.zword = Some(session);
        }
        Ok(self.zword.as_mut().unwrap())
    }

    pub fn rea_session(&mut self, cfg: &ReConfig) -> Result<&mut McpClientSession, String> {
        if self.rea.is_none() {
            let entry = cfg
                .rea_entry
                .as_deref()
                .ok_or("REA_ENTRY_SCRIPT is not set (point it to rea-zword/scripts/rea.mjs)")?;
            let args = vec![entry.to_string(), "mcp".into()];
            let mut env_vars: Vec<(&str, &str)> = vec![("REA_ANALYSIS_PROVIDER", "zword")];
            if cfg.zword_cmd != "zword.exe" && cfg.zword_cmd != "zword" {
                env_vars.push(("REA_ZWORD_COMMAND", cfg.zword_cmd.as_str()));
            }
            if cfg.zword_mcp_cmd != "zword-mcp.exe" && cfg.zword_mcp_cmd != "zword-mcp" {
                env_vars.push(("REA_ZWORD_MCP_COMMAND", cfg.zword_mcp_cmd.as_str()));
            }
            if let Some(s) = &cfg.store_dir {
                env_vars.push(("REA_ZWORD_STORE_DIR", s.as_str()));
            }
            if let Some(s) = &cfg.state_dir {
                env_vars.push(("ZWORD_STATE_DIR", s.as_str()));
            }
            self.rea = Some(McpClientSession::spawn("node", &args, &env_vars)?);
        }
        Ok(self.rea.as_mut().unwrap())
    }

    pub fn is_zword_alive(&self) -> bool {
        self.zword.is_some()
    }

    pub fn is_rea_alive(&self) -> bool {
        self.rea.is_some()
    }
}
