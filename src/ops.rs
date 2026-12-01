//! Step 7: One-Click IDE Setup (`--setup`, `--wrap-existing`) and Live TUI Dashboard
//! (`--monitor`, `--once`) built purely on Rust `std`.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::mcp::{parse_json, JsonValue};
use crate::persistence::{AuditLog, KernelSnapshot};
use crate::team::{PROB_ACTION_PATHWAYS, PROB_FEATURE_BUCKETS};
use crate::tier::{DEFAULT_TEAM_COUNT, MAX_NODES, TIER_NAME};

const GUARD_SERVER_KEY: &str = "cicada-guard";
const LEGACY_GUARD_SERVER_KEY: &str = "living-automaton-agent-guard";

/// Formats a `JsonValue` with readable 2-space indentation for IDE MCP config files.
pub fn format_json_pretty(val: &JsonValue, indent: usize) -> String {
    let mut out = String::new();
    write_pretty_json(val, indent, &mut out);
    out.push('\n');
    out
}

fn push_indent(out: &mut String, indent: usize) {
    for _ in 0..indent {
        out.push_str("  ");
    }
}

fn write_pretty_json(val: &JsonValue, indent: usize, out: &mut String) {
    match val {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        JsonValue::Number(n) => out.push_str(n),
        JsonValue::Str(_) => out.push_str(&val.to_json_string()),
        JsonValue::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            let all_primitives = items.iter().all(|v| {
                matches!(
                    v,
                    JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) | JsonValue::Str(_)
                )
            });
            if all_primitives && items.len() <= 6 {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    write_pretty_json(item, indent + 1, out);
                }
                out.push(']');
                return;
            }
            out.push_str("[\n");
            for (i, item) in items.iter().enumerate() {
                push_indent(out, indent + 1);
                write_pretty_json(item, indent + 1, out);
                if i + 1 < items.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            push_indent(out, indent);
            out.push(']');
        }
        JsonValue::Object(entries) => {
            if entries.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push_str("{\n");
            for (i, (k, v)) in entries.iter().enumerate() {
                push_indent(out, indent + 1);
                out.push_str(&JsonValue::Str(k.clone()).to_json_string());
                out.push_str(": ");
                write_pretty_json(v, indent + 1, out);
                if i + 1 < entries.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            push_indent(out, indent);
            out.push('}');
        }
    }
}

/// Discovered IDE MCP configuration target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdeConfigTarget {
    pub ide_name: String,
    pub path: PathBuf,
    pub create_if_missing: bool,
}

fn resolve_home_dir() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
}

fn resolve_appdata_dir() -> Option<PathBuf> {
    std::env::var_os("APPDATA").map(PathBuf::from)
}

/// Discovers existing or creatable IDE MCP config files across Windows, macOS, and Linux.
pub fn discover_ide_config_targets(workspace_dir: &Path) -> Vec<IdeConfigTarget> {
    discover_ide_config_targets_with_roots(
        workspace_dir,
        resolve_home_dir().as_deref(),
        resolve_appdata_dir().as_deref(),
    )
}

/// Discovers IDE MCP config files relative to explicit `home_dir` and `appdata_dir` roots.
pub fn discover_ide_config_targets_with_roots(
    workspace_dir: &Path,
    home_dir: Option<&Path>,
    appdata_dir: Option<&Path>,
) -> Vec<IdeConfigTarget> {
    let mut targets = vec![IdeConfigTarget {
        ide_name: "Workspace (.mcp.json)".to_string(),
        path: workspace_dir.join(".mcp.json"),
        create_if_missing: true,
    }];

    if let Some(home) = home_dir {
        let cursor_dir = home.join(".cursor");
        targets.push(IdeConfigTarget {
            ide_name: "Cursor".to_string(),
            path: cursor_dir.join("mcp.json"),
            create_if_missing: cursor_dir.is_dir(),
        });

        // macOS Claude Desktop
        let claude_mac_dir = home
            .join("Library")
            .join("Application Support")
            .join("Claude");
        targets.push(IdeConfigTarget {
            ide_name: "Claude Desktop (macOS)".to_string(),
            path: claude_mac_dir.join("claude_desktop_config.json"),
            create_if_missing: claude_mac_dir.is_dir(),
        });

        // Linux Claude Desktop
        let claude_linux_dir = home.join(".config").join("Claude");
        targets.push(IdeConfigTarget {
            ide_name: "Claude Desktop (Linux)".to_string(),
            path: claude_linux_dir.join("claude_desktop_config.json"),
            create_if_missing: claude_linux_dir.is_dir(),
        });

        // Claude Code global config (only modify if already present)
        targets.push(IdeConfigTarget {
            ide_name: "Claude Code (~/.claude.json)".to_string(),
            path: home.join(".claude.json"),
            create_if_missing: false,
        });

        // Antigravity IDE configs
        let gemini_cfg_dir = home.join(".gemini").join("config");
        targets.push(IdeConfigTarget {
            ide_name: "Antigravity IDE (.gemini/config)".to_string(),
            path: gemini_cfg_dir.join("mcp_config.json"),
            create_if_missing: gemini_cfg_dir.is_dir(),
        });

        let gemini_agy_dir = home.join(".gemini").join("antigravity");
        targets.push(IdeConfigTarget {
            ide_name: "Antigravity IDE (.gemini/antigravity)".to_string(),
            path: gemini_agy_dir.join("mcp_config.json"),
            create_if_missing: gemini_agy_dir.is_dir(),
        });
    }

    if let Some(appdata) = appdata_dir {
        let claude_win_dir = appdata.join("Claude");
        targets.push(IdeConfigTarget {
            ide_name: "Claude Desktop (Windows)".to_string(),
            path: claude_win_dir.join("claude_desktop_config.json"),
            create_if_missing: claude_win_dir.is_dir(),
        });
    }

    targets
}

fn upsert_object_field(entries: &mut Vec<(String, JsonValue)>, key: &str, value: JsonValue) {
    if let Some((_, existing)) = entries.iter_mut().find(|(k, _)| k == key) {
        *existing = value;
    } else {
        entries.push((key.to_string(), value));
    }
}

fn build_guard_server_entry(exe_str: &str, ws_str: &str, data_str: &str) -> JsonValue {
    JsonValue::Object(vec![
        ("command".to_string(), JsonValue::Str(exe_str.to_string())),
        (
            "args".to_string(),
            JsonValue::Array(vec![
                JsonValue::Str("--profile".to_string()),
                JsonValue::Str("agent-guard".to_string()),
                JsonValue::Str("--workspace".to_string()),
                JsonValue::Str(ws_str.to_string()),
                JsonValue::Str("--data-dir".to_string()),
                JsonValue::Str(data_str.to_string()),
                JsonValue::Str("--cmd-timeout".to_string()),
                JsonValue::Str("30".to_string()),
                JsonValue::Str("--mcp-stdio".to_string()),
            ]),
        ),
    ])
}

/// Parses optional `existing_json`, optionally wraps existing non-Cicada MCP servers through
/// `--mcp-proxy` (without double-wrapping), idempotently upserts `cicada-guard`, and returns
/// `(formatted_json, wrapped_count)`.
pub fn inject_or_wrap_mcp_config_json(
    existing_json: Option<&str>,
    exe_path: &Path,
    workspace_dir: &Path,
    data_dir: &Path,
    wrap_existing: bool,
) -> Result<(String, usize), String> {
    let exe_str = exe_path.to_string_lossy().to_string();
    let ws_str = workspace_dir.to_string_lossy().to_string();
    let data_str = data_dir.to_string_lossy().to_string();

    let root_val = match existing_json {
        Some(raw) if !raw.trim().is_empty() => parse_json(raw)?,
        _ => JsonValue::Object(Vec::new()),
    };

    let mut root_entries = match root_val {
        JsonValue::Object(entries) => entries,
        _ => return Err("IDE MCP config root must be a JSON object".to_string()),
    };

    let mut servers_entries = match root_entries
        .iter()
        .find(|(k, _)| k == "mcpServers")
        .map(|(_, v)| v.clone())
    {
        Some(JsonValue::Object(entries)) => entries,
        Some(_) => return Err("`mcpServers` field must be a JSON object".to_string()),
        None => Vec::new(),
    };

    let mut wrapped_count = 0usize;
    if wrap_existing {
        for (name, server_val) in &mut servers_entries {
            if name == GUARD_SERVER_KEY || name == LEGACY_GUARD_SERVER_KEY {
                continue;
            }
            let JsonValue::Object(ref mut props) = server_val else {
                continue;
            };
            let orig_cmd = props
                .iter()
                .find(|(k, _)| k == "command")
                .and_then(|(_, v)| v.as_str())
                .map(ToString::to_string);
            let Some(orig_cmd_str) = orig_cmd else {
                continue;
            };

            let orig_args: Vec<String> = props
                .iter()
                .find(|(k, _)| k == "args")
                .and_then(|(_, v)| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|item| item.as_str().map(ToString::to_string))
                        .collect()
                })
                .unwrap_or_default();

            let already_wrapped =
                orig_cmd_str == exe_str || orig_args.iter().any(|a| a == "--mcp-proxy");
            if already_wrapped {
                continue;
            }

            let mut proxy_args = vec![
                JsonValue::Str("--profile".to_string()),
                JsonValue::Str("agent-guard".to_string()),
                JsonValue::Str("--workspace".to_string()),
                JsonValue::Str(ws_str.clone()),
                JsonValue::Str("--data-dir".to_string()),
                JsonValue::Str(data_str.clone()),
                JsonValue::Str("--mcp-proxy".to_string()),
                JsonValue::Str("--target".to_string()),
                JsonValue::Str(orig_cmd_str),
                JsonValue::Str("--".to_string()),
            ];
            for a in orig_args {
                proxy_args.push(JsonValue::Str(a));
            }

            upsert_object_field(props, "command", JsonValue::Str(exe_str.clone()));
            upsert_object_field(props, "args", JsonValue::Array(proxy_args));
            wrapped_count += 1;
        }
    }

    let guard_entry = build_guard_server_entry(&exe_str, &ws_str, &data_str);
    upsert_object_field(&mut servers_entries, GUARD_SERVER_KEY, guard_entry);
    upsert_object_field(
        &mut root_entries,
        "mcpServers",
        JsonValue::Object(servers_entries),
    );

    Ok((
        format_json_pretty(&JsonValue::Object(root_entries), 0),
        wrapped_count,
    ))
}

/// Per-target result produced by `--setup`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetupTargetOutcome {
    pub ide_name: String,
    pub config_path: PathBuf,
    pub backup_path: Option<PathBuf>,
    pub wrapped_servers: usize,
    pub created_new: bool,
}

/// Complete report returned by `run_one_click_setup`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetupReport {
    pub exe_path: PathBuf,
    pub workspace_dir: PathBuf,
    pub data_dir: PathBuf,
    pub outcomes: Vec<SetupTargetOutcome>,
}

/// Applies one-click setup across `targets`, creating `.bak` backups before updating existing files.
pub fn apply_setup_to_targets(
    targets: &[IdeConfigTarget],
    exe_path: &Path,
    workspace_dir: &Path,
    data_dir: &Path,
    wrap_existing: bool,
) -> Result<SetupReport, String> {
    let mut outcomes = Vec::new();
    for target in targets {
        let exists = target.path.exists();
        if !exists && !target.create_if_missing {
            continue;
        }

        let (existing_content, backup_path) = if exists {
            let raw = fs::read_to_string(&target.path)
                .map_err(|e| format!("setup failed to read `{}`: {}", target.path.display(), e))?;
            let bak = PathBuf::from(format!("{}.bak", target.path.display()));
            fs::write(&bak, &raw)
                .map_err(|e| format!("setup failed to write backup `{}`: {}", bak.display(), e))?;
            (Some(raw), Some(bak))
        } else {
            if let Some(parent) = target.path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent).map_err(|e| {
                        format!("setup failed to mkdir `{}`: {}", parent.display(), e)
                    })?;
                }
            }
            (None, None)
        };

        let (updated_json, wrapped_servers) = inject_or_wrap_mcp_config_json(
            existing_content.as_deref(),
            exe_path,
            workspace_dir,
            data_dir,
            wrap_existing,
        )?;
        fs::write(&target.path, updated_json.as_bytes())
            .map_err(|e| format!("setup failed to write `{}`: {}", target.path.display(), e))?;

        outcomes.push(SetupTargetOutcome {
            ide_name: target.ide_name.clone(),
            config_path: target.path.clone(),
            backup_path,
            wrapped_servers,
            created_new: !exists,
        });
    }

    Ok(SetupReport {
        exe_path: exe_path.to_path_buf(),
        workspace_dir: workspace_dir.to_path_buf(),
        data_dir: data_dir.to_path_buf(),
        outcomes,
    })
}

/// Resolves executable and workspace paths, updates discovered IDE MCP configs, and prints a summary.
pub fn run_one_click_setup(
    workspace_dir: &Path,
    data_dir: &Path,
    wrap_existing: bool,
) -> Result<SetupReport, String> {
    let exe_path =
        std::env::current_exe().map_err(|e| format!("setup current_exe error: {}", e))?;
    let canon_ws = fs::canonicalize(workspace_dir).unwrap_or_else(|_| workspace_dir.to_path_buf());
    let abs_data_dir = if data_dir.is_absolute() {
        data_dir.to_path_buf()
    } else {
        canon_ws.join(data_dir)
    };
    let targets = discover_ide_config_targets(&canon_ws);
    let report =
        apply_setup_to_targets(&targets, &exe_path, &canon_ws, &abs_data_dir, wrap_existing)?;

    println!("Cicada One-Click Setup Complete");
    println!("  Binary:    {}", report.exe_path.display());
    println!("  Workspace: {}", report.workspace_dir.display());
    println!("  Data Dir:  {}", report.data_dir.display());
    println!("  Configured IDEs ({}):", report.outcomes.len());
    for outcome in &report.outcomes {
        let bak_note = outcome
            .backup_path
            .as_ref()
            .map(|b| format!(" (backup: {})", b.display()))
            .unwrap_or_else(|| " (created new)".to_string());
        println!(
            "    - [{}] {}{} [wrapped: {}]",
            outcome.ide_name,
            outcome.config_path.display(),
            bak_note,
            outcome.wrapped_servers
        );
    }
    println!("Restart or refresh your editor to activate Cicada Agent-Guard.");

    Ok(report)
}

/// Aggregated dashboard metrics collected from `audit.log` and `kernel.snap`.
#[derive(Clone, Debug, PartialEq)]
pub struct MonitorSnapshotStats {
    pub data_dir: PathBuf,
    pub tier_name: String,
    pub colony_count: usize,
    pub total_cells: usize,
    pub tick: u64,
    pub free_energy: f32,
    pub layer1_blocks: u64,
    pub layer2_blocks: u64,
    pub total_blocks: u64,
    pub dlp_redactions: u64,
    pub circuit_breaker_trips: u64,
    pub retries_saved: u64,
    pub context_tokens_saved: u64,
    pub estimated_tokens_saved: u64,
    pub top_pathway_summary: String,
    pub audit_entries: u64,
    pub audit_chain_valid: bool,
    pub recent_audit_events: Vec<String>,
}

fn extract_kv_u64(event: &str, key_prefix: &str) -> Option<u64> {
    for tok in event.split_whitespace() {
        if let Some(rest) = tok.strip_prefix(key_prefix) {
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if !digits.is_empty() {
                if let Ok(v) = digits.parse::<u64>() {
                    return Some(v);
                }
            }
        }
    }
    None
}

fn extract_kv_f32(event: &str, key_prefix: &str) -> Option<f32> {
    for tok in event.split_whitespace() {
        if let Some(rest) = tok.strip_prefix(key_prefix) {
            let num: String = rest
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.' || *c == '-')
                .collect();
            if !num.is_empty() {
                if let Ok(v) = num.parse::<f32>() {
                    if v.is_finite() {
                        return Some(v);
                    }
                }
            }
        }
    }
    None
}

/// Collects live telemetry from `audit.log` and `kernel.snap` inside `data_dir`.
pub fn collect_monitor_stats(data_dir: &Path) -> MonitorSnapshotStats {
    let snap_path = data_dir.join("kernel.snap");
    let audit_path = data_dir.join("audit.log");

    let mut colony_count = DEFAULT_TEAM_COUNT;
    let mut total_cells = DEFAULT_TEAM_COUNT * MAX_NODES;
    let mut tick = 0u64;
    let mut snap_tick = 0u64;
    let mut free_energy = 1.0f32;
    let mut layer1_blocks = 0u64;
    let mut layer2_blocks = 0u64;
    let mut retries_saved = 0u64;
    let mut estimated_tokens_saved = 0u64;
    let mut top_pathway_summary = "none yet (booted Tabula Rasa)".to_string();

    if snap_path.exists() {
        if let Ok(snap) = KernelSnapshot::load_from_file(&snap_path) {
            tick = snap.tick;
            snap_tick = snap.tick;
            layer1_blocks = snap.barrier.layer1_blocks;
            layer2_blocks = snap.barrier.layer2_blocks;
            if !snap.shards.is_empty() {
                colony_count = snap.shards.len();
                total_cells = colony_count * MAX_NODES;
                let fe_sum: f32 = snap.shards.iter().map(|s| s.free_energy.free_energy).sum();
                free_energy = fe_sum / (snap.shards.len() as f32);

                let mut best: Option<(usize, usize, usize, u32, u32, f32)> = None;
                for (team_idx, shard) in snap.shards.iter().enumerate() {
                    retries_saved =
                        retries_saved.saturating_add(shard.prob_net.total_retries_saved());
                    estimated_tokens_saved = estimated_tokens_saved
                        .saturating_add(shard.prob_net.total_estimated_tokens_saved());
                    for b in 0..PROB_FEATURE_BUCKETS {
                        for p in 0..PROB_ACTION_PATHWAYS {
                            let t = shard.prob_net.telemetry(b, p);
                            let w = shard.prob_net.weight(b, p);
                            if t.successes > 0 {
                                let better = match best {
                                    None => true,
                                    Some((_, _, _, best_s, best_lat, best_w)) => {
                                        (w > best_w + 0.01)
                                            || ((w - best_w).abs() <= 0.01
                                                && (t.successes > best_s
                                                    || (t.successes == best_s
                                                        && t.avg_latency_ms < best_lat)))
                                    }
                                };
                                if better {
                                    best = Some((team_idx, b, p, t.successes, t.avg_latency_ms, w));
                                }
                            }
                        }
                    }
                }
                if let Some((team_idx, b, p, successes, avg_ms, w)) = best {
                    top_pathway_summary = format!(
                        "colony={} bucket={} pathway={} (ok={}, avg={}ms, w={:.3})",
                        team_idx, b, p, successes, avg_ms, w
                    );
                }
            } else {
                free_energy = snap.free_energy.free_energy;
                retries_saved = snap.prob_net.total_retries_saved();
                estimated_tokens_saved = snap.prob_net.total_estimated_tokens_saved();
            }
        }
    }

    let mut audit_entries = 0u64;
    let mut audit_chain_valid = !audit_path.exists();
    let mut audit_blocked = 0u64;
    let mut audit_l1_blocks = 0u64;
    let mut audit_l2_blocks = 0u64;
    let mut dlp_redactions = 0u64;
    let mut circuit_breaker_trips = 0u64;
    let mut context_tokens_saved = 0u64;
    let mut audit_max_tick = 0u64;
    let mut latest_audit_fe: Option<f32> = None;
    let mut audit_top_pathway: Option<String> = None;
    let mut recent_audit_events = Vec::new();

    if audit_path.exists() {
        if let Ok(log) = AuditLog::open(&audit_path) {
            if let Ok((entries, _)) = log.verify_chain() {
                audit_entries = entries;
                audit_chain_valid = true;
            }
        }
        if let Ok(raw) = fs::read_to_string(&audit_path) {
            let mut parsed_events = Vec::new();
            for raw_line in raw.lines() {
                let line = raw_line.trim();
                if line.is_empty() {
                    continue;
                }
                let mut cols = line.splitn(6, '|');
                let _col_idx = cols.next();
                if let Some(col_tick_str) = cols.next() {
                    if let Ok(t) = col_tick_str.trim().parse::<u64>() {
                        audit_max_tick = audit_max_tick.max(t);
                    }
                }
                let event = line.splitn(6, '|').nth(5).unwrap_or(line).to_string();
                if let Some(ev_tick) = extract_kv_u64(&event, "tick=") {
                    audit_max_tick = audit_max_tick.max(ev_tick);
                }
                if let Some(fe_val) =
                    extract_kv_f32(&event, "fe=").or_else(|| extract_kv_f32(&event, "free_energy="))
                {
                    latest_audit_fe = Some(fe_val);
                }

                let lower = event.to_ascii_lowercase();
                if lower.contains("blocked_l2")
                    || event.contains("BLOCK_L2")
                    || event.contains("Layer 2 policy")
                {
                    audit_l2_blocks = audit_l2_blocks.saturating_add(1);
                    audit_blocked = audit_blocked.saturating_add(1);
                } else if lower.contains("blocked")
                    || event.contains("BLOCK_L1")
                    || event.contains("Layer 1 Law Violation")
                {
                    audit_l1_blocks = audit_l1_blocks.saturating_add(1);
                    audit_blocked = audit_blocked.saturating_add(1);
                }

                if let Some(n) = extract_kv_u64(&event, "dlp_redacted=") {
                    if n > 0 {
                        dlp_redactions = dlp_redactions.saturating_add(n);
                    } else if event.contains("[REDACTED]") {
                        dlp_redactions = dlp_redactions.saturating_add(1);
                    }
                } else if event.contains("dlp_redacted=true") || event.contains("[REDACTED]") {
                    dlp_redactions = dlp_redactions.saturating_add(1);
                }

                if event.contains("INHIBITOR_CIRCUIT_BREAKER") || lower.contains("_inhibited") {
                    circuit_breaker_trips = circuit_breaker_trips.saturating_add(1);
                }
                if let Some(ctx_saved) = extract_kv_u64(&event, "context_tokens_saved=") {
                    context_tokens_saved = context_tokens_saved.saturating_add(ctx_saved);
                }

                if event.contains("exit_code=Some(0)")
                    || event.contains("succeeded=true")
                    || event.contains("ok=true")
                {
                    if let (Some(t), Some(p)) = (
                        extract_kv_u64(&event, "team="),
                        extract_kv_u64(&event, "pathway="),
                    ) {
                        let w = extract_kv_f32(&event, "weight_after=")
                            .or_else(|| extract_kv_f32(&event, "w_after="))
                            .unwrap_or(0.0);
                        audit_top_pathway = Some(format!(
                            "colony={} pathway={} (live audit, w={:.3})",
                            t, p, w
                        ));
                    }
                }

                parsed_events.push(event);
            }
            let start = parsed_events.len().saturating_sub(5);
            recent_audit_events = parsed_events[start..].to_vec();
        }
    }

    tick = tick.max(audit_max_tick);
    if !snap_path.exists() || audit_max_tick > snap_tick {
        if let Some(fe_val) = latest_audit_fe {
            free_energy = fe_val;
        }
    }
    if top_pathway_summary.starts_with("none yet") {
        if let Some(live_top) = audit_top_pathway {
            top_pathway_summary = live_top;
        }
    }

    layer1_blocks = layer1_blocks.max(audit_l1_blocks);
    layer2_blocks = layer2_blocks.max(audit_l2_blocks);
    let barrier_blocks = layer1_blocks.saturating_add(layer2_blocks);
    let total_blocks = barrier_blocks.max(audit_blocked);
    if retries_saved == 0 && circuit_breaker_trips > 0 {
        retries_saved = circuit_breaker_trips;
    }
    if estimated_tokens_saved == 0 && retries_saved > 0 {
        estimated_tokens_saved = retries_saved.saturating_mul(650);
    }
    estimated_tokens_saved = estimated_tokens_saved.saturating_add(context_tokens_saved);

    MonitorSnapshotStats {
        data_dir: data_dir.to_path_buf(),
        tier_name: TIER_NAME.to_string(),
        colony_count,
        total_cells,
        tick,
        free_energy,
        layer1_blocks,
        layer2_blocks,
        total_blocks,
        dlp_redactions,
        circuit_breaker_trips,
        retries_saved,
        context_tokens_saved,
        estimated_tokens_saved,
        top_pathway_summary,
        audit_entries,
        audit_chain_valid,
        recent_audit_events,
    }
}

/// Renders one ANSI-formatted live TUI frame for `--monitor`.
pub fn render_monitor_frame(stats: &MonitorSnapshotStats) -> String {
    let mut out = String::new();
    out.push_str("\x1b[2J\x1b[H");
    out.push_str("\x1b[1;36m========================================================================\x1b[0m\n");
    out.push_str(
        "\x1b[1;37m  CICADA FLIGHT RECORDER  |  LIVE SECURITY & COLONY TELEMETRY\x1b[0m\n",
    );
    out.push_str("\x1b[1;36m========================================================================\x1b[0m\n");
    out.push_str(&format!(
        "  Data Dir : {}\n  Audit Log: {} entries | SHA-256 Chain: {}\n\n",
        stats.data_dir.display(),
        stats.audit_entries,
        if stats.audit_chain_valid {
            "\x1b[1;32mVERIFIED_OK\x1b[0m"
        } else {
            "\x1b[1;31mTAMPER_OR_UNVERIFIED\x1b[0m"
        }
    ));

    out.push_str("\x1b[1;31m[1] SECURITY SHIELD\x1b[0m\n");
    out.push_str(&format!(
        "    Blocked Attacks / Escapes : {} (Layer 1: {}, Layer 2: {})\n\n",
        stats.total_blocks, stats.layer1_blocks, stats.layer2_blocks
    ));

    out.push_str("\x1b[1;33m[2] SECRET REDACTION (DLP)\x1b[0m\n");
    out.push_str(&format!(
        "    [REDACTED] Interceptions  : {}\n\n",
        stats.dlp_redactions
    ));

    out.push_str("\x1b[1;32m[3] CIRCUIT BREAKER & TOKEN SAVINGS\x1b[0m\n");
    out.push_str(&format!(
        "    INHIBITOR_CIRCUIT_BREAKER : {} trips\n    Retries Prevented         : {}\n    Context Pruning Saved     : ~{} tokens\n    Est. LLM Tokens Saved     : ~{}\n\n",
        stats.circuit_breaker_trips,
        stats.retries_saved,
        stats.context_tokens_saved,
        stats.estimated_tokens_saved
    ));

    out.push_str("\x1b[1;35m[4] COLONY TELEMETRY\x1b[0m\n");
    out.push_str(&format!(
        "    Tier / Scale              : {} ({} colonies / {} cells)\n    Tick / Free Energy        : {} / {:.4}\n    Top Learned Pathway       : {}\n\n",
        stats.tier_name,
        stats.colony_count,
        stats.total_cells,
        stats.tick,
        stats.free_energy,
        stats.top_pathway_summary
    ));

    out.push_str("\x1b[1;34m[LATEST 5 AUDIT EVENTS]\x1b[0m\n");
    if stats.recent_audit_events.is_empty() {
        out.push_str("    (no audit events recorded yet)\n");
    } else {
        for (idx, ev) in stats.recent_audit_events.iter().enumerate() {
            out.push_str(&format!("    {}. {}\n", idx + 1, ev));
        }
    }
    out.push_str("\n  Press Ctrl+C to exit monitor.\n");
    out
}

/// Runs `--monitor` dashboard polling `data_dir` every `250ms` (or prints one frame when `once == true`).
pub fn run_monitor(data_dir: &Path, once: bool) -> Result<String, String> {
    let mut stdout = std::io::stdout();
    loop {
        let stats = collect_monitor_stats(data_dir);
        let frame = render_monitor_frame(&stats);
        stdout
            .write_all(frame.as_bytes())
            .and_then(|_| stdout.flush())
            .map_err(|e| format!("monitor stdout error: {}", e))?;
        if once {
            return Ok(frame);
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::AutomatonRuntime;

    #[test]
    fn test_one_click_setup_backup_preserve_idempotent_and_wrap_existing() {
        let mut base = std::env::temp_dir();
        base.push(format!("lak_setup_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);

        let home_dir = base.join("home");
        let appdata_dir = base.join("appdata");
        let ws_dir = base.join("workspace");
        let data_dir = ws_dir.join(".lak-data");
        let cursor_dir = home_dir.join(".cursor");
        let claude_win_dir = appdata_dir.join("Claude");
        fs::create_dir_all(&cursor_dir).expect("mkdir cursor");
        fs::create_dir_all(&claude_win_dir).expect("mkdir claude");
        fs::create_dir_all(&ws_dir).expect("mkdir ws");

        let existing_cfg = r#"{
  "theme": "dark",
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github"],
      "env": {
        "GITHUB_TOKEN": "ghp_existing_token"
      }
    }
  }
}"#;
        let cursor_cfg = cursor_dir.join("mcp.json");
        let claude_cfg = claude_win_dir.join("claude_desktop_config.json");
        fs::write(&cursor_cfg, existing_cfg).expect("write cursor cfg");
        fs::write(&claude_cfg, existing_cfg).expect("write claude cfg");

        let exe_path = base.join("living_automaton_kernel.exe");
        let targets =
            discover_ide_config_targets_with_roots(&ws_dir, Some(&home_dir), Some(&appdata_dir));

        // Pass 1: inject cicada-guard, create .bak, preserve existing `github` + `env` + top-level keys
        let report1 = apply_setup_to_targets(&targets, &exe_path, &ws_dir, &data_dir, false)
            .expect("setup pass 1 ok");
        assert!(report1.outcomes.len() >= 3);

        let cursor_bak = PathBuf::from(format!("{}.bak", cursor_cfg.display()));
        let claude_bak = PathBuf::from(format!("{}.bak", claude_cfg.display()));
        assert_eq!(
            fs::read_to_string(&cursor_bak).expect("cursor bak"),
            existing_cfg
        );
        assert_eq!(
            fs::read_to_string(&claude_bak).expect("claude bak"),
            existing_cfg
        );

        let parsed_after_1 =
            parse_json(&fs::read_to_string(&cursor_cfg).expect("read cursor")).expect("valid json");
        assert_eq!(parsed_after_1.get_str("theme"), Some("dark"));
        let servers_1 = parsed_after_1
            .get("mcpServers")
            .and_then(JsonValue::as_object)
            .expect("mcpServers");
        assert_eq!(servers_1.len(), 2);
        let gh_1 = parsed_after_1
            .get("mcpServers")
            .and_then(|s| s.get("github"))
            .expect("github preserved");
        assert_eq!(gh_1.get_str("command"), Some("npx"));
        assert_eq!(
            gh_1.get("env").and_then(|e| e.get_str("GITHUB_TOKEN")),
            Some("ghp_existing_token")
        );

        // Pass 2: idempotent re-run
        apply_setup_to_targets(&targets, &exe_path, &ws_dir, &data_dir, false)
            .expect("setup pass 2 ok");
        let parsed_after_2 =
            parse_json(&fs::read_to_string(&cursor_cfg).expect("read cursor 2")).expect("json");
        let servers_2 = parsed_after_2
            .get("mcpServers")
            .and_then(JsonValue::as_object)
            .expect("mcpServers 2");
        assert_eq!(servers_2.len(), 2);

        // Pass 3: wrap existing `github` server via --mcp-proxy without losing env
        let report_wrap = apply_setup_to_targets(&targets, &exe_path, &ws_dir, &data_dir, true)
            .expect("setup wrap ok");
        assert!(report_wrap.outcomes.iter().any(|o| o.wrapped_servers == 1));
        let parsed_wrapped =
            parse_json(&fs::read_to_string(&cursor_cfg).expect("read wrapped")).expect("json");
        let gh_wrapped = parsed_wrapped
            .get("mcpServers")
            .and_then(|s| s.get("github"))
            .expect("github wrapped");
        assert_eq!(
            gh_wrapped.get_str("command"),
            Some(exe_path.to_string_lossy().as_ref())
        );
        let gh_args = gh_wrapped
            .get("args")
            .and_then(JsonValue::as_array)
            .expect("wrapped args");
        assert!(gh_args.iter().any(|v| v.as_str() == Some("--mcp-proxy")));
        assert!(gh_args.iter().any(|v| v.as_str() == Some("npx")));
        assert_eq!(
            gh_wrapped
                .get("env")
                .and_then(|e| e.get_str("GITHUB_TOKEN")),
            Some("ghp_existing_token")
        );

        // Pass 4: verify --wrap-existing is idempotent (no double-wrapping)
        let report_wrap_2 = apply_setup_to_targets(&targets, &exe_path, &ws_dir, &data_dir, true)
            .expect("setup wrap 2 ok");
        assert!(report_wrap_2
            .outcomes
            .iter()
            .all(|o| o.wrapped_servers == 0));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_monitor_once_renders_blocks_redactions_circuit_breaker_and_colony_telemetry() {
        let mut base = std::env::temp_dir();
        base.push(format!("lak_monitor_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let data_dir = base.join("data");
        let ws_dir = base.join("ws");

        let mut rt =
            AutomatonRuntime::boot_or_restore_with_teams(&data_dir, 100).expect("boot 100 teams");
        rt.set_workspace(&ws_dir).expect("workspace ok");
        rt.apply_profile("agent-guard").expect("profile ok");

        // Trigger Layer 1 block, DLP redaction audit event, circuit breaker trip, and a fast winning pathway
        let _ = rt.execute_cli_line("pulse text:../secret_escape");
        rt.record_pathway_outcome("fast_cargo_check", 0, false, 300)
            .expect("fail 1");
        rt.record_pathway_outcome("fast_cargo_check", 1, true, 45)
            .expect("win fast");
        let _ = rt.audit_log.append(
            rt.kernel.tick.saturating_add(1),
            "mcp_proxy_call tick=5 team=0 tool=read ok=true dlp_redacted=true output=[REDACTED]",
        );
        let _ = rt.audit_log.append(
            rt.kernel.tick.saturating_add(2),
            "workspace_cmd_inhibited tick=6 strikes=3 cmd=cargo bad INHIBITOR_CIRCUIT_BREAKER",
        );
        rt.checkpoint_snapshot("monitor_test")
            .expect("checkpoint ok");

        let frame = run_monitor(&data_dir, true).expect("monitor --once ok");
        assert!(frame.starts_with("\x1b[2J\x1b[H"));
        assert!(frame.contains("VERIFIED_OK"));
        assert!(frame.contains("100 colonies / 700 cells"));
        assert!(frame.contains("Blocked Attacks / Escapes : 1"));
        assert!(frame.contains("[REDACTED] Interceptions  : 1"));
        assert!(frame.contains("INHIBITOR_CIRCUIT_BREAKER : 1 trips"));
        assert!(frame.contains("Est. LLM Tokens Saved     : ~650"));
        assert!(frame.contains("INHIBITOR_CIRCUIT_BREAKER"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_monitor_live_audit_fallback_and_workspace_dlp_counting() {
        let mut base = std::env::temp_dir();
        base.push(format!("lak_monitor_live_fallback_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let data_dir = base.join("data");
        let ws_dir = base.join("ws");

        let mut rt = AutomatonRuntime::boot_or_restore(&data_dir).expect("boot ok");
        rt.set_workspace(&ws_dir).expect("workspace ok");
        rt.apply_profile("agent-guard").expect("profile ok");

        rt.write_workspace_file(
            ".env.local",
            b"STRIPE=sk_live_99999999\nGH=ghp_1234567890abcdef\n",
        )
        .expect("write secret file");
        let redacted = rt
            .read_workspace_file_redacted(".env.local")
            .expect("redacted read ok");
        assert!(!redacted.contains("sk_live_99999999"));
        assert!(!redacted.contains("ghp_1234567890abcdef"));

        // Trigger Layer 1 block and verify silent snapshot + live audit fallback even if kernel.snap is absent
        assert!(rt.write_workspace_file("../escape.txt", b"bad").is_err());
        let snap_after_block = collect_monitor_stats(&data_dir);
        assert_eq!(snap_after_block.dlp_redactions, 2);
        assert!(snap_after_block.layer1_blocks >= 1);

        // Simulate missing/unflushed kernel.snap + run a command to advance tick & free_energy in audit.log
        let _ = fs::remove_file(&rt.snapshot_path);
        let _ = rt
            .audit_log
            .append(9, "workspace_cmd tick=9 team=0 pathway=1 exit_code=Some(0) dlp_redacted=1 weight_after=0.4400 fe=0.8125 cmd=cargo --version");
        let _ = fs::remove_file(&rt.snapshot_path);

        let stats = collect_monitor_stats(&data_dir);
        assert_eq!(stats.dlp_redactions, 3);
        assert_eq!(stats.layer1_blocks, 1);
        assert_eq!(stats.total_blocks, 1);
        assert_eq!(stats.tick, 9);
        assert!((stats.free_energy - 0.8125).abs() < 1e-4);
        assert!(stats.top_pathway_summary.contains("colony=0 pathway=1"));

        let frame = run_monitor(&data_dir, true).expect("monitor --once ok");
        assert!(frame.contains("Blocked Attacks / Escapes : 1 (Layer 1: 1, Layer 2: 0)"));
        assert!(frame.contains("[REDACTED] Interceptions  : 3"));
        assert!(frame.contains("Tick / Free Energy        : 9 / 0.8125"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_monitor_tracks_context_pruning_tokens_saved() {
        let mut base = std::env::temp_dir();
        base.push(format!("lak_monitor_ctx_pruning_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let data_dir = base.join("data");

        let mut rt = AutomatonRuntime::boot_or_restore_with_teams(&data_dir, 100).expect("boot");
        rt.audit_log
            .append(
                1,
                "workspace_inject_skills tick=1 team=3 bucket=2 selected=2/6 context_tokens_saved=420 dlp_redacted=0",
            )
            .expect("append skill event");
        rt.audit_log
            .append(
                2,
                "mcp_proxy_tools_pruned tick=2 kept=6/24 context_tokens_saved=380",
            )
            .expect("append proxy prune event");

        let stats = collect_monitor_stats(&data_dir);
        assert_eq!(stats.context_tokens_saved, 800);
        assert!(stats.estimated_tokens_saved >= 800);

        let frame = run_monitor(&data_dir, true).expect("monitor --once ok");
        assert!(frame.contains("Context Pruning Saved     : ~800 tokens"));
        assert!(frame.contains("Est. LLM Tokens Saved     : ~800"));

        let _ = fs::remove_dir_all(&base);
    }
}
