#![forbid(unsafe_code)]
//! CLI (`--cli`) and TCP Server (`--serve <addr>`) entrypoint for the Living Automaton Kernel.

use std::path::PathBuf;

use living_automaton_kernel::mcp::{run_mcp_proxy_with_options, run_mcp_stdio};
use living_automaton_kernel::ops::{run_monitor, run_one_click_setup};
use living_automaton_kernel::ports::DEFAULT_CMD_TIMEOUT_SECS;
use living_automaton_kernel::runtime::AutomatonRuntime;
use living_automaton_kernel::tier::{
    validate_team_count, DEFAULT_TEAM_COUNT, MAX_NODES, TIER_NAME,
};

struct CliArgs {
    cli_mode: bool,
    mcp_stdio_mode: bool,
    mcp_proxy_mode: bool,
    prune_tools: Option<usize>,
    setup_mode: bool,
    wrap_existing: bool,
    monitor_mode: bool,
    monitor_once: bool,
    proxy_target_bin: Option<String>,
    proxy_target_args: Vec<String>,
    serve_addr: Option<String>,
    data_dir: PathBuf,
    workspace_dir: Option<PathBuf>,
    profile: Option<String>,
    inline_cmds: Vec<String>,
    allow_bins: Vec<String>,
    allow_unsafe_shell: bool,
    cmd_timeout_secs: u64,
    team_count: usize,
    api_key: Option<String>,
}

fn parse_args() -> CliArgs {
    let mut cli_mode = false;
    let mut mcp_stdio_mode = false;
    let mut mcp_proxy_mode = false;
    let mut prune_tools: Option<usize> = None;
    let mut setup_mode = false;
    let mut wrap_existing = false;
    let mut monitor_mode = false;
    let mut monitor_once = false;
    let mut proxy_target_bin: Option<String> = None;
    let mut proxy_target_args: Vec<String> = Vec::new();
    let mut serve_addr: Option<String> = None;
    let mut data_dir = PathBuf::from(".cicada");
    let mut workspace_dir: Option<PathBuf> = None;
    let mut profile: Option<String> = None;
    let mut inline_cmds: Vec<String> = Vec::new();
    let mut allow_bins: Vec<String> = Vec::new();
    let mut allow_unsafe_shell = false;
    let mut cmd_timeout_secs: u64 = DEFAULT_CMD_TIMEOUT_SECS;
    let mut team_count: usize = DEFAULT_TEAM_COUNT;
    let mut api_key: Option<String> = None;

    let mut args = std::env::args().skip(1).peekable();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--cli" => cli_mode = true,
            "--mcp-stdio" => mcp_stdio_mode = true,
            "--mcp-proxy" => mcp_proxy_mode = true,
            "--prune-tools" => {
                let mut top_k = 6usize;
                if let Some(next) = args.peek() {
                    if !next.starts_with('-') {
                        match next.parse::<usize>() {
                            Ok(parsed) if parsed >= 1 => {
                                top_k = parsed;
                                let _ = args.next();
                            }
                            Ok(_) | Err(_) => {
                                if next.chars().all(|c| c.is_ascii_digit()) {
                                    eprintln!(
                                        "FATAL_PRUNE_ERROR: invalid --prune-tools value `{}` (must be >= 1)",
                                        next
                                    );
                                    std::process::exit(1);
                                }
                            }
                        }
                    }
                }
                prune_tools = Some(top_k);
            }
            "--setup" => setup_mode = true,
            "--wrap-existing" => wrap_existing = true,
            "--monitor" => monitor_mode = true,
            "--once" => monitor_once = true,
            "--target" => {
                if let Some(target_spec) = args.next() {
                    let mut parts = target_spec.split_whitespace();
                    if let Some(bin) = parts.next() {
                        proxy_target_bin = Some(bin.to_string());
                        for extra in parts {
                            proxy_target_args.push(extra.to_string());
                        }
                    }
                }
            }
            "--" => {
                let mut rest = args.collect::<Vec<String>>();
                if proxy_target_bin.is_none() && !rest.is_empty() {
                    proxy_target_bin = Some(rest.remove(0));
                }
                proxy_target_args.extend(rest);
                break;
            }
            "--serve" => {
                if let Some(addr) = args.next() {
                    serve_addr = Some(addr);
                }
            }
            "--data-dir" => {
                if let Some(dir) = args.next() {
                    data_dir = PathBuf::from(dir);
                }
            }
            "--workspace" => {
                if let Some(dir) = args.next() {
                    workspace_dir = Some(PathBuf::from(dir));
                }
            }
            "--profile" => {
                if let Some(p) = args.next() {
                    profile = Some(p);
                }
            }
            "--cmd" => {
                if let Some(c) = args.next() {
                    inline_cmds.push(c);
                }
            }
            "--allow-bin" => {
                if let Some(bins) = args.next() {
                    allow_bins.push(bins);
                }
            }
            "--allow-unsafe-shell" => allow_unsafe_shell = true,
            "--cmd-timeout" => {
                if let Some(secs_str) = args.next() {
                    match secs_str.parse::<u64>() {
                        Ok(secs) if secs >= 1 => cmd_timeout_secs = secs,
                        _ => {
                            eprintln!(
                                "FATAL_TIMEOUT_ERROR: invalid --cmd-timeout value `{}` (must be >= 1)",
                                secs_str
                            );
                            std::process::exit(1);
                        }
                    }
                }
            }
            "--teams" => {
                if let Some(t) = args.next() {
                    match t.parse::<usize>() {
                        Ok(parsed) => match validate_team_count(parsed) {
                            Ok(valid) => team_count = valid,
                            Err(e) => {
                                eprintln!("FATAL_TIER_ERROR: {}", e);
                                std::process::exit(1);
                            }
                        },
                        Err(_) => {
                            eprintln!("FATAL_TIER_ERROR: invalid --teams value `{}`", t);
                            std::process::exit(1);
                        }
                    }
                }
            }
            "--api-key" => {
                if let Some(k) = args.next() {
                    api_key = Some(k);
                }
            }
            "--help" | "-h" => {
                println!(
                    "Cicada v{} ({}) teams={} total_cells={} MAX_NODES={}\nUsage: cicada [--setup [--wrap-existing]] [--monitor [--once]] [--profile <agent-guard|standard>] [--data-dir <dir>] [--workspace <project_dir>] [--teams <N>] [--allow-bin <bins>] [--allow-unsafe-shell] [--cmd-timeout <secs>] [--api-key <token>] [--cli] [--mcp-stdio] [--mcp-proxy [--prune-tools [K]] [--target <bin>] [-- <cmd> <args...>]] [--serve <addr>] [--cmd <command>]\nEnv: CICADA_API_KEY=<token> (or legacy LAK_API_KEY=<token>; recommended fallback when --api-key is omitted, avoiding process-list exposure)",
                    env!("CARGO_PKG_VERSION"),
                    TIER_NAME,
                    DEFAULT_TEAM_COUNT,
                    DEFAULT_TEAM_COUNT * MAX_NODES,
                    MAX_NODES
                );
                std::process::exit(0);
            }
            _ => {}
        }
    }

    CliArgs {
        cli_mode,
        mcp_stdio_mode,
        mcp_proxy_mode,
        prune_tools,
        setup_mode,
        wrap_existing,
        monitor_mode,
        monitor_once,
        proxy_target_bin,
        proxy_target_args,
        serve_addr,
        data_dir,
        workspace_dir,
        profile,
        inline_cmds,
        allow_bins,
        allow_unsafe_shell,
        cmd_timeout_secs,
        team_count,
        api_key,
    }
}

fn main() {
    let CliArgs {
        cli_mode,
        mcp_stdio_mode,
        mcp_proxy_mode,
        prune_tools,
        setup_mode,
        wrap_existing,
        monitor_mode,
        monitor_once,
        proxy_target_bin,
        proxy_target_args,
        serve_addr,
        data_dir,
        workspace_dir,
        profile,
        inline_cmds,
        allow_bins,
        allow_unsafe_shell,
        cmd_timeout_secs,
        team_count,
        api_key,
    } = parse_args();

    if setup_mode {
        let ws = workspace_dir
            .clone()
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
        if let Err(e) = run_one_click_setup(&ws, &data_dir, wrap_existing) {
            eprintln!("SETUP_ERROR: {}", e);
            std::process::exit(1);
        }
        return;
    }

    if monitor_mode {
        if let Err(e) = run_monitor(&data_dir, monitor_once) {
            eprintln!("MONITOR_ERROR: {}", e);
            std::process::exit(1);
        }
        return;
    }

    let mut runtime = match AutomatonRuntime::boot_or_restore_with_teams(&data_dir, team_count) {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("FATAL_BOOT_ERROR: {}", e);
            std::process::exit(1);
        }
    };
    let env_api_key = std::env::var("CICADA_API_KEY")
        .ok()
        .or_else(|| std::env::var("LAK_API_KEY").ok());
    let resolved_api_key = AutomatonRuntime::resolve_api_key(api_key, env_api_key);
    runtime.set_api_key(resolved_api_key);
    if let Some(ref prof) = profile {
        if let Err(e) = runtime.apply_profile(prof) {
            eprintln!("FATAL_PROFILE_ERROR: {}", e);
            std::process::exit(1);
        }
    }
    if let Err(e) = runtime.set_cmd_timeout_secs(cmd_timeout_secs) {
        eprintln!("FATAL_TIMEOUT_ERROR: {}", e);
        std::process::exit(1);
    }
    runtime
        .tools
        .process_adapter
        .set_allow_unsafe_shell(allow_unsafe_shell);

    if let Some(ws_dir) = &workspace_dir {
        if let Err(e) = runtime.set_workspace(ws_dir) {
            eprintln!("FATAL_WORKSPACE_ERROR: {}", e);
            std::process::exit(1);
        }
    }

    for bins_csv in &allow_bins {
        if let Err(e) = runtime
            .tools
            .process_adapter
            .register_binaries_csv(bins_csv)
        {
            eprintln!("FATAL_ALLOW_BIN_ERROR: {}", e);
            std::process::exit(1);
        }
        let _ = runtime.audit_log.append(
            runtime.kernel.tick,
            &format!("allow_bin registered={}", bins_csv),
        );
    }

    if !inline_cmds.is_empty() {
        for cmd in &inline_cmds {
            let (out, should_exit) = runtime.execute_cli_line(cmd);
            if !out.is_empty() {
                println!("{}", out);
            }
            if should_exit {
                return;
            }
        }
        return;
    }

    if let Some(addr) = serve_addr {
        if let Err(e) = runtime.run_tcp_server(&addr) {
            eprintln!("SERVE_ERROR: {}", e);
            std::process::exit(1);
        }
        return;
    }

    if mcp_proxy_mode {
        let Some(target_bin) = proxy_target_bin else {
            eprintln!(
                "FATAL_PROXY_ERROR: --mcp-proxy requires --target <binary> or -- <command> [args...]"
            );
            std::process::exit(1);
        };
        if let Err(e) =
            run_mcp_proxy_with_options(&mut runtime, &target_bin, &proxy_target_args, prune_tools)
        {
            eprintln!("MCP_PROXY_ERROR: {}", e);
            std::process::exit(1);
        }
        return;
    }

    if mcp_stdio_mode {
        if let Err(e) = run_mcp_stdio(&mut runtime) {
            eprintln!("MCP_STDIO_ERROR: {}", e);
            std::process::exit(1);
        }
        return;
    }

    if cli_mode {
        if let Err(e) = runtime.run_cli_stdio() {
            eprintln!("CLI_ERROR: {}", e);
            std::process::exit(1);
        }
        return;
    }

    // Default cold-boot status line when invoked with no flags
    let (status_line, _) = runtime.execute_cli_line("status");
    println!("{}", status_line);
}
