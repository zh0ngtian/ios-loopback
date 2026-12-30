mod ax;
mod daemon;
mod mcp;
mod tunnel;
mod ui;

use daemon::{ensure_daemon_running, run_daemon, send_daemon_request, socket_path};
use serde_json::{Value, json};
use std::{env, process};
use tokio::net::UnixStream;
use tunnel::{check_pairing_file_info, probe_unauthenticated, resolve_endpoint, resolve_pairing_file};

fn print_usage() {
    println!(
        r#"ios-loopback {} — Persistent Remote Pairing + RSD toolchain for on-device iOS agents

USAGE:
  ios-loopback [--host IP] [--port PORT] [--pair FILE] <COMMAND> [ARGS...]

CONNECTION & HEALTH:
  doctor                          Check pairing file, loopback TCP/RPPairing handshake, and daemon
  connect [--retry-secs N] [--force]
                                  Start persistent daemon and connect TLS-PSK + RSD tunnel
  status                          Probe live persistent tunnel (does not reconnect)
  disconnect                      Close tunnel and stop background daemon
  services [--filter SUBSTR]      List discovered RSD services

READ-ONLY DIAGNOSTICS (no DDI required):
  info                            Device metadata and battery summary (Lockdown)
  battery                         Hardware battery health / cycle count (DiagnosticsRelay)
  apps [--type User|System|Any] [--filter SUBSTR]
                                  List installed applications (InstallationProxy)
  profiles                        List installed provisioning profiles (Misagent)
  syslog [--lines N] [--timeout S]
                                  Stream recent syslog lines (SyslogRelay)

APP & FILE MANAGEMENT (no DDI required):
  install <IPA> --yes             Upload via AFC and install signed IPA
  uninstall <BUNDLE_ID> --yes     Uninstall application
  afc ls [PATH]                   List media partition directory
  afc get <REMOTE> <LOCAL>        Download file from media partition
  afc put <LOCAL> <REMOTE>        Upload file to media partition
  sandbox ls <BUNDLE_ID> [PATH] [--documents]
                                  List app sandbox via HouseArrest
  sandbox get <BUNDLE_ID> <REMOTE> <LOCAL> [--documents]
                                  Download file from app sandbox via HouseArrest

DEVELOPER SERVICES (requires Developer Mode + mounted DDI):
  screenshot <OUT.png>            Capture fast PNG screenshot (screencaptureservice, fallback DVT)
  location set <LAT> <LON>        Simulate GPS coordinates system-wide
  location clear                  Restore real GPS location
  launch <BUNDLE_ID> [--kill-existing]
                                  Launch app via DVT ProcessControl

UI AUTOMATION (watermark-free, no XCUITest / no passcode prompt; requires mounted DDI):
  ui tree [--full] [--visible-only] [--offscreen] [--all-apps] [--filter SUBSTR] [--role ROLE] [--max-elements N] [--timeout-ms N] [--fallback-png OUT]
                                  Read structured accessibility tree (~1.1s 1st pass, ~1.4s --full)
  ui find <TEXT> [--role ROLE] [--exact] [--refresh] [--timeout-ms N]
                                  Find element in cached/fresh tree (exact & in_view first, returns alternatives)
  ui ask <ID> <ATTR>              Query one element attribute (~20-60ms, bypasses 1.1s debounce)
  ui tap (<X> <Y> | --id <ID> | --text <TEXT>) [--role ROLE] [--ax] [--hold-ms N] [--double]
                                  Synthetic touch (~60-100ms warm) or --ax native Press (~30-60ms)
  ui action <ID> <press|scroll_down|scroll_up>
                                  Invoke native AXPTranslator action (zero displayservice overhead)
  ui page <down|up|left|right> [--distance F] [--no-read] [--timeout-ms N]
                                  Controlled 2/3-screen scroll (no momentum) with moved/at_end detection
  ui swipe <X1> <Y1> <X2> <Y2> [--duration-ms N] [--flick]
                                  Smooth touch drag (default Place, or --flick for momentum scroll)
  ui type <TEXT> [--clear] [--submit]
                                  Paste UTF-8 text via PasteboardService + Cmd+V (--clear does Cmd+A+Backspace first)
  ui key <COMBO>                  Send HID key combo (e.g. return, backspace, cmd+a, cmd+v)
  ui button <home|lock|vol_up|vol_down> [--hold-ms N]
                                  Press hardware button via Indigo HID
  ui clipboard <get | set TEXT>   Read or write device general clipboard (~50ms)
  ui stop                         Close keep-alive displayservice media stream and AX subscription

DAEMON & MCP:
  daemon                          Run persistent tunnel daemon in foreground
  mcp                             Run JSON-RPC 2.0 STDIO MCP server
"#,
        env!("CARGO_PKG_VERSION")
    );
}

async fn run_cli() -> Result<(), String> {
    let mut args: Vec<String> = env::args().skip(1).collect();
    let mut host: Option<String> = None;
    let mut port: Option<u16> = None;
    let mut pair: Option<String> = None;
    let mut usb = false;

    // Extract global flags appearing before the subcommand.
    let idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--usb" => {
                usb = true;
                args.drain(idx..=idx);
            }
            "--host" => {
                if idx + 1 >= args.len() {
                    return Err("--host requires a value".into());
                }
                host = Some(args[idx + 1].clone());
                args.drain(idx..=idx + 1);
            }
            "--port" => {
                if idx + 1 >= args.len() {
                    return Err("--port requires a value".into());
                }
                port = Some(
                    args[idx + 1]
                        .parse()
                        .map_err(|e| format!("invalid --port: {e}"))?,
                );
                args.drain(idx..=idx + 1);
            }
            "--pair" => {
                if idx + 1 >= args.len() {
                    return Err("--pair requires a path".into());
                }
                pair = Some(args[idx + 1].clone());
                args.drain(idx..=idx + 1);
            }
            _ => break,
        }
    }

    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return Ok(());
    }
    if matches!(args[0].as_str(), "-V" | "--version" | "version") {
        println!("ios-loopback {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    let cmd = args[0].as_str();
    let rest = &args[1..];

    match cmd {
        "daemon" => return run_daemon().await,
        "mcp" => return mcp::run_mcp_stdio().await,
        "doctor" => {
            let addr = resolve_endpoint(host.as_deref(), port)?;
            let pairing_info = match resolve_pairing_file(pair.as_deref()) {
                Ok(p) => check_pairing_file_info(&p),
                Err(e) => json!({ "found": false, "error": e }),
            };
            let probe = probe_unauthenticated(addr, 4).await;
            let sock = socket_path();
            let daemon_status = if UnixStream::connect(&sock).await.is_ok() {
                send_daemon_request(&sock, &json!({ "op": "status" }))
                    .await
                    .unwrap_or_else(|e| json!({ "ok": false, "error": e }))
            } else {
                json!({ "running": false })
            };
            let report = json!({
                "endpoint": addr.to_string(),
                "pairing": pairing_info,
                "loopback_probe": probe,
                "daemon": daemon_status,
            });
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
            return Ok(());
        }
        "disconnect" => {
            let sock = socket_path();
            if UnixStream::connect(&sock).await.is_ok() {
                let resp = send_daemon_request(&sock, &json!({ "op": "shutdown" })).await?;
                println!("{}", serde_json::to_string_pretty(&resp).unwrap());
            } else {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({ "ok": true, "data": { "stopped": true, "was_running": false } }))
                        .unwrap()
                );
            }
            return Ok(());
        }
        "status" => {
            let sock = socket_path();
            if UnixStream::connect(&sock).await.is_ok() {
                let resp = send_daemon_request(&sock, &json!({ "op": "status" })).await?;
                println!("{}", serde_json::to_string_pretty(&resp).unwrap());
            } else {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({ "ok": true, "data": { "connected": false, "daemon_running": false } }))
                        .unwrap()
                );
            }
            return Ok(());
        }
        _ => {}
    }

    // Build daemon RPC payload for all session-backed commands.
    let mut req: Value = match cmd {
        "connect" => {
            let mut retry_secs = 0u64;
            let mut force = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--retry-secs" => {
                        retry_secs = rest
                            .get(i + 1)
                            .ok_or("--retry-secs requires seconds")?
                            .parse()
                            .map_err(|e| format!("invalid --retry-secs: {e}"))?;
                        i += 2;
                    }
                    "--force" => {
                        force = true;
                        i += 1;
                    }
                    other => return Err(format!("unknown connect flag: {other}")),
                }
            }
            json!({ "op": "connect", "retry_secs": retry_secs, "force": force })
        }
        "services" => {
            let mut filter = None;
            let mut i = 0;
            while i < rest.len() {
                if rest[i] == "--filter" {
                    filter = Some(rest.get(i + 1).ok_or("--filter requires value")?.clone());
                    i += 2;
                } else {
                    return Err(format!("unknown services flag: {}", rest[i]));
                }
            }
            json!({ "op": "services", "filter": filter })
        }
        "info" => json!({ "op": "info" }),
        "battery" => json!({ "op": "battery" }),
        "profiles" => json!({ "op": "profiles" }),
        "apps" => {
            let mut app_type = Some("User".to_string());
            let mut filter = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--type" => {
                        let t = rest.get(i + 1).ok_or("--type requires value")?;
                        app_type = if t.eq_ignore_ascii_case("Any") {
                            None
                        } else {
                            Some(t.clone())
                        };
                        i += 2;
                    }
                    "--filter" => {
                        filter = Some(rest.get(i + 1).ok_or("--filter requires value")?.clone());
                        i += 2;
                    }
                    other => return Err(format!("unknown apps flag: {other}")),
                }
            }
            json!({ "op": "apps", "app_type": app_type, "filter": filter })
        }
        "syslog" => {
            let mut lines = 50u64;
            let mut timeout_s = 5u64;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--lines" => {
                        lines = rest
                            .get(i + 1)
                            .ok_or("--lines requires count")?
                            .parse()
                            .map_err(|e| format!("invalid --lines: {e}"))?;
                        i += 2;
                    }
                    "--timeout" => {
                        timeout_s = rest
                            .get(i + 1)
                            .ok_or("--timeout requires seconds")?
                            .parse()
                            .map_err(|e| format!("invalid --timeout: {e}"))?;
                        i += 2;
                    }
                    other => return Err(format!("unknown syslog flag: {other}")),
                }
            }
            json!({ "op": "syslog", "lines": lines, "timeout": timeout_s })
        }
        "install" => {
            let ipa = rest.first().ok_or("usage: ios-loopback install <IPA> --yes")?;
            if !rest.iter().any(|a| a == "--yes" || a == "-y") {
                return Err(format!(
                    "Refusing to install {ipa} without --yes. Confirm with the user first."
                ));
            }
            json!({ "op": "install", "ipa": ipa })
        }
        "uninstall" => {
            let bid = rest
                .first()
                .ok_or("usage: ios-loopback uninstall <BUNDLE_ID> --yes")?;
            if !rest.iter().any(|a| a == "--yes" || a == "-y") {
                return Err(format!(
                    "Refusing to uninstall {bid} without --yes (deletes app data). Confirm with the user first."
                ));
            }
            json!({ "op": "uninstall", "bundle_id": bid })
        }
        "afc" => {
            let sub = rest.first().map(String::as_str).unwrap_or("");
            match sub {
                "ls" => json!({ "op": "afc_ls", "path": rest.get(1).map(String::as_str).unwrap_or("/") }),
                "get" => json!({
                    "op": "afc_get",
                    "remote": rest.get(1).ok_or("usage: ios-loopback afc get <REMOTE> <LOCAL>")?,
                    "local": rest.get(2).ok_or("usage: ios-loopback afc get <REMOTE> <LOCAL>")?,
                }),
                "put" => json!({
                    "op": "afc_put",
                    "local": rest.get(1).ok_or("usage: ios-loopback afc put <LOCAL> <REMOTE>")?,
                    "remote": rest.get(2).ok_or("usage: ios-loopback afc put <LOCAL> <REMOTE>")?,
                }),
                _ => return Err("usage: ios-loopback afc <ls|get|put> ...".into()),
            }
        }
        "sandbox" => {
            let sub = rest.first().map(String::as_str).unwrap_or("");
            let docs = rest.iter().any(|a| a == "--documents");
            let pos: Vec<&String> = rest.iter().skip(1).filter(|a| *a != "--documents").collect();
            match sub {
                "ls" => json!({
                    "op": "sandbox_ls",
                    "bundle_id": pos.first().ok_or("usage: ios-loopback sandbox ls <BUNDLE_ID> [PATH] [--documents]")?,
                    "path": pos.get(1).map(|s| s.as_str()).unwrap_or("/"),
                    "documents": docs,
                }),
                "get" => json!({
                    "op": "sandbox_get",
                    "bundle_id": pos.first().ok_or("usage: ios-loopback sandbox get <BUNDLE_ID> <REMOTE> <LOCAL> [--documents]")?,
                    "remote": pos.get(1).ok_or("missing remote path")?,
                    "local": pos.get(2).ok_or("missing local path")?,
                    "documents": docs,
                }),
                _ => return Err("usage: ios-loopback sandbox <ls|get> ...".into()),
            }
        }
        "screenshot" => {
            let out = rest
                .first()
                .ok_or("usage: ios-loopback screenshot <OUT.png>")?;
            json!({ "op": "screenshot", "out": out })
        }
        "location" => {
            let sub = rest.first().map(String::as_str).unwrap_or("");
            match sub {
                "set" => {
                    let lat: f64 = rest
                        .get(1)
                        .ok_or("usage: ios-loopback location set <LAT> <LON>")?
                        .parse()
                        .map_err(|e| format!("invalid lat: {e}"))?;
                    let lon: f64 = rest
                        .get(2)
                        .ok_or("usage: ios-loopback location set <LAT> <LON>")?
                        .parse()
                        .map_err(|e| format!("invalid lon: {e}"))?;
                    json!({ "op": "location_set", "lat": lat, "lon": lon })
                }
                "clear" => json!({ "op": "location_clear" }),
                _ => return Err("usage: ios-loopback location <set LAT LON | clear>".into()),
            }
        }
        "launch" => {
            let bid = rest
                .first()
                .ok_or("usage: ios-loopback launch <BUNDLE_ID> [--kill-existing]")?;
            let kill = rest.iter().any(|a| a == "--kill-existing");
            json!({ "op": "launch", "bundle_id": bid, "kill_existing": kill })
        }
        "ui" => {
            let sub = rest.first().map(String::as_str).unwrap_or("");
            let sub_rest = if rest.len() > 1 { &rest[1..] } else { &[] };
            match sub {
                "tree" => {
                    let mut full = false;
                    let mut offscreen = false;
                    let mut all_apps = false;
                    let mut filter: Option<String> = None;
                    let mut role: Option<String> = None;
                    let mut max_elements: Option<u64> = None;
                    let mut timeout_ms = 3500u64;
                    let mut fallback_png: Option<String> = None;
                    let mut i = 0;
                    while i < sub_rest.len() {
                        match sub_rest[i].as_str() {
                            "--full" => { full = true; i += 1; }
                            "--visible-only" => { offscreen = false; i += 1; }
                            "--offscreen" => { offscreen = true; i += 1; }
                            "--all-apps" => { all_apps = true; i += 1; }
                            "--filter" => {
                                filter = Some(
                                    sub_rest
                                        .get(i + 1)
                                        .ok_or("--filter requires substring")?
                                        .clone(),
                                );
                                i += 2;
                            }
                            "--role" => {
                                role = Some(
                                    sub_rest
                                        .get(i + 1)
                                        .ok_or("--role requires role name")?
                                        .clone(),
                                );
                                i += 2;
                            }
                            "--max-elements" => {
                                max_elements = Some(
                                    sub_rest
                                        .get(i + 1)
                                        .ok_or("--max-elements requires integer")?
                                        .parse()
                                        .map_err(|e| format!("invalid --max-elements: {e}"))?,
                                );
                                i += 2;
                            }
                            "--timeout-ms" => {
                                timeout_ms = sub_rest
                                    .get(i + 1)
                                    .ok_or("--timeout-ms requires milliseconds")?
                                    .parse()
                                    .map_err(|e| format!("invalid --timeout-ms: {e}"))?;
                                i += 2;
                            }
                            "--fallback-png" => {
                                fallback_png = Some(
                                    sub_rest
                                        .get(i + 1)
                                        .ok_or("--fallback-png requires path")?
                                        .clone(),
                                );
                                i += 2;
                            }
                            other => return Err(format!("unknown ui tree flag: {other}")),
                        }
                    }
                    json!({
                        "op": "ui_tree",
                        "full": full,
                        "offscreen": offscreen,
                        "all_apps": all_apps,
                        "filter": filter,
                        "role": role,
                        "max_elements": max_elements,
                        "timeout_ms": timeout_ms,
                        "fallback_png": fallback_png,
                    })
                }
                "find" => {
                    let mut role: Option<String> = None;
                    let mut exact = false;
                    let mut refresh = false;
                    let mut timeout_ms = 3500u64;
                    let mut query_parts: Vec<String> = Vec::new();
                    let mut i = 0;
                    while i < sub_rest.len() {
                        match sub_rest[i].as_str() {
                            "--role" => {
                                role = Some(
                                    sub_rest
                                        .get(i + 1)
                                        .ok_or("--role requires role name")?
                                        .clone(),
                                );
                                i += 2;
                            }
                            "--exact" => { exact = true; i += 1; }
                            "--refresh" => { refresh = true; i += 1; }
                            "--timeout-ms" => {
                                timeout_ms = sub_rest
                                    .get(i + 1)
                                    .ok_or("--timeout-ms requires milliseconds")?
                                    .parse()
                                    .map_err(|e| format!("invalid --timeout-ms: {e}"))?;
                                i += 2;
                            }
                            other => {
                                query_parts.push(other.to_string());
                                i += 1;
                            }
                        }
                    }
                    if query_parts.is_empty() {
                        return Err("usage: ios-loopback ui find <TEXT> [--role ROLE] [--exact] [--refresh]".into());
                    }
                    json!({
                        "op": "ui_find",
                        "text": query_parts.join(" "),
                        "role": role,
                        "exact": exact,
                        "refresh": refresh,
                        "timeout_ms": timeout_ms,
                    })
                }
                "ask" => {
                    let id = sub_rest.first().ok_or("usage: ios-loopback ui ask <ID> <ATTR>")?;
                    let attr = sub_rest.get(1).ok_or("usage: ios-loopback ui ask <ID> <ATTR>")?;
                    json!({ "op": "ui_ask", "id": id, "attr": attr })
                }
                "action" => {
                    let id = sub_rest
                        .first()
                        .ok_or("usage: ios-loopback ui action <ID> <press|scroll_down|scroll_up>")?;
                    let action = sub_rest
                        .get(1)
                        .ok_or("usage: ios-loopback ui action <ID> <press|scroll_down|scroll_up>")?;
                    json!({ "op": "ui_ax_action", "id": id, "action": action })
                }
                "tap" => {
                    let mut id: Option<String> = None;
                    let mut text: Option<String> = None;
                    let mut role: Option<String> = None;
                    let mut use_ax = false;
                    let mut double = false;
                    let mut hold_ms = 50u64;
                    let mut coords: Vec<f64> = Vec::new();
                    let mut i = 0;
                    while i < sub_rest.len() {
                        match sub_rest[i].as_str() {
                            "--id" => {
                                id = Some(sub_rest.get(i + 1).ok_or("--id requires value")?.clone());
                                i += 2;
                            }
                            "--text" => {
                                text = Some(sub_rest.get(i + 1).ok_or("--text requires value")?.clone());
                                i += 2;
                            }
                            "--role" => {
                                role = Some(sub_rest.get(i + 1).ok_or("--role requires value")?.clone());
                                i += 2;
                            }
                            "--ax" => { use_ax = true; i += 1; }
                            "--double" => { double = true; i += 1; }
                            "--hold-ms" => {
                                hold_ms = sub_rest
                                    .get(i + 1)
                                    .ok_or("--hold-ms requires ms")?
                                    .parse()
                                    .map_err(|e| format!("invalid --hold-ms: {e}"))?;
                                i += 2;
                            }
                            other => {
                                let v: f64 = other
                                    .parse()
                                    .map_err(|_| format!("invalid tap argument: {other}"))?;
                                coords.push(v);
                                i += 1;
                            }
                        }
                    }
                    json!({
                        "op": "ui_tap",
                        "x": coords.first().copied(),
                        "y": coords.get(1).copied(),
                        "id": id,
                        "text": text,
                        "role": role,
                        "ax": use_ax,
                        "hold_ms": hold_ms,
                        "double": double,
                    })
                }
                "page" => {
                    let mut direction = "down".to_string();
                    let mut distance = 0.62f64;
                    let mut read_after = true;
                    let mut timeout_ms = 2500u64;
                    let mut i = 0;
                    while i < sub_rest.len() {
                        match sub_rest[i].as_str() {
                            "--distance" => {
                                distance = sub_rest
                                    .get(i + 1)
                                    .ok_or("--distance requires fraction (0.2-0.85)")?
                                    .parse()
                                    .map_err(|e| format!("invalid --distance: {e}"))?;
                                i += 2;
                            }
                            "--no-read" => { read_after = false; i += 1; }
                            "--timeout-ms" => {
                                timeout_ms = sub_rest
                                    .get(i + 1)
                                    .ok_or("--timeout-ms requires ms")?
                                    .parse()
                                    .map_err(|e| format!("invalid --timeout-ms: {e}"))?;
                                i += 2;
                            }
                            other => {
                                direction = other.to_string();
                                i += 1;
                            }
                        }
                    }
                    json!({
                        "op": "ui_page",
                        "direction": direction,
                        "distance": distance,
                        "read_after": read_after,
                        "timeout_ms": timeout_ms,
                    })
                }
                "swipe" => {
                    let mut duration_ms = 350u64;
                    let mut flick = false;
                    let mut coords: Vec<f64> = Vec::new();
                    let mut i = 0;
                    while i < sub_rest.len() {
                        match sub_rest[i].as_str() {
                            "--duration-ms" => {
                                duration_ms = sub_rest
                                    .get(i + 1)
                                    .ok_or("--duration-ms requires ms")?
                                    .parse()
                                    .map_err(|e| format!("invalid --duration-ms: {e}"))?;
                                i += 2;
                            }
                            "--flick" => { flick = true; i += 1; }
                            other => {
                                let v: f64 = other
                                    .parse()
                                    .map_err(|_| format!("invalid swipe argument: {other}"))?;
                                coords.push(v);
                                i += 1;
                            }
                        }
                    }
                    if coords.len() != 4 {
                        return Err("usage: ios-loopback ui swipe <X1> <Y1> <X2> <Y2> [--duration-ms N] [--flick]".into());
                    }
                    json!({
                        "op": "ui_swipe",
                        "x1": coords[0],
                        "y1": coords[1],
                        "x2": coords[2],
                        "y2": coords[3],
                        "duration_ms": duration_ms,
                        "flick": flick,
                    })
                }
                "type" => {
                    let submit = sub_rest.iter().any(|a| a == "--submit");
                    let clear = sub_rest.iter().any(|a| a == "--clear");
                    let text_parts: Vec<&str> = sub_rest
                        .iter()
                        .filter(|a| a.as_str() != "--submit" && a.as_str() != "--clear")
                        .map(String::as_str)
                        .collect();
                    if text_parts.is_empty() {
                        return Err("usage: ios-loopback ui type <TEXT> [--clear] [--submit]".into());
                    }
                    json!({
                        "op": "ui_type",
                        "text": text_parts.join(" "),
                        "clear": clear,
                        "submit": submit,
                    })
                }
                "key" => {
                    let combo = sub_rest
                        .first()
                        .ok_or("usage: ios-loopback ui key <COMBO>")?;
                    json!({ "op": "ui_key", "key": combo })
                }
                "button" => {
                    let btn = sub_rest
                        .first()
                        .ok_or("usage: ios-loopback ui button <home|lock|vol_up|vol_down> [--hold-ms N]")?;
                    let mut hold_ms: Option<u64> = None;
                    if let Some(pos) = sub_rest.iter().position(|a| a == "--hold-ms") {
                        hold_ms = Some(
                            sub_rest
                                .get(pos + 1)
                                .ok_or("--hold-ms requires ms")?
                                .parse()
                                .map_err(|e| format!("invalid --hold-ms: {e}"))?,
                        );
                    }
                    json!({ "op": "ui_button", "button": btn, "hold_ms": hold_ms })
                }
                "clipboard" => {
                    let act = sub_rest.first().map(String::as_str).unwrap_or("");
                    match act {
                        "get" => json!({ "op": "ui_clipboard_get" }),
                        "set" => {
                            let text = sub_rest
                                .get(1..)
                                .filter(|s| !s.is_empty())
                                .ok_or("usage: ios-loopback ui clipboard set <TEXT>")?
                                .join(" ");
                            json!({ "op": "ui_clipboard_set", "text": text })
                        }
                        _ => return Err("usage: ios-loopback ui clipboard <get | set TEXT>".into()),
                    }
                }
                "stop" => json!({ "op": "ui_stop" }),
                _ => return Err("usage: ios-loopback ui <tree|find|ask|tap|action|page|swipe|type|key|button|clipboard|stop> ...".into()),
            }
        }
        other => return Err(format!("unknown command: {other} (run --help)")),
    };

    if usb {
        req["usb"] = Value::Bool(true);
    }

    if let Some(h) = host {
        req["host"] = Value::String(h);
    }
    if let Some(p) = port {
        req["port"] = json!(p);
    }
    if let Some(pf) = pair {
        req["pair"] = Value::String(pf);
    }

    let sock = ensure_daemon_running().await?;
    let resp = send_daemon_request(&sock, &req).await?;
    println!("{}", serde_json::to_string_pretty(&resp).unwrap());
    if !resp["ok"].as_bool().unwrap_or(false) {
        process::exit(1);
    }
    Ok(())
}

fn main() {
    let handle = std::thread::Builder::new()
        .name("ios-loopback-rt".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build tokio runtime");
            rt.block_on(run_cli())
        })
        .expect("spawn runtime thread");

    match handle.join() {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            eprintln!("{}", json!({ "ok": false, "error": e }));
            process::exit(1);
        }
        Err(_) => {
            eprintln!("{}", json!({ "ok": false, "error": "runtime thread panicked" }));
            process::exit(1);
        }
    }
}
