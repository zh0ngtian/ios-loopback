mod daemon;
mod mcp;
mod tunnel;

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
  screenshot <OUT.png>            Capture device screenshot via DVT
  location set <LAT> <LON>        Simulate GPS coordinates system-wide
  location clear                  Restore real GPS location
  launch <BUNDLE_ID> [--kill-existing]
                                  Launch app via DVT ProcessControl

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

    // Extract global flags appearing before the subcommand.
    let idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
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
        other => return Err(format!("unknown command: {other} (run --help)")),
    };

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
