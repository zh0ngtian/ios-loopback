use crate::tunnel::{
    TunnelSession, is_fatal_connect_error_message, resolve_endpoint, resolve_pairing_file,
};
use serde_json::{Value, json};
use std::{
    env, fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    sync::Mutex,
};

pub fn socket_path() -> PathBuf {
    env::var("IOS_LOOPBACK_SOCK")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/tmp/ios-loopback.sock"))
}

pub fn log_path() -> PathBuf {
    env::var("IOS_LOOPBACK_LOG")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/tmp/ios-loopback.log"))
}

pub async fn dispatch_op(session_slot: &Arc<Mutex<Option<TunnelSession>>>, req: &Value) -> Value {
    let op = req["op"].as_str().unwrap_or("");
    let mut guard = session_slot.lock().await;

    if op == "ping" {
        return json!({
            "ok": true,
            "data": { "daemon_alive": true, "has_session": guard.is_some() }
        });
    }
    if op == "disconnect" {
        if let Some(mut s) = guard.take() {
            let _ = s.ui_stop().await;
        }
        return json!({ "ok": true, "data": { "connected": false } });
    }
    if op == "connect" {
        let force = req["force"].as_bool().unwrap_or(false);
        if !force {
            if let Some(s) = guard.as_mut() {
                if let Ok(st) = s.status().await {
                    return json!({ "ok": true, "data": st });
                }
                if let Some(mut old) = guard.take() {
                    let _ = old.ui_stop().await;
                }
            }
        } else if let Some(mut old) = guard.take() {
            let _ = old.ui_stop().await;
        }

        #[cfg(feature = "usb")]
        if req["usb"].as_bool().unwrap_or(false) {
            return match TunnelSession::connect_usb().await {
                Ok(mut s) => match s.status().await {
                    Ok(st) => {
                        *guard = Some(s);
                        json!({ "ok": true, "data": st })
                    }
                    Err(e) => json!({ "ok": false, "error": e }),
                },
                Err(e) => json!({ "ok": false, "error": e }),
            };
        }

        let addr = match resolve_endpoint(
            req["host"].as_str(),
            req["port"].as_u64().and_then(|p| u16::try_from(p).ok()),
        ) {
            Ok(a) => a,
            Err(e) => return json!({ "ok": false, "error": e }),
        };
        let pair_path = match resolve_pairing_file(req["pair"].as_str()) {
            Ok(p) => p,
            Err(e) => return json!({ "ok": false, "error": e }),
        };
        let retry_secs = req["retry_secs"].as_u64().unwrap_or(0);
        match TunnelSession::connect_with_retry(addr, &pair_path, retry_secs).await {
            Ok(mut s) => match s.status().await {
                Ok(st) => {
                    *guard = Some(s);
                    return json!({ "ok": true, "data": st });
                }
                Err(e) => return json!({ "ok": false, "error": e }),
            },
            Err(e) => return json!({ "ok": false, "error": e }),
        }
    }

    if op == "status" {
        let Some(s) = guard.as_mut() else {
            return json!({ "ok": true, "data": { "connected": false } });
        };
        return match s.status().await {
            Ok(st) => json!({ "ok": true, "data": st }),
            Err(e) => {
                *guard = None;
                json!({ "ok": true, "data": { "connected": false, "last_error": e } })
            }
        };
    }

    // All operational commands require an active tunnel (or auto-connect if auto_connect=true).
    let mut auto_connect_error: Option<String> = None;
    if guard.is_none() && req["auto_connect"].as_bool().unwrap_or(true) {
        #[cfg(feature = "usb")]
        let usb_mode = req["usb"].as_bool().unwrap_or(false);
        #[cfg(not(feature = "usb"))]
        let usb_mode = false;

        if usb_mode {
            #[cfg(feature = "usb")]
            match TunnelSession::connect_usb().await {
                Ok(s) => *guard = Some(s),
                Err(e) => auto_connect_error = Some(e),
            }
        } else {
            match (
                resolve_endpoint(
                    req["host"].as_str(),
                    req["port"].as_u64().and_then(|p| u16::try_from(p).ok()),
                ),
                resolve_pairing_file(req["pair"].as_str()),
            ) {
                (Ok(addr), Ok(pair_path)) => {
                    match TunnelSession::connect_once(addr, &pair_path).await {
                        Ok(s) => *guard = Some(s),
                        Err(e) => auto_connect_error = Some(e),
                    }
                }
                (Err(e), _) | (_, Err(e)) => auto_connect_error = Some(e),
            }
        }
    }

    let Some(s) = guard.as_mut() else {
        let error = match auto_connect_error {
            Some(err) if is_fatal_connect_error_message(&err) => err,
            Some(err) => format!(
                "Tunnel is not connected ({err}). Run `ios-loopback connect` (on Wi-Fi) or `ios-loopback-reconnect` (on cellular)."
            ),
            None => "Tunnel is not connected. Run `ios-loopback connect` (on Wi-Fi) or `ios-loopback-reconnect` (on cellular).".to_string(),
        };
        return json!({
            "ok": false,
            "error": error
        });
    };

    let res = match op {
        "services" => s.list_services(req["filter"].as_str()).await,
        "info" => s.device_info().await,
        "battery" => s.battery_diagnostics().await,
        "apps" => s.list_apps(req["app_type"].as_str(), req["filter"].as_str()).await,
        "profiles" => s.list_profiles().await,
        "syslog" => {
            let lines = req["lines"].as_u64().unwrap_or(50) as usize;
            let secs = req["timeout"].as_u64().unwrap_or(5);
            s.syslog(lines, secs).await
        }
        "install" => match req["ipa"].as_str() {
            Some(p) => s.install_ipa(p).await,
            None => Err("missing ipa path".into()),
        },
        "uninstall" => match req["bundle_id"].as_str() {
            Some(b) => s.uninstall_app(b).await,
            None => Err("missing bundle_id".into()),
        },
        "afc_ls" => s.afc_ls(req["path"].as_str().unwrap_or("/")).await,
        "afc_get" => match (req["remote"].as_str(), req["local"].as_str()) {
            (Some(r), Some(l)) => s.afc_get(r, l).await,
            _ => Err("missing remote or local path".into()),
        },
        "afc_put" => match (req["local"].as_str(), req["remote"].as_str()) {
            (Some(l), Some(r)) => s.afc_put(l, r).await,
            _ => Err("missing local or remote path".into()),
        },
        "sandbox_ls" => match req["bundle_id"].as_str() {
            Some(b) => {
                let docs = req["documents"].as_bool().unwrap_or(false);
                let path = req["path"].as_str().unwrap_or("/");
                s.sandbox_ls(b, docs, path).await
            }
            None => Err("missing bundle_id".into()),
        },
        "sandbox_get" => match (
            req["bundle_id"].as_str(),
            req["remote"].as_str(),
            req["local"].as_str(),
        ) {
            (Some(b), Some(r), Some(l)) => {
                let docs = req["documents"].as_bool().unwrap_or(false);
                s.sandbox_get(b, docs, r, l).await
            }
            _ => Err("missing bundle_id, remote, or local path".into()),
        },
        "screenshot" => match req["out"].as_str() {
            Some(o) => s.screenshot(o).await,
            None => Err("missing out path".into()),
        },
        "location_set" => match (req["lat"].as_f64(), req["lon"].as_f64()) {
            (Some(lat), Some(lon)) => s.set_location(lat, lon).await,
            _ => Err("missing lat or lon".into()),
        },
        "location_clear" => s.clear_location().await,
        "launch" => match req["bundle_id"].as_str() {
            Some(b) => {
                let kill = req["kill_existing"].as_bool().unwrap_or(false);
                s.launch_app(b, kill).await
            }
            None => Err("missing bundle_id".into()),
        },
        "ui_tree" => {
            let full = req["full"].as_bool().unwrap_or(false);
            let timeout_ms = req["timeout_ms"].as_u64().unwrap_or(3500);
            let offscreen = req["offscreen"].as_bool().unwrap_or(false);
            let all_apps = req["all_apps"].as_bool().unwrap_or(false);
            let filter = req["filter"].as_str();
            let role = req["role"].as_str();
            let max_elements = req["max_elements"].as_u64().map(|n| n as usize);
            let fallback_png = req["fallback_png"].as_str();
            s.ui_tree(
                full,
                timeout_ms,
                offscreen,
                all_apps,
                filter,
                role,
                max_elements,
                fallback_png,
            )
            .await
        }
        "ui_find" => match req["text"].as_str() {
            Some(text) => {
                let role = req["role"].as_str();
                let exact = req["exact"].as_bool().unwrap_or(false);
                let refresh = req["refresh"].as_bool().unwrap_or(false);
                let timeout_ms = req["timeout_ms"].as_u64().unwrap_or(3500);
                s.ui_find(text, role, exact, refresh, timeout_ms).await
            }
            None => Err("missing text".into()),
        },
        "ui_ask" => match (req["id"].as_str(), req["attr"].as_str()) {
            (Some(id), Some(attr)) => {
                let timeout_ms = req["timeout_ms"].as_u64().unwrap_or(2000);
                s.ui_ask(id, attr, timeout_ms).await
            }
            _ => Err("missing id or attr".into()),
        },
        "ui_ax_action" => match (req["id"].as_str(), req["action"].as_str()) {
            (Some(id), Some(act)) => s.ui_ax_action(id, act).await,
            _ => Err("missing id or action".into()),
        },
        "ui_tap" => {
            let x = req["x"].as_f64();
            let y = req["y"].as_f64();
            let id = req["id"].as_str();
            let text = req["text"].as_str();
            let role = req["role"].as_str();
            let use_ax = req["ax"].as_bool().unwrap_or(false);
            let hold_ms = req["hold_ms"].as_u64().unwrap_or(50);
            let double = req["double"].as_bool().unwrap_or(false);
            s.ui_tap(x, y, id, text, role, use_ax, hold_ms, double).await
        }
        "ui_page" => {
            let dir = req["direction"].as_str().unwrap_or("down");
            let distance = req["distance"].as_f64().unwrap_or(0.62);
            let read_after = req["read_after"].as_bool().unwrap_or(true);
            let timeout_ms = req["timeout_ms"].as_u64().unwrap_or(2500);
            s.ui_page(dir, distance, read_after, timeout_ms).await
        }
        "ui_swipe" => match (
            req["x1"].as_f64(),
            req["y1"].as_f64(),
            req["x2"].as_f64(),
            req["y2"].as_f64(),
        ) {
            (Some(x1), Some(y1), Some(x2), Some(y2)) => {
                let duration_ms = req["duration_ms"].as_u64().unwrap_or(350);
                let flick = req["flick"].as_bool().unwrap_or(false);
                s.ui_swipe(x1, y1, x2, y2, duration_ms, flick).await
            }
            _ => Err("missing x1, y1, x2, or y2".into()),
        },
        "ui_type" => match req["text"].as_str() {
            Some(text) => {
                let clear = req["clear"].as_bool().unwrap_or(false);
                let submit = req["submit"].as_bool().unwrap_or(false);
                s.ui_type(text, clear, submit).await
            }
            None => Err("missing text".into()),
        },
        "ui_key" => match req["key"].as_str() {
            Some(k) => s.ui_key(k).await,
            None => Err("missing key".into()),
        },
        "ui_button" => match req["button"].as_str() {
            Some(b) => s.ui_button(b, req["hold_ms"].as_u64()).await,
            None => Err("missing button".into()),
        },
        "ui_clipboard_get" => s.ui_clipboard_get().await,
        "ui_clipboard_set" => match req["text"].as_str() {
            Some(text) => s.ui_clipboard_set(text).await,
            None => Err("missing text".into()),
        },
        "ui_stop" => s.ui_stop().await,
        other => Err(format!("unknown operation: {other}")),
    };

    match res {
        Ok(data) => json!({ "ok": true, "data": data }),
        Err(err) => {
            // If tunnel itself died, drop stale session so next call knows to reconnect.
            if s.refresh_services().await.is_err() {
                *guard = None;
            }
            json!({ "ok": false, "error": err })
        }
    }
}

pub async fn run_daemon() -> Result<(), String> {
    let sock = socket_path();
    if sock.exists() {
        // Check if another live daemon owns it.
        if UnixStream::connect(&sock).await.is_ok() {
            return Err(format!("daemon already running at {}", sock.display()));
        }
        let _ = fs::remove_file(&sock);
    }

    let listener =
        UnixListener::bind(&sock).map_err(|e| format!("bind {}: {e}", sock.display()))?;
    let _ = fs::set_permissions(&sock, fs::Permissions::from_mode(0o600));

    let session_slot: Arc<Mutex<Option<TunnelSession>>> = Arc::new(Mutex::new(None));
    let shutdown = Arc::new(tokio::sync::Notify::new());
    let mut idle_tick = tokio::time::interval(Duration::from_secs(15));
    idle_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = shutdown.notified() => break,
            _ = idle_tick.tick() => {
                let mut g = session_slot.lock().await;
                if let Some(s) = g.as_mut() {
                    s.cleanup_idle_input(Duration::from_secs(120)).await;
                }
            }
            accept = listener.accept() => {
                let (stream, _) = match accept {
                    Ok(pair) => pair,
                    Err(_) => continue,
                };
                let slot = Arc::clone(&session_slot);
                let stop = Arc::clone(&shutdown);
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    continue;
                }
                let req: Value = match serde_json::from_str(&line) {
                    Ok(v) => v,
                    Err(e) => {
                        let resp = json!({ "ok": false, "error": format!("invalid json: {e}") });
                        let _ = reader.get_mut().write_all(format!("{resp}\n").as_bytes()).await;
                        continue;
                    }
                };
                let is_shutdown = req["op"].as_str() == Some("shutdown");
                let resp = if is_shutdown {
                    let mut g = slot.lock().await;
                    if let Some(mut s) = g.take() {
                        let _ = s.ui_stop().await;
                    }
                    stop.notify_one();
                    json!({ "ok": true, "data": { "stopped": true } })
                } else {
                    dispatch_op(&slot, &req).await
                };
                let _ = reader.get_mut().write_all(format!("{resp}\n").as_bytes()).await;
                let _ = reader.get_mut().flush().await;
            }
        }
    }

    let _ = fs::remove_file(&sock);
    Ok(())
}

pub async fn ensure_daemon_running() -> Result<PathBuf, String> {
    let sock = socket_path();
    if UnixStream::connect(&sock).await.is_ok() {
        return Ok(sock);
    }

    let exe = env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let log = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path())
        .map_err(|e| format!("open daemon log: {e}"))?;
    let log_err = log
        .try_clone()
        .map_err(|e| format!("clone daemon log fd: {e}"))?;

    Command::new(exe)
        .arg("daemon")
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err))
        .spawn()
        .map_err(|e| format!("spawn daemon: {e}"))?;

    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if UnixStream::connect(&sock).await.is_ok() {
            return Ok(sock);
        }
    }
    Err(format!(
        "daemon failed to start (check {})",
        log_path().display()
    ))
}

pub async fn send_daemon_request(sock: &Path, req: &Value) -> Result<Value, String> {
    let mut stream = UnixStream::connect(sock)
        .await
        .map_err(|e| format!("connect daemon {}: {e}", sock.display()))?;
    let payload = format!("{req}\n");
    stream
        .write_all(payload.as_bytes())
        .await
        .map_err(|e| format!("write daemon: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("flush daemon: {e}"))?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .await
        .map_err(|e| format!("read daemon: {e}"))?;
    serde_json::from_str(&line).map_err(|e| format!("parse daemon response: {e}"))
}
