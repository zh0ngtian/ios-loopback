use crate::daemon::{ensure_daemon_running, send_daemon_request, socket_path};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
};

fn tool_definitions() -> Value {
    json!([
        {
            "name": "loopback_status",
            "description": "Check whether the persistent Remote Pairing tunnel to this iPhone is alive, along with iOS version, UDID, uptime, and RSD service count.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "loopback_connect",
            "description": "Establish or reuse the persistent Remote Pairing TLS-PSK tunnel to 10.7.0.1:49152 (shared with CLI daemon). On cellular-only networks, set retry_secs (e.g. 20) while toggling cellular or airplane mode for 2-3s, or run ios-loopback-reconnect.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "retry_secs": { "type": "integer", "description": "Retry window in seconds (default 0 on Wi-Fi, 20 for cellular reconnect)." },
                    "force": { "type": "boolean", "description": "Force reconnect even if a tunnel already exists." }
                }
            }
        },
        {
            "name": "loopback_disconnect",
            "description": "Close the persistent Remote Pairing tunnel.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "device_info",
            "description": "Read device metadata (DeviceName, ProductType, ProductVersion, BuildVersion, UDID, Battery) via Lockdown over RSD.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "device_battery",
            "description": "Read detailed hardware battery diagnostics (cycle count, design capacity, max capacity, voltage, temperature) via DiagnosticsRelay.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "list_apps",
            "description": "List installed apps on this iPhone via InstallationProxy.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "app_type": { "type": "string", "enum": ["User", "System", "Any"], "description": "Filter by app type (default User)." },
                    "filter": { "type": "string", "description": "Optional substring filter on bundle ID or display name." }
                }
            }
        },
        {
            "name": "list_services",
            "description": "List discovered RSD services exposed over the Remote Pairing tunnel.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "filter": { "type": "string", "description": "Optional substring filter." }
                }
            }
        },
        {
            "name": "list_profiles",
            "description": "List installed provisioning profiles (UUID, name, team, app_id, expiration) via Misagent.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "read_syslog",
            "description": "Capture recent lines from the device syslog stream.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "lines": { "type": "integer", "description": "Max lines to read (default 40)." },
                    "timeout": { "type": "integer", "description": "Max seconds to capture (default 3)." }
                }
            }
        },
        {
            "name": "take_screenshot",
            "description": "Capture a device screenshot PNG via DVT (requires Developer Mode and mounted DDI).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "out": { "type": "string", "description": "Output PNG file path (e.g. /tmp/screen.png)." }
                },
                "required": ["out"]
            }
        },
        {
            "name": "set_location",
            "description": "Simulate GPS coordinates system-wide via DVT (requires Developer Mode and mounted DDI). Ask user before modifying location.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "lat": { "type": "number" },
                    "lon": { "type": "number" }
                },
                "required": ["lat", "lon"]
            }
        },
        {
            "name": "clear_location",
            "description": "Restore real GPS location (clears simulated location).",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "launch_app",
            "description": "Launch an app by bundle ID via DVT ProcessControl (requires Developer Mode and mounted DDI). Defaults to kill_existing=false.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "bundle_id": { "type": "string" },
                    "kill_existing": { "type": "boolean" }
                },
                "required": ["bundle_id"]
            }
        }
    ])
}

async fn call_shared_daemon(op_req: &Value) -> Value {
    let op = op_req["op"].as_str().unwrap_or("");
    let sock = socket_path();

    if op == "status" {
        if UnixStream::connect(&sock).await.is_err() {
            return json!({
                "ok": true,
                "data": { "connected": false, "daemon_running": false }
            });
        }
        return send_daemon_request(&sock, op_req)
            .await
            .unwrap_or_else(|e| json!({ "ok": false, "error": e }));
    }

    if op == "disconnect" {
        if UnixStream::connect(&sock).await.is_err() {
            return json!({ "ok": true, "data": { "connected": false } });
        }
        return send_daemon_request(&sock, op_req)
            .await
            .unwrap_or_else(|e| json!({ "ok": false, "error": e }));
    }

    match ensure_daemon_running().await {
        Ok(s) => send_daemon_request(&s, op_req)
            .await
            .unwrap_or_else(|e| json!({ "ok": false, "error": e })),
        Err(e) => json!({ "ok": false, "error": e }),
    }
}

pub async fn run_mcp_stdio() -> Result<(), String> {
    let mut stdin = BufReader::new(tokio::io::stdin());
    let mut stdout = tokio::io::stdout();
    let mut line = String::new();

    loop {
        line.clear();
        let n = stdin
            .read_line(&mut line)
            .await
            .map_err(|e| format!("stdin read: {e}"))?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let msg: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let id = msg.get("id").cloned();
        let method = msg["method"].as_str().unwrap_or("");

        // Notifications have no id and expect no response.
        if id.is_none() {
            continue;
        }
        let id = id.unwrap();

        let response = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "ios-loopback",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            }),
            "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": tool_definitions() }
            }),
            "tools/call" => {
                let name = msg["params"]["name"].as_str().unwrap_or("");
                let args = msg["params"]["arguments"].clone();
                let op_req = match name {
                    "loopback_status" => json!({ "op": "status" }),
                    "loopback_connect" => json!({
                        "op": "connect",
                        "retry_secs": args["retry_secs"].as_u64().unwrap_or(0),
                        "force": args["force"].as_bool().unwrap_or(false),
                    }),
                    "loopback_disconnect" => json!({ "op": "disconnect" }),
                    "device_info" => json!({ "op": "info" }),
                    "device_battery" => json!({ "op": "battery" }),
                    "list_apps" => {
                        let t = args["app_type"].as_str().unwrap_or("User");
                        let app_type = if t.eq_ignore_ascii_case("Any") {
                            Value::Null
                        } else {
                            Value::String(t.to_string())
                        };
                        json!({
                            "op": "apps",
                            "app_type": app_type,
                            "filter": args["filter"].as_str(),
                        })
                    }
                    "list_services" => json!({
                        "op": "services",
                        "filter": args["filter"].as_str(),
                    }),
                    "list_profiles" => json!({ "op": "profiles" }),
                    "read_syslog" => json!({
                        "op": "syslog",
                        "lines": args["lines"].as_u64().unwrap_or(40),
                        "timeout": args["timeout"].as_u64().unwrap_or(3),
                    }),
                    "take_screenshot" => json!({
                        "op": "screenshot",
                        "out": args["out"].as_str(),
                    }),
                    "set_location" => json!({
                        "op": "location_set",
                        "lat": args["lat"].as_f64(),
                        "lon": args["lon"].as_f64(),
                    }),
                    "clear_location" => json!({ "op": "location_clear" }),
                    "launch_app" => json!({
                        "op": "launch",
                        "bundle_id": args["bundle_id"].as_str(),
                        "kill_existing": args["kill_existing"].as_bool().unwrap_or(false),
                    }),
                    other => json!({ "op": other }),
                };
                let res = call_shared_daemon(&op_req).await;
                let ok = res["ok"].as_bool().unwrap_or(false);
                let text = serde_json::to_string_pretty(&res).unwrap_or_else(|_| res.to_string());
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": text }],
                        "isError": !ok
                    }
                })
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("Method not found: {method}") }
            }),
        };

        let out = format!("{response}\n");
        stdout
            .write_all(out.as_bytes())
            .await
            .map_err(|e| format!("stdout write: {e}"))?;
        stdout
            .flush()
            .await
            .map_err(|e| format!("stdout flush: {e}"))?;
    }
    Ok(())
}
