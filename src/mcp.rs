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
            "description": "Capture a fast PNG screenshot via screencaptureservice (~270ms, falls back to DVT). Requires Developer Mode and mounted DDI.",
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
        },
        {
            "name": "ui_tree",
            "description": "Read the watermark-free structured accessibility tree via remoteAXService (~1.1s 1st pass; ~1.4s with full=true). Tags elements with visibility (in_view/partial/offscreen), returns channel_recommended ('tree' or 'ocr') and hints, and caches elements for ui_find, ui_ask, and ui_tap.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "full": { "type": "boolean", "description": "Wait for 2nd pass with accessibilityIdentifier/hint (default false)." },
                    "timeout_ms": { "type": "integer", "description": "Timeout in ms (default 3500; use e.g. 1600 with fallback_png on dynamic screens)." },
                    "offscreen": { "type": "boolean", "description": "Include offscreen elements (default false, visible only)." },
                    "all_apps": { "type": "boolean", "description": "Include background/system surfaces (default false, front app only)." },
                    "filter": { "type": "string", "description": "Optional case-insensitive substring filter on label/value/identifier/hint." },
                    "role": { "type": "string", "description": "Optional role filter (e.g. button, textfield, statictext)." },
                    "max_elements": { "type": "integer", "description": "Optional cap on returned elements." },
                    "fallback_png": { "type": "string", "description": "Optional PNG path to capture automatically if AX tree times out." }
                }
            }
        },
        {
            "name": "ui_find",
            "description": "Find an element by text in the cached (or refreshed) accessibility tree, ranking exact and in_view matches first and returning alternatives + visibility + is_text_input.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "text": { "type": "string", "description": "Label, accessibility identifier, value, or substring to search for." },
                    "role": { "type": "string", "description": "Optional role filter (e.g. button, textfield)." },
                    "exact": { "type": "boolean", "description": "Exact match only (default false)." },
                    "refresh": { "type": "boolean", "description": "Re-read ui_tree before searching (default false)." },
                    "timeout_ms": { "type": "integer" }
                },
                "required": ["text"]
            }
        },
        {
            "name": "ui_ask",
            "description": "Query a single attribute (value, label, frame, traits, identifier, hint) of a known element ID from the last ui_tree in ~20-60ms, bypassing the 1.1s tree debounce.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string", "description": "Element ID from ui_tree (or pid:object_id)." },
                    "attr": { "type": "string", "description": "Attribute name: value, label, frame, traits, identifier, hint." },
                    "timeout_ms": { "type": "integer" }
                },
                "required": ["id", "attr"]
            }
        },
        {
            "name": "ui_tap",
            "description": "Watermark-free synthetic tap (~60-100ms when warm). Pass (x, y) logical points, element id, or text from the cached tree. Set ax=true with id/text for ~30-60ms native AX Press without opening displayservice.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "x": { "type": "number" },
                    "y": { "type": "number" },
                    "id": { "type": "string", "description": "Element ID from ui_tree / ui_find." },
                    "text": { "type": "string", "description": "Resolve element by text from cached tree (refuses offscreen elements)." },
                    "role": { "type": "string", "description": "Optional role filter when using text." },
                    "ax": { "type": "boolean", "description": "Use native AXPTranslator Press instead of HID touch (requires id or text)." },
                    "hold_ms": { "type": "integer", "description": "Touch hold duration in ms (default 50; e.g. 600 for long press)." },
                    "double": { "type": "boolean", "description": "Double-tap (default false)." }
                }
            }
        },
        {
            "name": "ui_ax_action",
            "description": "Invoke a native accessibility action (press, scroll_down, scroll_up) on an element ID in ~30-60ms without opening displayservice.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string" },
                    "action": { "type": "string", "enum": ["press", "scroll_down", "scroll_up"] }
                },
                "required": ["id", "action"]
            }
        },
        {
            "name": "ui_page",
            "description": "Controlled ~2/3-screen scroll (no momentum) with moved/at_end detection and newly revealed texts. Prefer ui_page over ui_swipe for reading long lists.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "direction": { "type": "string", "enum": ["down", "up", "left", "right"], "description": "Content scroll direction (default down)." },
                    "distance": { "type": "number", "description": "Screen fraction 0.2-0.85 (default 0.62)." },
                    "read_after": { "type": "boolean", "description": "Read tree after paging to compute moved/at_end/new_texts (default true)." },
                    "timeout_ms": { "type": "integer" }
                }
            }
        },
        {
            "name": "ui_swipe",
            "description": "Synthetic touch drag/scroll from (x1, y1) to (x2, y2) in logical points. Defaults to controlled Place motion; set flick=true for momentum fling.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "x1": { "type": "number" },
                    "y1": { "type": "number" },
                    "x2": { "type": "number" },
                    "y2": { "type": "number" },
                    "duration_ms": { "type": "integer", "description": "Drag duration in ms (default 350)." },
                    "flick": { "type": "boolean", "description": "Linear fling instead of controlled ease-out stop." }
                },
                "required": ["x1", "y1", "x2", "y2"]
            }
        },
        {
            "name": "ui_type",
            "description": "Input UTF-8 text (including Chinese/emoji) into the focused field via PasteboardService + Cmd+V. Set clear=true to replace existing text (Cmd+A + Backspace first).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "text": { "type": "string" },
                    "clear": { "type": "boolean", "description": "Select all and delete before pasting (default false)." },
                    "submit": { "type": "boolean", "description": "Press Return after pasting (default false)." }
                },
                "required": ["text"]
            }
        },
        {
            "name": "ui_key",
            "description": "Press a HID keyboard key or combo (e.g. return, backspace, esc, tab, up, down, cmd+a, cmd+v).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "key": { "type": "string" }
                },
                "required": ["key"]
            }
        },
        {
            "name": "ui_button",
            "description": "Press a hardware button via Indigo HID (home, lock, volume_up, volume_down).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "button": { "type": "string", "enum": ["home", "lock", "volume_up", "volume_down"] },
                    "hold_ms": { "type": "integer" }
                },
                "required": ["button"]
            }
        },
        {
            "name": "ui_clipboard_get",
            "description": "Read the device's general pasteboard text (~50ms).",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "ui_clipboard_set",
            "description": "Set the device's general pasteboard text (~50ms).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "text": { "type": "string" }
                },
                "required": ["text"]
            }
        },
        {
            "name": "ui_stop",
            "description": "Explicitly stop the keep-alive displayservice media stream and AX subscription when a UI task completes.",
            "inputSchema": { "type": "object", "properties": {} }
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
                    "ui_tree" => json!({
                        "op": "ui_tree",
                        "full": args["full"].as_bool().unwrap_or(false),
                        "timeout_ms": args["timeout_ms"].as_u64().unwrap_or(3500),
                        "offscreen": args["offscreen"].as_bool().unwrap_or(false),
                        "all_apps": args["all_apps"].as_bool().unwrap_or(false),
                        "filter": args["filter"].as_str(),
                        "role": args["role"].as_str(),
                        "max_elements": args["max_elements"].as_u64(),
                        "fallback_png": args["fallback_png"].as_str(),
                    }),
                    "ui_find" => json!({
                        "op": "ui_find",
                        "text": args["text"].as_str(),
                        "role": args["role"].as_str(),
                        "exact": args["exact"].as_bool().unwrap_or(false),
                        "refresh": args["refresh"].as_bool().unwrap_or(false),
                        "timeout_ms": args["timeout_ms"].as_u64().unwrap_or(3500),
                    }),
                    "ui_ask" => json!({
                        "op": "ui_ask",
                        "id": args["id"].as_str(),
                        "attr": args["attr"].as_str(),
                        "timeout_ms": args["timeout_ms"].as_u64().unwrap_or(2000),
                    }),
                    "ui_tap" => json!({
                        "op": "ui_tap",
                        "x": args["x"].as_f64(),
                        "y": args["y"].as_f64(),
                        "id": args["id"].as_str(),
                        "text": args["text"].as_str(),
                        "role": args["role"].as_str(),
                        "ax": args["ax"].as_bool().unwrap_or(false),
                        "hold_ms": args["hold_ms"].as_u64().unwrap_or(50),
                        "double": args["double"].as_bool().unwrap_or(false),
                    }),
                    "ui_ax_action" => json!({
                        "op": "ui_ax_action",
                        "id": args["id"].as_str(),
                        "action": args["action"].as_str(),
                    }),
                    "ui_page" => json!({
                        "op": "ui_page",
                        "direction": args["direction"].as_str().unwrap_or("down"),
                        "distance": args["distance"].as_f64().unwrap_or(0.62),
                        "read_after": args["read_after"].as_bool().unwrap_or(true),
                        "timeout_ms": args["timeout_ms"].as_u64().unwrap_or(2500),
                    }),
                    "ui_swipe" => json!({
                        "op": "ui_swipe",
                        "x1": args["x1"].as_f64(),
                        "y1": args["y1"].as_f64(),
                        "x2": args["x2"].as_f64(),
                        "y2": args["y2"].as_f64(),
                        "duration_ms": args["duration_ms"].as_u64().unwrap_or(350),
                        "flick": args["flick"].as_bool().unwrap_or(false),
                    }),
                    "ui_type" => json!({
                        "op": "ui_type",
                        "text": args["text"].as_str(),
                        "clear": args["clear"].as_bool().unwrap_or(false),
                        "submit": args["submit"].as_bool().unwrap_or(false),
                    }),
                    "ui_key" => json!({
                        "op": "ui_key",
                        "key": args["key"].as_str(),
                    }),
                    "ui_button" => json!({
                        "op": "ui_button",
                        "button": args["button"].as_str(),
                        "hold_ms": args["hold_ms"].as_u64(),
                    }),
                    "ui_clipboard_get" => json!({ "op": "ui_clipboard_get" }),
                    "ui_clipboard_set" => json!({
                        "op": "ui_clipboard_set",
                        "text": args["text"].as_str(),
                    }),
                    "ui_stop" => json!({ "op": "ui_stop" }),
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
