use crate::ax::{AxAction, AxSession};
use crate::ui::{self, InputSession, KEY_A, KEY_BACKSPACE, KEY_RETURN, KEY_V, MOD_COMMAND};
use idevice::{
    ReadWrite, RsdService,
    afc::{AfcClient, opcode::AfcFopenMode},
    diagnostics_relay::DiagnosticsRelayClient,
    dvt::{
        location_simulation::LocationSimulationClient,
        process_control::ProcessControlClient,
        remote_server::RemoteServerClient,
        screenshot::ScreenshotClient,
    },
    house_arrest::HouseArrestClient,
    installation_proxy::InstallationProxyClient,
    lockdown::LockdownClient,
    misagent::MisagentClient,
    remote_pairing::{
        RemotePairingClient, RpPairingFile, RpPairingSocket, connect_tls_psk_tunnel_native,
        errors::RemotePairingError,
    },
    rsd::RsdHandshake,
    syslog_relay::SyslogRelayClient,
    tcp::{adapter::Adapter, handle::AdapterHandle},
};
#[cfg(feature = "usb")]
use idevice::{
    IdeviceService,
    core_device_proxy::CoreDeviceProxy,
    usbmuxd::{Connection, UsbmuxdAddr},
};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    env, fs,
    io::Read,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tokio::{net::TcpStream, time::timeout};

pub const DEFAULT_HOST: Ipv4Addr = Ipv4Addr::new(10, 7, 0, 1);
pub const DEFAULT_PORT: u16 = 49152;

pub struct TunnelSession {
    adapter: AdapterHandle,
    rsd_port: u16,
    handshake: RsdHandshake,
    connected_at: Instant,
    host: IpAddr,
    port: u16,
    client_ip: IpAddr,
    server_ip: IpAddr,
    udid: Option<String>,
    product_version: Option<String>,
    ax: Option<AxSession>,
    input: Option<InputSession>,
    screen_size: Option<(f64, f64)>,
    _pairing: Option<RemotePairingClient<RpPairingSocket<TcpStream>>>,
}

pub fn resolve_endpoint(host: Option<&str>, port: Option<u16>) -> Result<SocketAddr, String> {
    let ip: IpAddr = match host
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| env::var("IOS_LOOPBACK_HOST").ok().filter(|s| !s.is_empty()))
    {
        Some(raw) => raw.parse().map_err(|e| format!("invalid host {raw}: {e}"))?,
        None => IpAddr::V4(DEFAULT_HOST),
    };
    let port = port
        .or_else(|| {
            env::var("IOS_LOOPBACK_PORT")
                .ok()
                .and_then(|s| s.parse::<u16>().ok())
        })
        .unwrap_or(DEFAULT_PORT);
    Ok(SocketAddr::new(ip, port))
}

pub fn resolve_pairing_file(explicit: Option<&str>) -> Result<PathBuf, String> {
    if let Some(p) = explicit.filter(|s| !s.is_empty()) {
        let path = PathBuf::from(p);
        if path.is_file() {
            return Ok(path);
        }
        return Err(format!("pairing file not found: {p}"));
    }
    if let Ok(p) = env::var("IOS_LOOPBACK_PAIRING_FILE") {
        let path = PathBuf::from(&p);
        if path.is_file() {
            return Ok(path);
        }
        return Err(format!("IOS_LOOPBACK_PAIRING_FILE not found: {p}"));
    }

    let home = env::var("HOME").unwrap_or_else(|_| "/root".into());
    let candidates = [
        PathBuf::from(&home).join(".config/ios-loopback/pairing.plist"),
        PathBuf::from("/root/.config/ios-loopback/pairing.plist"),
        PathBuf::from(&home).join(".cdtk/pairing/pairingFile.plist"),
    ];
    for c in &candidates {
        if c.is_file() {
            return Ok(c.clone());
        }
    }
    for dir in [
        PathBuf::from(&home).join(".config/ios-loopback"),
        PathBuf::from("/root/.config/ios-loopback"),
        PathBuf::from("/root/.cdtk/pairing"),
    ] {
        if let Ok(entries) = fs::read_dir(&dir) {
            let mut plists: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file()
                        && p.extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("plist") || e.eq_ignore_ascii_case("mobiledevicepairing"))
                })
                .collect();
            plists.sort();
            if let Some(first) = plists.into_iter().next() {
                return Ok(first);
            }
        }
    }
    Err(format!(
        "No Remote Pairing file found. Place it at {home}/.config/ios-loopback/pairing.plist (chmod 600) or set IOS_LOOPBACK_PAIRING_FILE."
    ))
}

pub fn check_pairing_file_info(path: &Path) -> Value {
    let meta = fs::metadata(path).ok();
    let mode = meta.as_ref().map(|m| m.permissions().mode() & 0o777);
    let mode_ok = mode.is_some_and(|m| (m & 0o077) == 0);
    let valid_rp = fs::read(path)
        .ok()
        .and_then(|b| RpPairingFile::from_bytes(&b).ok())
        .is_some();
    json!({
        "path": path.display().to_string(),
        "mode": mode.map(|m| format!("{m:04o}")),
        "mode_secure": mode_ok,
        "valid_remote_pairing": valid_rp,
    })
}

pub async fn probe_unauthenticated(addr: SocketAddr, timeout_secs: u64) -> Value {
    let dur = Duration::from_secs(timeout_secs.max(1));
    let t0 = Instant::now();
    let stream = match timeout(dur, TcpStream::connect(addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return json!({
                "tcp_ok": false,
                "handshake_ok": false,
                "error": format!("{e}"),
                "kind": format!("{:?}", e.kind()),
                "hint": if e.kind() == std::io::ErrorKind::ConnectionRefused {
                    "Connection refused on 49152: either loopback VPN is off, or phone is on cellular-only where remotepairingdeviced rejects cellular loopback (toggle cellular/airplane mode for 2-3s while running `ios-loopback connect --retry-secs 20`)."
                } else {
                    "Ensure Quantumult X, LocalDevVPN, or Surge loopback is active."
                }
            });
        }
        Err(_) => {
            return json!({
                "tcp_ok": false,
                "handshake_ok": false,
                "error": "TCP connect timeout",
                "hint": "Ensure Quantumult X, LocalDevVPN, or Surge loopback routes 10.7.0.1 back to the device."
            });
        }
    };
    let tcp_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let local_addr = stream.local_addr().ok().map(|a| a.to_string());
    let mut rpc = RemotePairingClient::new(RpPairingSocket::new(stream), "ios-loopback");
    let t1 = Instant::now();
    match timeout(dur, rpc.attempt_pair_verify()).await {
        Ok(Ok(_)) => json!({
            "tcp_ok": true,
            "handshake_ok": true,
            "local_addr": local_addr,
            "tcp_ms": (tcp_ms * 100.0).round() / 100.0,
            "handshake_ms": (t1.elapsed().as_secs_f64() * 100000.0).round() / 100.0,
        }),
        Ok(Err(e)) => json!({
            "tcp_ok": true,
            "handshake_ok": false,
            "local_addr": local_addr,
            "tcp_ms": (tcp_ms * 100.0).round() / 100.0,
            "error": format!("{e}"),
        }),
        Err(_) => json!({
            "tcp_ok": true,
            "handshake_ok": false,
            "local_addr": local_addr,
            "tcp_ms": (tcp_ms * 100.0).round() / 100.0,
            "error": "attempt_pair_verify timeout",
        }),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ConnectAttemptError {
    Retryable(String),
    Fatal(String),
}

impl ConnectAttemptError {
    fn into_message(self) -> String {
        match self {
            Self::Retryable(m) | Self::Fatal(m) => m,
        }
    }
}

fn is_fatal_pairing_error(err: &idevice::IdeviceError) -> bool {
    matches!(
        err,
        idevice::IdeviceError::RemotePairing(
            RemotePairingError::PairVerifyFailed
                | RemotePairingError::PairingRejected(_)
                | RemotePairingError::SrpAuthFailed
        )
    )
}

pub fn is_fatal_connect_error_message(msg: &str) -> bool {
    msg.contains("Pair verify failed")
        || msg.contains("Pairing rejected")
        || msg.contains("SRP auth failed")
        || msg.contains("invalid Remote Pairing file")
        || msg.contains("read pairing file")
        || msg.contains("No Remote Pairing file found")
        || msg.contains("pairing file not found")
}

impl TunnelSession {
    pub async fn connect_once(addr: SocketAddr, pair_path: &Path) -> Result<Self, String> {
        Self::connect_once_with_timeout(addr, pair_path, Duration::from_secs(5))
            .await
            .map_err(ConnectAttemptError::into_message)
    }

    async fn connect_once_with_timeout(
        addr: SocketAddr,
        pair_path: &Path,
        tcp_timeout: Duration,
    ) -> Result<Self, ConnectAttemptError> {
        let bytes = fs::read(pair_path)
            .map_err(|e| ConnectAttemptError::Fatal(format!("read pairing file: {e}")))?;
        let mut pairing = RpPairingFile::from_bytes(&bytes)
            .map_err(|e| ConnectAttemptError::Fatal(format!("invalid Remote Pairing file: {e}")))?;

        let dur = Duration::from_secs(6);
        let stream = timeout(tcp_timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| ConnectAttemptError::Retryable(format!("TCP connect to {addr} timed out")))?
            .map_err(|e| {
                ConnectAttemptError::Retryable(format!(
                    "TCP connect to {addr} failed: {e} (kind={:?})",
                    e.kind()
                ))
            })?;

        let mut rpc = RemotePairingClient::new(RpPairingSocket::new(stream), "ios-loopback");
        timeout(Duration::from_secs(8), rpc.attempt_pair_verify())
            .await
            .map_err(|_| {
                ConnectAttemptError::Retryable("Remote Pairing handshake timed out".to_string())
            })?
            .map_err(|e| {
                let msg = format!("Remote Pairing handshake failed: {e}");
                if is_fatal_pairing_error(&e) {
                    ConnectAttemptError::Fatal(msg)
                } else {
                    ConnectAttemptError::Retryable(msg)
                }
            })?;

        timeout(Duration::from_secs(8), rpc.validate_pairing(&mut pairing))
            .await
            .map_err(|_| {
                ConnectAttemptError::Retryable("Remote Pairing verification timed out".to_string())
            })?
            .map_err(|e| {
                if is_fatal_pairing_error(&e) {
                    ConnectAttemptError::Fatal(format!(
                        "Remote Pairing verification failed: {e} (pairing record is invalid or was removed on this device; re-pair and update pairing.plist)"
                    ))
                } else {
                    ConnectAttemptError::Retryable(format!(
                        "Remote Pairing verification failed: {e}"
                    ))
                }
            })?;

        let tunnel_port = timeout(dur, rpc.create_tcp_listener())
            .await
            .map_err(|_| ConnectAttemptError::Retryable("create_tcp_listener timed out".to_string()))?
            .map_err(|e| ConnectAttemptError::Retryable(format!("create_tcp_listener failed: {e}")))?;

        let tunnel_stream = timeout(dur, TcpStream::connect(SocketAddr::new(addr.ip(), tunnel_port)))
            .await
            .map_err(|_| ConnectAttemptError::Retryable("tunnel TCP connect timed out".to_string()))?
            .map_err(|e| ConnectAttemptError::Retryable(format!("tunnel TCP connect failed: {e}")))?;

        let tunnel = timeout(
            Duration::from_secs(8),
            connect_tls_psk_tunnel_native(tunnel_stream, rpc.encryption_key()),
        )
        .await
        .map_err(|_| ConnectAttemptError::Retryable("TLS-PSK tunnel handshake timed out".to_string()))?
        .map_err(|e| ConnectAttemptError::Retryable(format!("TLS-PSK tunnel failed: {e}")))?;

        let client = tunnel
            .info
            .client_address
            .parse()
            .map_err(|e| ConnectAttemptError::Retryable(format!("parse client_address: {e}")))?;
        let server = tunnel
            .info
            .server_address
            .parse()
            .map_err(|e| ConnectAttemptError::Retryable(format!("parse server_address: {e}")))?;
        let rsd_port = tunnel.info.server_rsd_port;
        let mtu = tunnel.info.mtu as usize;

        let mut adapter = Adapter::new(Box::new(tunnel.into_inner()), client, server);
        adapter.set_mss(mtu.saturating_sub(60));
        let mut adapter = adapter.to_async_handle();

        let rsd_stream = timeout(dur, adapter.connect(rsd_port))
            .await
            .map_err(|_| ConnectAttemptError::Retryable("RSD connect timed out".to_string()))?
            .map_err(|e| ConnectAttemptError::Retryable(format!("RSD connect failed: {e}")))?;
        let handshake = timeout(dur, RsdHandshake::new(rsd_stream))
            .await
            .map_err(|_| ConnectAttemptError::Retryable("RSD handshake timed out".to_string()))?
            .map_err(|e| ConnectAttemptError::Retryable(format!("RSD handshake failed: {e}")))?;

        let mut session = Self {
            adapter,
            rsd_port,
            handshake,
            connected_at: Instant::now(),
            host: addr.ip(),
            port: addr.port(),
            client_ip: client,
            server_ip: server,
            udid: None,
            product_version: None,
            ax: None,
            input: None,
            screen_size: None,
            _pairing: Some(rpc),
        };
        session
            .probe_lockdown()
            .await
            .map_err(ConnectAttemptError::Retryable)?;
        Ok(session)
    }

    #[cfg(feature = "usb")]
    pub async fn connect_usb() -> Result<Self, String> {
        let addr = UsbmuxdAddr::from_env_var().map_err(|e| format!("usbmuxd addr: {e}"))?;
        let mut mux = addr
            .connect(0)
            .await
            .map_err(|e| format!("usbmuxd connect: {e}"))?;
        let devs = mux
            .get_devices()
            .await
            .map_err(|e| format!("usbmuxd get_devices: {e}"))?;
        let usb = devs
            .into_iter()
            .find(|d| d.connection_type == Connection::Usb)
            .ok_or_else(|| "no USB iOS device connected".to_string())?;
        let provider = usb.to_provider(addr, "ios-loopback");
        let proxy = timeout(Duration::from_secs(10), CoreDeviceProxy::connect(&provider))
            .await
            .map_err(|_| "USB CoreDeviceProxy connect timed out".to_string())?
            .map_err(|e| format!("USB CoreDeviceProxy connect failed: {e}"))?;
        let rsd_port = proxy.tunnel_info().server_rsd_port;
        let client_ip: IpAddr = proxy
            .tunnel_info()
            .client_address
            .parse()
            .map_err(|e| format!("parse client_address: {e}"))?;
        let server_ip: IpAddr = proxy
            .tunnel_info()
            .server_address
            .parse()
            .map_err(|e| format!("parse server_address: {e}"))?;
        let adapter = proxy
            .create_software_tunnel()
            .map_err(|e| format!("create_software_tunnel: {e}"))?;
        let mut handle = adapter.to_async_handle();
        let dur = Duration::from_secs(6);
        let rsd_stream = timeout(dur, handle.connect(rsd_port))
            .await
            .map_err(|_| "USB RSD connect timed out".to_string())?
            .map_err(|e| format!("USB RSD connect failed: {e}"))?;
        let handshake = timeout(dur, RsdHandshake::new(rsd_stream))
            .await
            .map_err(|_| "USB RSD handshake timed out".to_string())?
            .map_err(|e| format!("USB RSD handshake failed: {e}"))?;

        let mut session = Self {
            adapter: handle,
            rsd_port,
            handshake,
            connected_at: Instant::now(),
            host: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 0,
            client_ip,
            server_ip,
            udid: Some(usb.udid),
            product_version: None,
            ax: None,
            input: None,
            screen_size: None,
            _pairing: None,
        };
        session.probe_lockdown().await?;
        Ok(session)
    }

    pub async fn connect_with_retry(
        addr: SocketAddr,
        pair_path: &Path,
        retry_secs: u64,
    ) -> Result<Self, String> {
        let tcp_timeout = if retry_secs > 0 {
            Duration::from_secs(2)
        } else {
            Duration::from_secs(5)
        };
        let deadline = Instant::now() + Duration::from_secs(retry_secs);
        loop {
            match Self::connect_once_with_timeout(addr, pair_path, tcp_timeout).await {
                Ok(s) => return Ok(s),
                Err(ConnectAttemptError::Fatal(e)) => return Err(e),
                Err(ConnectAttemptError::Retryable(e)) => {
                    if Instant::now() >= deadline {
                        return Err(e);
                    }
                    tokio::time::sleep(Duration::from_millis(150)).await;
                }
            }
        }
    }

    pub async fn refresh_services(&mut self) -> Result<(), String> {
        let dur = Duration::from_secs(5);
        let stream = timeout(dur, self.adapter.connect(self.rsd_port))
            .await
            .map_err(|_| "tunnel unresponsive; reconnect required".to_string())?
            .map_err(|e| format!("tunnel disconnected: {e}"))?;
        let hs = timeout(dur, RsdHandshake::new(stream))
            .await
            .map_err(|_| "RSD handshake timed out".to_string())?
            .map_err(|e| format!("RSD handshake failed: {e}"))?;
        self.handshake = hs;
        Ok(())
    }

    async fn probe_lockdown(&mut self) -> Result<(), String> {
        let dur = Duration::from_secs(5);
        let mut lock = timeout(
            dur,
            LockdownClient::connect_rsd(&mut self.adapter, &mut self.handshake),
        )
        .await
        .map_err(|_| "Lockdown connect timed out".to_string())?
        .map_err(|e| format!("Lockdown connect failed: {e}"))?;

        let ver = timeout(dur, lock.get_value(Some("ProductVersion"), None))
            .await
            .map_err(|_| "Lockdown ProductVersion timed out".to_string())?
            .map_err(|e| format!("Lockdown ProductVersion failed: {e}"))?;
        self.product_version = ver.as_string().map(str::to_owned);

        if let Ok(Ok(u)) = timeout(Duration::from_secs(3), lock.get_value(Some("UniqueDeviceID"), None)).await {
            self.udid = u.as_string().map(str::to_owned);
        }
        Ok(())
    }

    pub async fn status(&mut self) -> Result<Value, String> {
        self.refresh_services().await?;
        self.probe_lockdown().await?;
        Ok(json!({
            "connected": true,
            "endpoint": if self.port == 0 { "usb".to_string() } else { format!("{}:{}", self.host, self.port) },
            "services": self.handshake.services.len(),
            "product_version": self.product_version,
            "udid": self.udid,
            "uptime_secs": self.connected_at.elapsed().as_secs(),
            "ax_active": self.ax.as_ref().is_some_and(|a| !a.is_closed()),
            "input_active": self.input.is_some(),
        }))
    }

    pub async fn list_services(&mut self, filter: Option<&str>) -> Result<Value, String> {
        self.refresh_services().await?;
        let needle = filter.map(|s| s.to_lowercase());
        let mut names: Vec<String> = self
            .handshake
            .services
            .keys()
            .filter(|k| match &needle {
                Some(n) => k.to_lowercase().contains(n),
                None => true,
            })
            .cloned()
            .collect();
        names.sort();
        Ok(json!({
            "total": self.handshake.services.len(),
            "matched": names.len(),
            "services": names,
        }))
    }

    pub async fn device_info(&mut self) -> Result<Value, String> {
        self.refresh_services().await?;
        let dur = Duration::from_secs(6);
        let mut lock = timeout(
            dur,
            LockdownClient::connect_rsd(&mut self.adapter, &mut self.handshake),
        )
        .await
        .map_err(|_| "Lockdown connect timed out".to_string())?
        .map_err(|e| format!("Lockdown connect failed: {e}"))?;

        let keys = [
            "DeviceName",
            "ProductType",
            "ProductVersion",
            "BuildVersion",
            "HardwareModel",
            "CPUArchitecture",
            "UniqueDeviceID",
            "WiFiAddress",
            "TimeZone",
        ];
        let mut out = serde_json::Map::new();
        for key in keys {
            if let Ok(Ok(v)) = timeout(Duration::from_secs(2), lock.get_value(Some(key), None)).await {
                out.insert(key.to_string(), plist_to_json(&v));
            }
        }
        if let Ok(Ok(v)) = timeout(
            Duration::from_secs(2),
            lock.get_value(None, Some("com.apple.mobile.battery")),
        )
        .await
        {
            out.insert("Battery".to_string(), plist_to_json(&v));
        }
        Ok(Value::Object(out))
    }

    pub async fn battery_diagnostics(&mut self) -> Result<Value, String> {
        self.refresh_services().await?;
        let dur = Duration::from_secs(8);
        let mut diag = timeout(
            dur,
            DiagnosticsRelayClient::connect_rsd(&mut self.adapter, &mut self.handshake),
        )
        .await
        .map_err(|_| "DiagnosticsRelay connect timed out".to_string())?
        .map_err(|e| format!("DiagnosticsRelay connect failed: {e}"))?;

        let gas = timeout(dur, diag.gasguage())
            .await
            .map_err(|_| "GasGauge query timed out".to_string())?
            .map_err(|e| format!("GasGauge query failed: {e}"))?;
        let ioreg = timeout(
            dur,
            diag.ioregistry(None, None, Some("IOPMPowerSource")),
        )
        .await
        .ok()
        .and_then(|r| r.ok())
        .flatten();
        let _ = diag.goodbye().await;

        Ok(json!({
            "gas_gauge": gas.map(|d| plist_to_json(&plist::Value::Dictionary(d))),
            "io_power_source": ioreg.map(|d| plist_to_json(&plist::Value::Dictionary(d))),
        }))
    }

    pub async fn list_apps(
        &mut self,
        app_type: Option<&str>,
        filter: Option<&str>,
    ) -> Result<Value, String> {
        self.refresh_services().await?;
        let dur = Duration::from_secs(10);
        let mut inst = timeout(
            dur,
            InstallationProxyClient::connect_rsd(&mut self.adapter, &mut self.handshake),
        )
        .await
        .map_err(|_| "InstallationProxy connect timed out".to_string())?
        .map_err(|e| format!("InstallationProxy connect failed: {e}"))?;

        let raw = timeout(dur, inst.get_apps(app_type, None))
            .await
            .map_err(|_| "get_apps timed out".to_string())?
            .map_err(|e| format!("get_apps failed: {e}"))?;

        let needle = filter.map(|s| s.to_lowercase());
        let mut apps = Vec::new();
        for (bundle_id, val) in raw {
            let dict = val.as_dictionary();
            let name = dict
                .and_then(|d| d.get("CFBundleDisplayName").or_else(|| d.get("CFBundleName")))
                .and_then(|v| v.as_string())
                .unwrap_or("")
                .to_string();
            let version = dict
                .and_then(|d| d.get("CFBundleShortVersionString"))
                .and_then(|v| v.as_string())
                .unwrap_or("")
                .to_string();
            let build = dict
                .and_then(|d| d.get("CFBundleVersion"))
                .and_then(|v| v.as_string())
                .unwrap_or("")
                .to_string();
            let kind = dict
                .and_then(|d| d.get("ApplicationType"))
                .and_then(|v| v.as_string())
                .unwrap_or("")
                .to_string();
            if let Some(ref n) = needle {
                if !bundle_id.to_lowercase().contains(n) && !name.to_lowercase().contains(n) {
                    continue;
                }
            }
            apps.push(json!({
                "bundle_id": bundle_id,
                "name": name,
                "version": version,
                "build": build,
                "type": kind,
            }));
        }
        apps.sort_by(|a, b| {
            a["bundle_id"]
                .as_str()
                .unwrap_or("")
                .cmp(b["bundle_id"].as_str().unwrap_or(""))
        });
        Ok(json!({
            "count": apps.len(),
            "apps": apps,
        }))
    }

    pub async fn list_profiles(&mut self) -> Result<Value, String> {
        self.refresh_services().await?;
        let dur = Duration::from_secs(10);
        let mut mis = timeout(
            dur,
            MisagentClient::connect_rsd(&mut self.adapter, &mut self.handshake),
        )
        .await
        .map_err(|_| "Misagent connect timed out".to_string())?
        .map_err(|e| format!("Misagent connect failed: {e}"))?;

        let raw_profiles = timeout(dur, mis.copy_all())
            .await
            .map_err(|_| "Misagent copy_all timed out".to_string())?
            .map_err(|e| format!("Misagent copy_all failed: {e}"))?;

        let mut profiles = Vec::new();
        for blob in raw_profiles {
            if let Some(xml) = extract_plist_xml(&blob) {
                if let Ok(plist::Value::Dictionary(dict)) = plist::from_bytes::<plist::Value>(xml) {
                    let uuid = dict.get("UUID").and_then(|v| v.as_string()).unwrap_or("");
                    let name = dict.get("Name").and_then(|v| v.as_string()).unwrap_or("");
                    let team = dict
                        .get("TeamName")
                        .and_then(|v| v.as_string())
                        .unwrap_or("");
                    let exp = dict
                        .get("ExpirationDate")
                        .and_then(|v| v.as_date())
                        .map(|d| d.to_xml_format())
                        .unwrap_or_default();
                    let app_id = dict
                        .get("Entitlements")
                        .and_then(|v| v.as_dictionary())
                        .and_then(|e| e.get("application-identifier"))
                        .and_then(|v| v.as_string())
                        .unwrap_or("");
                    profiles.push(json!({
                        "uuid": uuid,
                        "name": name,
                        "team": team,
                        "app_id": app_id,
                        "expires": exp,
                    }));
                }
            }
        }
        Ok(json!({
            "count": profiles.len(),
            "profiles": profiles,
        }))
    }

    pub async fn syslog(&mut self, max_lines: usize, max_secs: u64) -> Result<Value, String> {
        self.refresh_services().await?;
        let mut relay = timeout(
            Duration::from_secs(6),
            SyslogRelayClient::connect_rsd(&mut self.adapter, &mut self.handshake),
        )
        .await
        .map_err(|_| "SyslogRelay connect timed out".to_string())?
        .map_err(|e| format!("SyslogRelay connect failed: {e}"))?;

        let deadline = Instant::now() + Duration::from_secs(max_secs.max(1));
        let mut lines = Vec::new();
        while lines.len() < max_lines {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            match timeout(rem, relay.next()).await {
                Ok(Ok(line)) => lines.push(line),
                Ok(Err(e)) => {
                    if lines.is_empty() {
                        return Err(format!("syslog read failed: {e}"));
                    }
                    break;
                }
                Err(_) => break,
            }
        }
        Ok(json!({
            "count": lines.len(),
            "lines": lines,
        }))
    }

    pub async fn install_ipa(&mut self, ipa_path: &str) -> Result<Value, String> {
        self.refresh_services().await?;
        let mut input =
            fs::File::open(ipa_path).map_err(|e| format!("open {ipa_path}: {e}"))?;
        let mut afc = timeout(
            Duration::from_secs(8),
            AfcClient::connect_rsd(&mut self.adapter, &mut self.handshake),
        )
        .await
        .map_err(|_| "AFC connect timed out".to_string())?
        .map_err(|e| format!("AFC connect failed: {e}"))?;

        if afc.get_file_info("PublicStaging").await.is_err() {
            afc.mk_dir("PublicStaging")
                .await
                .map_err(|e| format!("AFC mkdir PublicStaging failed: {e}"))?;
        }
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let remote = format!("PublicStaging/ios-loopback-{stamp}.ipa");

        let res = async {
            let mut f = afc
                .open(&remote, AfcFopenMode::WrOnly)
                .await
                .map_err(|e| format!("AFC open failed: {e}"))?;
            let mut buf = vec![0u8; 256 * 1024];
            let mut total = 0usize;
            loop {
                let n = input.read(&mut buf).map_err(|e| format!("read IPA: {e}"))?;
                if n == 0 {
                    break;
                }
                f.write_entire(&buf[..n])
                    .await
                    .map_err(|e| format!("AFC write failed: {e}"))?;
                total += n;
            }
            f.close().await.map_err(|e| format!("AFC close failed: {e}"))?;

            let mut inst = InstallationProxyClient::connect_rsd(
                &mut self.adapter,
                &mut self.handshake,
            )
            .await
            .map_err(|e| format!("InstallationProxy connect failed: {e}"))?;
            inst.install(&remote, None)
                .await
                .map_err(|e| format!("install failed: {e}"))?;
            Ok::<usize, String>(total)
        }
        .await;
        let _ = afc.remove(&remote).await;

        let uploaded_bytes = res?;
        Ok(json!({
            "installed": true,
            "ipa": ipa_path,
            "uploaded_bytes": uploaded_bytes,
        }))
    }

    pub async fn uninstall_app(&mut self, bundle_id: &str) -> Result<Value, String> {
        self.refresh_services().await?;
        let mut inst = timeout(
            Duration::from_secs(8),
            InstallationProxyClient::connect_rsd(&mut self.adapter, &mut self.handshake),
        )
        .await
        .map_err(|_| "InstallationProxy connect timed out".to_string())?
        .map_err(|e| format!("InstallationProxy connect failed: {e}"))?;
        inst.uninstall(bundle_id, None)
            .await
            .map_err(|e| format!("uninstall {bundle_id} failed: {e}"))?;
        Ok(json!({
            "uninstalled": true,
            "bundle_id": bundle_id,
        }))
    }

    pub async fn afc_ls(&mut self, path: &str) -> Result<Value, String> {
        self.refresh_services().await?;
        let mut afc = AfcClient::connect_rsd(&mut self.adapter, &mut self.handshake)
            .await
            .map_err(|e| format!("AFC connect failed: {e}"))?;
        let entries = afc
            .list_dir(path)
            .await
            .map_err(|e| format!("AFC list_dir {path} failed: {e}"))?;
        Ok(json!({ "path": path, "entries": entries }))
    }

    pub async fn afc_get(&mut self, remote: &str, local: &str) -> Result<Value, String> {
        self.refresh_services().await?;
        let mut afc = AfcClient::connect_rsd(&mut self.adapter, &mut self.handshake)
            .await
            .map_err(|e| format!("AFC connect failed: {e}"))?;
        let mut f = afc
            .open(remote, AfcFopenMode::RdOnly)
            .await
            .map_err(|e| format!("AFC open {remote} failed: {e}"))?;
        let data = f
            .read_entire()
            .await
            .map_err(|e| format!("AFC read {remote} failed: {e}"))?;
        let _ = f.close().await;
        fs::write(local, &data).map_err(|e| format!("write {local}: {e}"))?;
        Ok(json!({ "remote": remote, "local": local, "bytes": data.len() }))
    }

    pub async fn afc_put(&mut self, local: &str, remote: &str) -> Result<Value, String> {
        self.refresh_services().await?;
        let data = fs::read(local).map_err(|e| format!("read {local}: {e}"))?;
        let mut afc = AfcClient::connect_rsd(&mut self.adapter, &mut self.handshake)
            .await
            .map_err(|e| format!("AFC connect failed: {e}"))?;
        let mut f = afc
            .open(remote, AfcFopenMode::WrOnly)
            .await
            .map_err(|e| format!("AFC open {remote} failed: {e}"))?;
        f.write_entire(&data)
            .await
            .map_err(|e| format!("AFC write {remote} failed: {e}"))?;
        f.close().await.map_err(|e| format!("AFC close: {e}"))?;
        Ok(json!({ "local": local, "remote": remote, "bytes": data.len() }))
    }

    pub async fn sandbox_ls(
        &mut self,
        bundle_id: &str,
        documents_only: bool,
        path: &str,
    ) -> Result<Value, String> {
        self.refresh_services().await?;
        let ha = HouseArrestClient::connect_rsd(&mut self.adapter, &mut self.handshake)
            .await
            .map_err(|e| format!("HouseArrest connect failed: {e}"))?;
        let mut afc = if documents_only {
            ha.vend_documents(bundle_id)
                .await
                .map_err(|e| format!("vend_documents({bundle_id}) failed: {e}"))?
        } else {
            ha.vend_container(bundle_id)
                .await
                .map_err(|e| format!("vend_container({bundle_id}) failed: {e}"))?
        };
        let entries = afc
            .list_dir(path)
            .await
            .map_err(|e| format!("sandbox list_dir {path} failed: {e}"))?;
        Ok(json!({
            "bundle_id": bundle_id,
            "scope": if documents_only { "documents" } else { "container" },
            "path": path,
            "entries": entries,
        }))
    }

    pub async fn sandbox_get(
        &mut self,
        bundle_id: &str,
        documents_only: bool,
        remote: &str,
        local: &str,
    ) -> Result<Value, String> {
        self.refresh_services().await?;
        let ha = HouseArrestClient::connect_rsd(&mut self.adapter, &mut self.handshake)
            .await
            .map_err(|e| format!("HouseArrest connect failed: {e}"))?;
        let mut afc = if documents_only {
            ha.vend_documents(bundle_id)
                .await
                .map_err(|e| format!("vend_documents({bundle_id}) failed: {e}"))?
        } else {
            ha.vend_container(bundle_id)
                .await
                .map_err(|e| format!("vend_container({bundle_id}) failed: {e}"))?
        };
        let mut f = afc
            .open(remote, AfcFopenMode::RdOnly)
            .await
            .map_err(|e| format!("sandbox open {remote} failed: {e}"))?;
        let data = f
            .read_entire()
            .await
            .map_err(|e| format!("sandbox read {remote} failed: {e}"))?;
        let _ = f.close().await;
        fs::write(local, &data).map_err(|e| format!("write {local}: {e}"))?;
        Ok(json!({
            "bundle_id": bundle_id,
            "remote": remote,
            "local": local,
            "bytes": data.len(),
        }))
    }

    async fn connect_dvt(&mut self) -> Result<RemoteServerClient<Box<dyn ReadWrite>>, String> {
        self.refresh_services().await?;
        let mut dvt = timeout(
            Duration::from_secs(8),
            RemoteServerClient::<Box<dyn ReadWrite>>::connect_rsd(
                &mut self.adapter,
                &mut self.handshake,
            ),
        )
        .await
        .map_err(|_| "DVT connect timed out (is Developer Disk Image mounted?)".to_string())?
        .map_err(|e| format!("DVT connect failed (requires Developer Mode + mounted DDI): {e}"))?;
        timeout(Duration::from_secs(6), dvt.read_message(0))
            .await
            .map_err(|_| "DVT initial handshake timed out".to_string())?
            .map_err(|e| format!("DVT initial handshake failed: {e}"))?;
        Ok(dvt)
    }

    pub async fn screenshot(&mut self, out_path: &str) -> Result<Value, String> {
        let t0 = Instant::now();
        let (png, source) =
            if let Ok(png) = ui::fast_screenshot_png(&mut self.adapter, &mut self.handshake).await {
                (png, "screencaptureservice")
            } else {
                let mut dvt = self.connect_dvt().await?;
                let mut sc = ScreenshotClient::new(&mut dvt)
                    .await
                    .map_err(|e| format!("ScreenshotClient open failed: {e}"))?;
                let png = timeout(Duration::from_secs(12), sc.take_screenshot())
                    .await
                    .map_err(|_| "take_screenshot timed out".to_string())?
                    .map_err(|e| format!("take_screenshot failed: {e}"))?;
                (png, "dvt")
            };
        fs::write(out_path, &png).map_err(|e| format!("write {out_path}: {e}"))?;
        let dims = ui::parse_png_dimensions(&png);
        let logical = self.ensure_screen_size().await.ok();
        let (scale, point_w, point_h) = match (dims, logical) {
            (Some((pw, ph)), Some((lw, lh))) if lw > 0.0 && lh > 0.0 => {
                let long_px = (pw.max(ph)) as f64;
                let long_pt = lw.max(lh);
                let raw_scale = long_px / long_pt;
                let s = (raw_scale * 10.0).round() / 10.0;
                let s = if s > 0.0 { s } else { 1.0 };
                let pt_w = ((pw as f64 / s) * 10.0).round() / 10.0;
                let pt_h = ((ph as f64 / s) * 10.0).round() / 10.0;
                (Some(s), Some(pt_w), Some(pt_h))
            }
            (_, Some((lw, lh))) => (None, Some(lw), Some(lh)),
            _ => (None, None, None),
        };
        Ok(json!({
            "path": out_path,
            "bytes": png.len(),
            "source": source,
            "pixel_width": dims.map(|d| d.0),
            "pixel_height": dims.map(|d| d.1),
            "point_width": point_w,
            "point_height": point_h,
            "scale": scale,
            "elapsed_ms": t0.elapsed().as_millis(),
        }))
    }

    async fn ensure_ax(&mut self) -> Result<&mut AxSession, String> {
        if self.ax.as_ref().is_some_and(|a| a.is_closed()) {
            self.ax = None;
        }
        if self.ax.is_none() {
            let ax = AxSession::open(&mut self.adapter, &self.handshake).await?;
            self.ax = Some(ax);
        }
        Ok(self.ax.as_mut().unwrap())
    }

    async fn ensure_screen_size(&mut self) -> Result<(f64, f64), String> {
        if let Some(sz) = self.screen_size {
            return Ok(sz);
        }
        if let Some(sz) = self.ax.as_ref().and_then(|a| a.last_screen_size) {
            self.screen_size = Some(sz);
            return Ok(sz);
        }
        let sz = ui::get_screen_size(&mut self.adapter, &mut self.handshake).await?;
        self.screen_size = Some(sz);
        Ok(sz)
    }

    async fn ensure_input(&mut self) -> Result<&mut InputSession, String> {
        if self.input.is_none() {
            let inp = InputSession::open(
                &mut self.adapter,
                &mut self.handshake,
                self.client_ip,
                self.server_ip,
            )
            .await?;
            self.input = Some(inp);
        }
        Ok(self.input.as_mut().unwrap())
    }

    pub async fn ui_tree(
        &mut self,
        full: bool,
        timeout_ms: u64,
        include_offscreen: bool,
        all_apps: bool,
        filter: Option<&str>,
        role: Option<&str>,
        max_elements: Option<usize>,
        fallback_png: Option<&str>,
    ) -> Result<Value, String> {
        let res = {
            let ax = self.ensure_ax().await?;
            ax.read_tree(
                full,
                timeout_ms,
                include_offscreen,
                all_apps,
                filter,
                role,
                max_elements,
            )
            .await
        };
        match res {
            Ok(v) => {
                if let (Some(w), Some(h)) = (v["width"].as_f64(), v["height"].as_f64()) {
                    if w > 0.0 && h > 0.0 {
                        self.screen_size = Some((w, h));
                    }
                }
                Ok(v)
            }
            Err(e) => {
                if let Some(path) = fallback_png {
                    let cap = self.screenshot(path).await?;
                    return Ok(json!({
                        "fallback": "screenshot",
                        "channel_recommended": "ocr",
                        "ax_error": e,
                        "screenshot": cap,
                        "hint": "AX tree timed out; use OCR on screenshot and divide pixel coordinates by screenshot.scale before ui tap, then return to ui tree on the next screen.",
                    }));
                }
                Err(e)
            }
        }
    }

    pub async fn ui_find(
        &mut self,
        query: &str,
        role: Option<&str>,
        exact: bool,
        refresh: bool,
        timeout_ms: u64,
    ) -> Result<Value, String> {
        let need_read = refresh
            || self
                .ax
                .as_ref()
                .is_none_or(|a| a.is_closed() || a.last_screen().is_none());
        if need_read {
            let _ = self
                .ui_tree(false, timeout_ms, false, false, None, None, None, None)
                .await?;
        }
        let ax = self.ensure_ax().await?;
        ax.find_cached(query, role, exact)
    }

    pub async fn ui_ask(
        &mut self,
        id: &str,
        attr: &str,
        timeout_ms: u64,
    ) -> Result<Value, String> {
        let ax = self.ensure_ax().await?;
        ax.ask(id, attr, timeout_ms).await
    }

    pub async fn ui_ax_action(&mut self, id: &str, action_name: &str) -> Result<Value, String> {
        let action = AxAction::parse(action_name)?;
        let ax = self.ensure_ax().await?;
        ax.perform_action(id, action).await
    }

    pub async fn ui_tap(
        &mut self,
        x: Option<f64>,
        y: Option<f64>,
        id: Option<&str>,
        text: Option<&str>,
        role: Option<&str>,
        use_ax: bool,
        hold_ms: u64,
        double: bool,
    ) -> Result<Value, String> {
        let resolved_id_owned: Option<String> = if id.is_none() {
            if let Some(q) = text {
                let found = self.ui_find(q, role, false, false, 3000).await?;
                if !found["found"].as_bool().unwrap_or(false) {
                    return Err(format!(
                        "no element matching `{q}` in cached tree (run `ui tree` or `ui find --refresh`)"
                    ));
                }
                let vis = found["visibility"].as_str().unwrap_or("in_view");
                if vis == "offscreen" && !use_ax {
                    return Err(format!(
                        "element matching `{q}` is offscreen; scroll it into view with `ui page` before tapping"
                    ));
                }
                found["element"]["id"].as_str().map(String::from)
            } else {
                None
            }
        } else {
            None
        };
        let effective_id = id.or(resolved_id_owned.as_deref());

        if use_ax {
            let el_id = effective_id.ok_or("--ax tap requires --id <ELEMENT_ID> or --text <TEXT>")?;
            return self.ui_ax_action(el_id, "press").await;
        }
        let t0 = Instant::now();
        let (tx, ty, label) = if let Some(el_id) = effective_id {
            let ax = self
                .ax
                .as_ref()
                .ok_or("no cached AX tree; run `ui tree` first before tapping by --id")?;
            let el = ax.resolve_element(el_id)?;
            let frame = el
                .frame
                .ok_or_else(|| format!("element `{el_id}` has no frame; pass coordinates or use --ax"))?;
            let (cx, cy) = frame.center();
            (cx, cy, el.label)
        } else {
            match (x, y) {
                (Some(x), Some(y)) => (x, y, None),
                _ => return Err("provide coordinates <X> <Y>, --id <ELEMENT_ID>, or --text <TEXT>".into()),
            }
        };
        let screen = self.ensure_screen_size().await?;
        let was_warm = self.input.is_some();
        let inp = self.ensure_input().await?;
        inp.tap(screen, tx, ty, hold_ms, double).await?;
        Ok(json!({
            "tapped": true,
            "x": tx,
            "y": ty,
            "double": double,
            "label": label,
            "input_method": "hid",
            "session_warm": was_warm,
            "screen": [screen.0, screen.1],
            "elapsed_ms": t0.elapsed().as_millis(),
        }))
    }

    pub async fn ui_page(
        &mut self,
        direction: &str,
        distance: f64,
        read_after: bool,
        timeout_ms: u64,
    ) -> Result<Value, String> {
        let t0 = Instant::now();
        let dir = direction.trim().to_lowercase();
        let frac = distance.clamp(0.2, 0.85);
        let screen = self.ensure_screen_size().await?;
        let (w, h) = screen;
        let mid_x = (w * 0.5 * 10.0).round() / 10.0;
        let mid_y = (h * 0.5 * 10.0).round() / 10.0;
        let dy = (h * frac * 0.5).min(h * 0.36);
        let dx = (w * frac * 0.5).min(w * 0.38);

        let (from, to) = match dir.as_str() {
            "down" => ((mid_x, (mid_y + dy).min(h - 80.0)), (mid_x, (mid_y - dy).max(90.0))),
            "up" => ((mid_x, (mid_y - dy).max(90.0)), (mid_x, (mid_y + dy).min(h - 80.0))),
            "right" => (((mid_x + dx).min(w - 20.0), mid_y), ((mid_x - dx).max(20.0), mid_y)),
            "left" => (((mid_x - dx).max(20.0), mid_y), ((mid_x + dx).min(w - 20.0), mid_y)),
            other => {
                return Err(format!(
                    "unknown page direction `{other}` (use down, up, left, right)"
                ));
            }
        };

        let mut before_fp = self
            .ax
            .as_ref()
            .and_then(|a| a.last_screen())
            .map(|s| s.visible_fingerprint());
        let mut before_texts: HashSet<String> = self
            .ax
            .as_ref()
            .and_then(|a| a.last_screen())
            .map(|s| s.visible_texts().into_iter().collect())
            .unwrap_or_default();

        if read_after && before_fp.is_none() {
            if self
                .ui_tree(false, timeout_ms.min(2000), false, false, None, None, None, None)
                .await
                .is_ok()
            {
                before_fp = self
                    .ax
                    .as_ref()
                    .and_then(|a| a.last_screen())
                    .map(|s| s.visible_fingerprint());
                before_texts = self
                    .ax
                    .as_ref()
                    .and_then(|a| a.last_screen())
                    .map(|s| s.visible_texts().into_iter().collect())
                    .unwrap_or_default();
            }
        }

        let inp = self.ensure_input().await?;
        inp.swipe(screen, from, to, 420, false).await?;

        if !read_after {
            return Ok(json!({
                "paged": true,
                "direction": dir,
                "from": [from.0, from.1],
                "to": [to.0, to.1],
                "moved": Value::Null,
                "at_end": false,
                "elapsed_ms": t0.elapsed().as_millis(),
            }));
        }

        tokio::time::sleep(Duration::from_millis(120)).await;
        let post_ok = self
            .ui_tree(false, timeout_ms, false, false, None, None, None, None)
            .await
            .is_ok();

        if !post_ok {
            return Ok(json!({
                "paged": true,
                "direction": dir,
                "from": [from.0, from.1],
                "to": [to.0, to.1],
                "moved": Value::Null,
                "at_end": false,
                "channel_recommended": "ocr",
                "hint": "Page gesture completed, but AX tree timed out afterward; take a screenshot to inspect this screen.",
                "elapsed_ms": t0.elapsed().as_millis(),
            }));
        }

        let (after_fp, after_texts) = self
            .ax
            .as_ref()
            .and_then(|a| a.last_screen())
            .map(|s| (s.visible_fingerprint(), s.visible_texts()))
            .unwrap_or_default();
        let moved = before_fp.as_ref().map(|b| *b != after_fp);
        let at_end = moved == Some(false);
        let new_texts: Vec<String> = after_texts
            .into_iter()
            .filter(|t| !before_texts.contains(t))
            .collect();
        let hint = if at_end {
            Some("Content did not move (at_end=true); stop paging in this direction.")
        } else {
            None
        };

        Ok(json!({
            "paged": true,
            "direction": dir,
            "from": [from.0, from.1],
            "to": [to.0, to.1],
            "moved": moved,
            "at_end": at_end,
            "new_texts": new_texts,
            "hint": hint,
            "elapsed_ms": t0.elapsed().as_millis(),
        }))
    }

    pub async fn ui_swipe(
        &mut self,
        x1: f64,
        y1: f64,
        x2: f64,
        y2: f64,
        duration_ms: u64,
        flick: bool,
    ) -> Result<Value, String> {
        let t0 = Instant::now();
        let screen = self.ensure_screen_size().await?;
        let was_warm = self.input.is_some();
        let inp = self.ensure_input().await?;
        inp.swipe(screen, (x1, y1), (x2, y2), duration_ms, flick)
            .await?;
        Ok(json!({
            "swiped": true,
            "from": [x1, y1],
            "to": [x2, y2],
            "duration_ms": duration_ms,
            "flick": flick,
            "session_warm": was_warm,
            "elapsed_ms": t0.elapsed().as_millis(),
        }))
    }

    pub async fn ui_key(&mut self, combo: &str) -> Result<Value, String> {
        let t0 = Instant::now();
        let parsed = ui::parse_key_combo(combo)?;
        let inp = self.ensure_input().await?;
        inp.press_keys(&[parsed]).await?;
        Ok(json!({
            "pressed": combo,
            "elapsed_ms": t0.elapsed().as_millis(),
        }))
    }

    pub async fn ui_type(&mut self, text: &str, clear: bool, submit: bool) -> Result<Value, String> {
        let t0 = Instant::now();
        ui::clipboard_set(&mut self.adapter, &mut self.handshake, text).await?;
        let mut combos = Vec::new();
        if clear {
            combos.push((KEY_A, vec![MOD_COMMAND]));
            combos.push((KEY_BACKSPACE, vec![]));
        }
        combos.push((KEY_V, vec![MOD_COMMAND]));
        if submit {
            combos.push((KEY_RETURN, vec![]));
        }
        let inp = self.ensure_input().await?;
        inp.press_keys(&combos).await?;
        Ok(json!({
            "typed": true,
            "chars": text.chars().count(),
            "cleared": clear,
            "submitted": submit,
            "elapsed_ms": t0.elapsed().as_millis(),
        }))
    }

    pub async fn ui_button(&mut self, name: &str, hold_ms: Option<u64>) -> Result<Value, String> {
        let t0 = Instant::now();
        let inp = self.ensure_input().await?;
        inp.button(name, hold_ms).await?;
        Ok(json!({
            "button": name,
            "pressed": true,
            "elapsed_ms": t0.elapsed().as_millis(),
        }))
    }

    pub async fn ui_clipboard_get(&mut self) -> Result<Value, String> {
        let t0 = Instant::now();
        let (text, change_count) =
            ui::clipboard_get(&mut self.adapter, &mut self.handshake).await?;
        Ok(json!({
            "text": text,
            "change_count": change_count,
            "elapsed_ms": t0.elapsed().as_millis(),
        }))
    }

    pub async fn ui_clipboard_set(&mut self, text: &str) -> Result<Value, String> {
        let t0 = Instant::now();
        ui::clipboard_set(&mut self.adapter, &mut self.handshake, text).await?;
        Ok(json!({
            "set": true,
            "chars": text.chars().count(),
            "elapsed_ms": t0.elapsed().as_millis(),
        }))
    }

    pub async fn ui_stop(&mut self) -> Result<Value, String> {
        let had_input = self.input.is_some();
        let had_ax = self.ax.is_some();
        if let Some(inp) = self.input.take() {
            inp.close().await;
        }
        self.ax = None;
        Ok(json!({
            "stopped": true,
            "input_was_active": had_input,
            "ax_was_active": had_ax,
        }))
    }

    pub async fn cleanup_idle_input(&mut self, max_idle: Duration) {
        let stale = self
            .input
            .as_ref()
            .is_some_and(|inp| inp.last_used.elapsed() >= max_idle);
        if stale {
            if let Some(inp) = self.input.take() {
                inp.close().await;
            }
        }
    }

    pub async fn set_location(&mut self, lat: f64, lon: f64) -> Result<Value, String> {
        let mut dvt = self.connect_dvt().await?;
        let mut loc = LocationSimulationClient::new(&mut dvt)
            .await
            .map_err(|e| format!("LocationSimulationClient open failed: {e}"))?;
        timeout(Duration::from_secs(8), loc.set(lat, lon))
            .await
            .map_err(|_| "set location timed out".to_string())?
            .map_err(|e| format!("set location failed: {e}"))?;
        Ok(json!({
            "simulated": true,
            "latitude": lat,
            "longitude": lon,
        }))
    }

    pub async fn clear_location(&mut self) -> Result<Value, String> {
        let mut dvt = self.connect_dvt().await?;
        let mut loc = LocationSimulationClient::new(&mut dvt)
            .await
            .map_err(|e| format!("LocationSimulationClient open failed: {e}"))?;
        timeout(Duration::from_secs(8), loc.clear())
            .await
            .map_err(|_| "clear location timed out".to_string())?
            .map_err(|e| format!("clear location failed: {e}"))?;
        Ok(json!({
            "cleared": true,
        }))
    }

    pub async fn launch_app(
        &mut self,
        bundle_id: &str,
        kill_existing: bool,
    ) -> Result<Value, String> {
        let mut dvt = self.connect_dvt().await?;
        let mut pc = ProcessControlClient::new(&mut dvt)
            .await
            .map_err(|e| format!("ProcessControlClient open failed: {e}"))?;
        let pid = timeout(
            Duration::from_secs(10),
            pc.launch_app(bundle_id, None, None, false, kill_existing),
        )
        .await
        .map_err(|_| "launch_app timed out".to_string())?
        .map_err(|e| format!("launch_app({bundle_id}) failed: {e}"))?;
        Ok(json!({
            "bundle_id": bundle_id,
            "pid": pid,
            "kill_existing": kill_existing,
        }))
    }
}

fn extract_plist_xml(blob: &[u8]) -> Option<&[u8]> {
    let start_tag = b"<?xml";
    let end_tag = b"</plist>";
    let s = blob.windows(start_tag.len()).position(|w| w == start_tag)?;
    let e = blob[s..].windows(end_tag.len()).position(|w| w == end_tag)?;
    Some(&blob[s..s + e + end_tag.len()])
}

fn plist_to_json(v: &plist::Value) -> Value {
    match v {
        plist::Value::Array(arr) => Value::Array(arr.iter().map(plist_to_json).collect()),
        plist::Value::Dictionary(dict) => {
            let mut m = serde_json::Map::new();
            for (k, val) in dict {
                m.insert(k.clone(), plist_to_json(val));
            }
            Value::Object(m)
        }
        plist::Value::Boolean(b) => Value::Bool(*b),
        plist::Value::Data(d) => Value::String(format!("<{} bytes>", d.len())),
        plist::Value::Date(d) => Value::String(d.to_xml_format()),
        plist::Value::Real(f) => serde_json::Number::from_f64(*f)
            .map(Value::Number)
            .unwrap_or(Value::Null),
        plist::Value::Integer(i) => {
            if let Some(n) = i.as_signed() {
                json!(n)
            } else if let Some(n) = i.as_unsigned() {
                json!(n)
            } else {
                Value::Null
            }
        }
        plist::Value::String(s) => Value::String(s.clone()),
        plist::Value::Uid(u) => json!(u.get()),
        _ => Value::Null,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_endpoint_defaults_and_overrides() {
        let def = resolve_endpoint(None, None).unwrap();
        assert_eq!(def, SocketAddr::new(IpAddr::V4(DEFAULT_HOST), DEFAULT_PORT));

        let custom = resolve_endpoint(Some("127.0.0.1"), Some(50000)).unwrap();
        assert_eq!(custom.port(), 50000);
        assert!(resolve_endpoint(Some("not-an-ip"), None).is_err());
    }

    #[test]
    fn extract_plist_xml_finds_embedded_xml_document() {
        let blob = b"CMS_HEADER<?xml version=\"1.0\"?><plist version=\"1.0\"><dict/></plist>TRAILER";
        let xml = extract_plist_xml(blob).expect("xml");
        assert!(xml.starts_with(b"<?xml"));
        assert!(xml.ends_with(b"</plist>"));
        assert!(extract_plist_xml(b"no plist here").is_none());
    }

    #[test]
    fn plist_to_json_converts_basic_types() {
        let mut dict = plist::Dictionary::new();
        dict.insert("name".into(), plist::Value::String("iPhone".into()));
        dict.insert("ok".into(), plist::Value::Boolean(true));
        dict.insert("count".into(), plist::Value::Integer(42.into()));
        dict.insert("raw".into(), plist::Value::Data(vec![1, 2, 3]));
        let j = plist_to_json(&plist::Value::Dictionary(dict));
        assert_eq!(j["name"], json!("iPhone"));
        assert_eq!(j["ok"], json!(true));
        assert_eq!(j["count"], json!(42));
        assert_eq!(j["raw"], json!("<3 bytes>"));
    }

    #[test]
    fn check_pairing_file_info_detects_generated_rp_record() {
        let tmp = env::temp_dir().join(format!("ios-loopback-test-{}.plist", std::process::id()));
        let valid = RpPairingFile::generate("ios-loopback-test").to_bytes();
        fs::write(&tmp, valid).unwrap();
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        let info = check_pairing_file_info(&tmp);
        let _ = fs::remove_file(&tmp);
        assert_eq!(info["valid_remote_pairing"], json!(true));
        assert_eq!(info["mode_secure"], json!(true));
    }

    #[test]
    fn classifies_fatal_pairing_errors_for_fast_fail() {
        assert!(is_fatal_pairing_error(&idevice::IdeviceError::RemotePairing(
            RemotePairingError::PairVerifyFailed
        )));
        assert!(is_fatal_pairing_error(&idevice::IdeviceError::RemotePairing(
            RemotePairingError::SrpAuthFailed
        )));
        assert!(is_fatal_pairing_error(&idevice::IdeviceError::RemotePairing(
            RemotePairingError::PairingRejected("denied".into())
        )));
        assert!(!is_fatal_pairing_error(&idevice::IdeviceError::Socket(
            std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset")
        )));
        assert!(is_fatal_connect_error_message(
            "Remote Pairing verification failed: Pair verify failed (pairing record is invalid)"
        ));
        assert!(!is_fatal_connect_error_message(
            "TCP connect to 10.7.0.1:49152 failed: Connection refused"
        ));
    }

    #[test]
    fn connect_with_retry_fails_fast_on_invalid_pairing_file() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let tmp = env::temp_dir().join(format!("ios-loopback-bad-{}.plist", std::process::id()));
        fs::write(&tmp, b"not-a-valid-plist").unwrap();
        let start = Instant::now();
        let err = rt
            .block_on(TunnelSession::connect_with_retry(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
                &tmp,
                15,
            ))
            .err()
            .expect("expected error");
        let _ = fs::remove_file(&tmp);
        assert!(err.contains("invalid Remote Pairing file"), "err={err}");
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "should fail immediately without waiting retry_secs, took {:?}",
            start.elapsed()
        );
    }
}
