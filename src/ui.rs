//! Watermark-free synthetic touch, swipe, keyboard, hardware button, and fast
//! screenshot / clipboard controller over CoreDevice RSD services.
//!
//! Uses an audio-only `com.apple.coredevice.displayservice` media stream to
//! authenticate `com.apple.coredevice.hid.universalhidservice` + `hid.indigo`,
//! kept alive across rapid consecutive inputs and cleanly stopped by its own
//! `RemoteSSRC` (never disrupting unrelated streams).

use idevice::{
    IdeviceError, ReadWrite, RemoteXpcClient, RsdService,
    core_device::{
        CallInfoBlob, GENERAL_PASTEBOARD, ImageFormat, PasteboardServiceClient,
        ScreenCaptureServiceClient, build_screen_audio_offer, build_screen_video_offer,
        build_start_audio_parameters, build_start_video_parameters,
        hid::{
            ButtonState, DIGITIZER_SURFACE_MAIN_TOUCHSCREEN, IndigoHidClient, KeyboardUsage,
            TOUCHSCREEN_STATE_CONTACT, TOUCHSCREEN_STATE_RELEASE, UniversalHidServiceClient,
            build_touchscreen_report,
        },
    },
    rsd::RsdHandshake,
    tcp::handle::{AdapterHandle, UdpSocketHandle},
    xpc::{Dictionary, XPCObject},
};
use std::{
    borrow::Cow,
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::time::timeout;

const CORE_DEVICE_VERSION: [u64; 2] = [629, 3];
const CLIENT_SUPPORTED_FEATURES: u64 = 140;
const WARMUP: Duration = Duration::from_millis(300);
const TOUCH_GAP: Duration = Duration::from_millis(140);
const SETTLE_ON_CLOSE: Duration = Duration::from_millis(250);
const FIRST_PACKET_WAIT: Duration = Duration::from_secs(3);
const KEYBOARD_ATTACH_WAIT: Duration = Duration::from_millis(700);

pub const MOD_CONTROL: u64 = 0xE0;
pub const MOD_SHIFT: u64 = 0xE1;
pub const MOD_OPTION: u64 = 0xE2;
pub const MOD_COMMAND: u64 = 0xE3;
pub const KEY_A: u64 = 0x04;
pub const KEY_RETURN: u64 = 0x28;
pub const KEY_BACKSPACE: u64 = 0x2A;
pub const KEY_V: u64 = 0x19;

/// Parse pixel `(width, height)` from a PNG header's IHDR chunk.
pub fn parse_png_dimensions(png: &[u8]) -> Option<(u32, u32)> {
    const MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if png.len() < 24 || &png[0..8] != MAGIC || &png[12..16] != b"IHDR" {
        return None;
    }
    let w = u32::from_be_bytes([png[16], png[17], png[18], png[19]]);
    let h = u32::from_be_bytes([png[20], png[21], png[22], png[23]]);
    (w > 0 && h > 0).then_some((w, h))
}

fn coredevice_request(feature: &str, input: Dictionary, action: Option<&str>) -> Dictionary {
    let mut version = Dictionary::new();
    version.insert(
        "originalComponentsCount".into(),
        XPCObject::Int64(CORE_DEVICE_VERSION.len() as i64),
    );
    version.insert(
        "components".into(),
        XPCObject::Array(CORE_DEVICE_VERSION.map(XPCObject::UInt64).to_vec()),
    );
    version.insert(
        "stringValue".into(),
        XPCObject::String(CORE_DEVICE_VERSION.map(|c| c.to_string()).join(".")),
    );
    let mut req = Dictionary::new();
    req.insert(
        "CoreDevice.CoreDeviceDDIProtocolVersion".into(),
        XPCObject::Int64(if action.is_some() { 2 } else { 0 }),
    );
    req.insert(
        "CoreDevice.action".into(),
        XPCObject::Dictionary(Dictionary::new()),
    );
    req.insert(
        "CoreDevice.coreDeviceVersion".into(),
        XPCObject::Dictionary(version),
    );
    req.insert(
        "CoreDevice.deviceIdentifier".into(),
        XPCObject::String(uuid::Uuid::new_v4().to_string()),
    );
    req.insert(
        "CoreDevice.featureIdentifier".into(),
        XPCObject::String(feature.into()),
    );
    req.insert("CoreDevice.input".into(), XPCObject::Dictionary(input));
    req.insert(
        "CoreDevice.invocationIdentifier".into(),
        XPCObject::String(uuid::Uuid::new_v4().to_string()),
    );
    if let Some(action) = action {
        req.insert(
            "CoreDevice.actionIdentifier".into(),
            XPCObject::String(action.into()),
        );
    }
    req
}

fn coredevice_output(answer: plist::Value) -> Result<plist::Value, String> {
    let mut dict = answer
        .into_dictionary()
        .ok_or_else(|| "CoreDevice response is not a dictionary".to_string())?;
    match dict.remove("CoreDevice.output") {
        Some(out) => Ok(out),
        None => Err(format!(
            "CoreDevice error: {:?}",
            dict.get("CoreDevice.error")
                .unwrap_or(&plist::Value::Dictionary(dict.clone()))
        )),
    }
}

struct DeviceInfoLink(RemoteXpcClient<Box<dyn ReadWrite>>);

impl RsdService for DeviceInfoLink {
    fn rsd_service_name() -> Cow<'static, str> {
        "com.apple.coredevice.deviceinfo".into()
    }

    async fn from_stream(stream: Box<dyn ReadWrite>) -> Result<Self, IdeviceError> {
        let mut xpc = RemoteXpcClient::new(stream).await?;
        xpc.do_handshake().await?;
        Ok(Self(xpc))
    }
}

/// Query active display logical size in points via `getdisplayinfo` (~15-50 ms).
pub async fn get_screen_size(
    adapter: &mut AdapterHandle,
    rsd: &mut RsdHandshake,
) -> Result<(f64, f64), String> {
    let mut link = timeout(
        Duration::from_secs(5),
        DeviceInfoLink::connect_rsd(adapter, rsd),
    )
    .await
    .map_err(|_| "deviceinfo connect timed out".to_string())?
    .map_err(|e| format!("deviceinfo connect failed: {e}"))?;

    let req = coredevice_request(
        "com.apple.coredevice.feature.getdisplayinfo",
        Dictionary::new(),
        None,
    );
    link.0
        .send_object(req, true)
        .await
        .map_err(|e| format!("getdisplayinfo send failed: {e}"))?;
    let ans = timeout(Duration::from_secs(5), link.0.recv())
        .await
        .map_err(|_| "getdisplayinfo timed out".to_string())?
        .map_err(|e| format!("getdisplayinfo recv failed: {e}"))?;
    let out = coredevice_output(ans)?;
    let displays = out
        .as_dictionary()
        .and_then(|d| d.get("displays"))
        .and_then(|v| v.as_array())
        .ok_or_else(|| "getdisplayinfo returned no displays".to_string())?;
    let num = |v: &plist::Value| {
        v.as_real()
            .or_else(|| v.as_signed_integer().map(|i| i as f64))
            .or_else(|| v.as_unsigned_integer().map(|u| u as f64))
    };
    let parse_display = |d: &plist::Dictionary| -> Option<(f64, f64)> {
        let corner = d
            .get("bounds")
            .and_then(|b| b.as_array())
            .and_then(|a| a.get(1))
            .and_then(|c| c.as_array())
            .or_else(|| d.get("nativeSize").and_then(|a| a.as_array()))?;
        let pw = corner.first().and_then(num)?;
        let ph = corner.get(1).and_then(num)?;
        if pw <= 0.0 || ph <= 0.0 {
            return None;
        }
        let scale = d.get("pointScale").and_then(num).unwrap_or(3.0).max(1.0);
        let (w, h) = (pw / scale, ph / scale);
        let rot = d
            .get("currentOrientation")
            .and_then(|r| r.as_string())
            .unwrap_or("rot0");
        Some(if rot == "rot90" || rot == "rot270" {
            (h, w)
        } else {
            (w, h)
        })
    };
    let dicts: Vec<&plist::Dictionary> = displays.iter().filter_map(|v| v.as_dictionary()).collect();
    for d in &dicts {
        let is_primary = d.get("primary").and_then(|v| v.as_boolean()) == Some(true)
            || d.get("active").and_then(|v| v.as_boolean()) == Some(true)
            || d.get("external").and_then(|v| v.as_boolean()) == Some(false);
        if is_primary {
            if let Some(sz) = parse_display(d) {
                return Ok(sz);
            }
        }
    }
    for d in &dicts {
        if let Some(sz) = parse_display(d) {
            return Ok(sz);
        }
    }
    Err("no active display found in getdisplayinfo".into())
}

struct DisplayLink(RemoteXpcClient<Box<dyn ReadWrite>>);

impl RsdService for DisplayLink {
    fn rsd_service_name() -> Cow<'static, str> {
        "com.apple.coredevice.displayservice".into()
    }

    async fn from_stream(stream: Box<dyn ReadWrite>) -> Result<Self, IdeviceError> {
        let mut xpc = RemoteXpcClient::new(stream).await?;
        xpc.do_handshake().await?;
        Ok(Self(xpc))
    }
}

fn call_info() -> CallInfoBlob {
    CallInfoBlob {
        call_id: 0,
        client_version: 1,
        device_type: "Mac17,7".into(),
        framework_version: "2205.3.1".into(),
        os_version: "25F71".into(),
        device_name: None,
        audio_device_uid: None,
    }
}

struct MediaControl {
    adapter: AdapterHandle,
    rsd: RsdHandshake,
    link: Option<DisplayLink>,
}

impl MediaControl {
    async fn connect(adapter: &AdapterHandle, rsd: &RsdHandshake) -> Result<Self, String> {
        let mut mc = Self {
            adapter: adapter.clone(),
            rsd: rsd.clone(),
            link: None,
        };
        let l = mc.open_link().await?;
        mc.link = Some(l);
        Ok(mc)
    }

    async fn open_link(&mut self) -> Result<DisplayLink, String> {
        timeout(
            Duration::from_secs(6),
            DisplayLink::connect_rsd(&mut self.adapter, &mut self.rsd),
        )
        .await
        .map_err(|_| "displayservice connect timed out".to_string())?
        .map_err(|e| format!("displayservice connect failed: {e}"))
    }

    async fn invoke(
        &mut self,
        feature: &str,
        input: Dictionary,
        action: Option<&str>,
    ) -> Result<plist::Value, String> {
        let mut link = match self.link.take() {
            Some(l) => l,
            None => self.open_link().await?,
        };
        link.0
            .send_object(coredevice_request(feature, input, action), true)
            .await
            .map_err(|e| format!("displayservice send: {e}"))?;
        let ans = timeout(Duration::from_secs(6), link.0.recv())
            .await
            .map_err(|_| "displayservice recv timed out".to_string())?
            .map_err(|e| format!("displayservice recv: {e}"))?;
        self.link = Some(link);
        coredevice_output(ans)
    }

    async fn start(&mut self, params: Dictionary) -> Result<plist::Value, String> {
        self.invoke("com.apple.coredevice.feature.startmediastream", params, None)
            .await
    }

    async fn stop_session(&mut self, session_id: &str) {
        let status = match self
            .invoke(
                "com.apple.coredevice.feature.getmediastreamserverstatus",
                Dictionary::new(),
                None,
            )
            .await
        {
            Ok(s) => s,
            Err(_) => return,
        };
        let Some(sessions) = status
            .as_dictionary()
            .and_then(|d| d.get("sessions"))
            .and_then(|v| v.as_array())
        else {
            return;
        };
        let mut our_ssrcs = Vec::new();
        let mut total = 0usize;
        for s in sessions {
            total += 1;
            let conn = s.as_dictionary().and_then(|d| d.get("connection")).and_then(|v| v.as_dictionary());
            let cid = conn
                .and_then(|c| c.get("options"))
                .and_then(|o| o.as_dictionary())
                .and_then(|o| o.get("avcMediaStreamOptionClientSessionID"))
                .and_then(|v| v.as_dictionary())
                .and_then(|v| v.get("uuid"))
                .and_then(|v| v.as_string());
            if cid.is_some_and(|u| u.eq_ignore_ascii_case(session_id)) {
                if let Some(ssrc) = conn
                    .and_then(|c| c.get("streamConfig"))
                    .and_then(|sc| sc.as_dictionary())
                    .and_then(|sc| sc.get("RemoteSSRC"))
                    .and_then(|v| v.as_unsigned_integer())
                    .and_then(|n| u32::try_from(n).ok())
                {
                    our_ssrcs.push(ssrc);
                }
            }
        }
        if !our_ssrcs.is_empty() {
            let mut input = Dictionary::new();
            input.insert("stopAll".into(), XPCObject::Bool(false));
            input.insert(
                "identifiers".into(),
                XPCObject::Array(
                    our_ssrcs
                        .iter()
                        .map(|s| XPCObject::UInt64(u64::from(*s)))
                        .collect(),
                ),
            );
            let _ = self
                .invoke(
                    "com.apple.coredevice.feature.stopmediastream",
                    input,
                    Some("com.apple.coredevice.action.mediastreamstop"),
                )
                .await;
        } else if total > 0 && total == 1 {
            // Fallback only when no other session exists.
            let mut input = Dictionary::new();
            input.insert("stopAll".into(), XPCObject::Bool(true));
            let _ = self
                .invoke(
                    "com.apple.coredevice.feature.stopmediastream",
                    input,
                    Some("com.apple.coredevice.action.mediastreamstop"),
                )
                .await;
        }
    }
}

struct UdpDrain {
    flowing: Arc<AtomicBool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl UdpDrain {
    fn start(sockets: Vec<UdpSocketHandle>) -> Self {
        let flowing = Arc::new(AtomicBool::new(false));
        let tasks = sockets
            .into_iter()
            .map(|sock| {
                let flag = flowing.clone();
                tokio::spawn(async move {
                    while sock.recv().await.is_ok() {
                        flag.store(true, Ordering::Relaxed);
                    }
                })
            })
            .collect();
        Self { flowing, tasks }
    }
}

impl Drop for UdpDrain {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

pub struct InputSession {
    media: MediaControl,
    hid: UniversalHidServiceClient<Box<dyn ReadWrite>>,
    keyboard: Option<UniversalHidServiceClient<Box<dyn ReadWrite>>>,
    indigo: Option<IndigoHidClient<Box<dyn ReadWrite>>>,
    adapter: AdapterHandle,
    rsd: RsdHandshake,
    _drain: UdpDrain,
    session_id: uuid::Uuid,
    last_release: Option<Instant>,
    pub last_used: Instant,
}

fn normalize(v: f64, extent: f64) -> u16 {
    if extent <= 0.0 {
        return 0;
    }
    ((v / extent) * 65535.0).round().clamp(0.0, 65535.0) as u16
}

impl InputSession {
    pub async fn open(
        adapter: &mut AdapterHandle,
        rsd: &mut RsdHandshake,
        client_ip: IpAddr,
        server_ip: IpAddr,
    ) -> Result<Self, String> {
        let mut media = MediaControl::connect(adapter, rsd).await?;
        let session_id = uuid::Uuid::new_v4();
        let receiver_ip = client_ip.to_string();
        let sender_ip = server_ip.to_string();

        let audio_udp = adapter
            .bind_udp(0)
            .await
            .map_err(|e| format!("bind UDP for audio stream: {e}"))?;
        let audio_call = uuid::Uuid::new_v4().to_string().to_uppercase();
        let audio_offer = build_screen_audio_offer(&audio_call, &call_info())
            .map_err(|e| format!("build audio offer: {e:?}"))?;

        let mut sockets = Vec::new();
        let mut need_video = false;
        match media
            .start(build_start_audio_parameters(
                &receiver_ip,
                audio_udp.local_port(),
                &sender_ip,
                50000,
                audio_offer,
                CLIENT_SUPPORTED_FEATURES,
                session_id,
            ))
            .await
        {
            Ok(_) => sockets.push(audio_udp),
            Err(e) if e.contains("9022") => need_video = true,
            Err(e) => return Err(format!("start displayservice audio stream: {e}")),
        }

        if need_video {
            let video_udp = adapter
                .bind_udp(0)
                .await
                .map_err(|e| format!("bind UDP for video stream: {e}"))?;
            let call = uuid::Uuid::new_v4().to_string().to_uppercase();
            let ssrc = uuid::Uuid::new_v4().as_u128() as u32;
            let offer = build_screen_video_offer(&call, &call_info(), ssrc)
                .map_err(|e| format!("build video offer: {e:?}"))?;
            media
                .start(build_start_video_parameters(
                    &receiver_ip,
                    video_udp.local_port(),
                    &sender_ip,
                    50001,
                    offer,
                    CLIENT_SUPPORTED_FEATURES,
                    1,
                    session_id,
                ))
                .await
                .map_err(|e| format!("start displayservice video fallback: {e}"))?;
            sockets.push(video_udp);
        }

        let drain = UdpDrain::start(sockets);
        let mut hid = timeout(
            Duration::from_secs(6),
            UniversalHidServiceClient::connect_rsd(adapter, rsd),
        )
        .await
        .map_err(|_| "universalhidservice connect timed out".to_string())?
        .map_err(|e| format!("universalhidservice connect failed: {e}"))?;

        // Wait for device to register HID surfaces, then send primer release report.
        let _ = timeout(Duration::from_secs(5), hid.list_connected_services()).await;
        let _ = hid
            .send_report(
                DIGITIZER_SURFACE_MAIN_TOUCHSCREEN,
                build_touchscreen_report(TOUCHSCREEN_STATE_RELEASE, 65535, 65535, None),
            )
            .await;
        tokio::time::sleep(WARMUP).await;

        let wait_start = Instant::now();
        while !drain.flowing.load(Ordering::Relaxed) && wait_start.elapsed() < FIRST_PACKET_WAIT {
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        let _ = hid
            .send_report(
                DIGITIZER_SURFACE_MAIN_TOUCHSCREEN,
                build_touchscreen_report(TOUCHSCREEN_STATE_RELEASE, 65535, 65535, None),
            )
            .await;
        tokio::time::sleep(Duration::from_millis(50)).await;

        Ok(Self {
            media,
            hid,
            keyboard: None,
            indigo: None,
            adapter: adapter.clone(),
            rsd: rsd.clone(),
            _drain: drain,
            session_id,
            last_release: None,
            last_used: Instant::now(),
        })
    }

    async fn wait_gap(&self) {
        if let Some(t) = self.last_release {
            let elapsed = t.elapsed();
            if elapsed < TOUCH_GAP {
                tokio::time::sleep(TOUCH_GAP - elapsed).await;
            }
        }
    }

    pub async fn tap(
        &mut self,
        screen: (f64, f64),
        x: f64,
        y: f64,
        hold_ms: u64,
        double: bool,
    ) -> Result<(), String> {
        let nx = normalize(x, screen.0);
        let ny = normalize(y, screen.1);
        self.wait_gap().await;
        let count = if double { 2 } else { 1 };
        let hold = Duration::from_millis(hold_ms.clamp(20, 5000));
        for i in 0..count {
            self.hid
                .send_touchscreen(TOUCHSCREEN_STATE_CONTACT, nx, ny, None)
                .await
                .map_err(|e| format!("HID contact failed: {e}"))?;
            tokio::time::sleep(hold).await;
            self.hid
                .send_touchscreen(TOUCHSCREEN_STATE_RELEASE, nx, ny, None)
                .await
                .map_err(|e| format!("HID release failed: {e}"))?;
            self.last_release = Some(Instant::now());
            if i + 1 < count {
                tokio::time::sleep(Duration::from_millis(75)).await;
            }
        }
        self.last_used = Instant::now();
        Ok(())
    }

    pub async fn swipe(
        &mut self,
        screen: (f64, f64),
        from: (f64, f64),
        to: (f64, f64),
        duration_ms: u64,
        flick: bool,
    ) -> Result<(), String> {
        let p1 = (normalize(from.0, screen.0), normalize(from.1, screen.1));
        let p2 = (normalize(to.0, screen.0), normalize(to.1, screen.1));
        self.wait_gap().await;
        let dur = Duration::from_millis(duration_ms.clamp(80, 4000));
        let steps = (dur.as_millis() / 16).clamp(4, 240) as u32;
        let start = Instant::now();
        let mut last = p1;

        for i in 0..=steps {
            let t = i as f64 / steps as f64;
            let eased = if flick { t } else { 1.0 - (1.0 - t).powi(3) };
            let x = (p1.0 as f64 + (p2.0 as f64 - p1.0 as f64) * eased).round() as u16;
            let y = (p1.1 as f64 + (p2.1 as f64 - p1.1 as f64) * eased).round() as u16;
            self.hid
                .send_touchscreen(TOUCHSCREEN_STATE_CONTACT, x, y, None)
                .await
                .map_err(|e| format!("HID swipe step failed: {e}"))?;
            last = (x, y);
            let due = dur.mul_f64(t);
            let elapsed = start.elapsed();
            if due > elapsed {
                tokio::time::sleep(due - elapsed).await;
            }
        }
        if !flick {
            for _ in 0..4 {
                tokio::time::sleep(Duration::from_millis(28)).await;
                self.hid
                    .send_touchscreen(TOUCHSCREEN_STATE_CONTACT, p2.0, p2.1, None)
                    .await
                    .map_err(|e| format!("HID swipe settle failed: {e}"))?;
            }
            last = p2;
        }
        self.hid
            .send_touchscreen(TOUCHSCREEN_STATE_RELEASE, last.0, last.1, None)
            .await
            .map_err(|e| format!("HID swipe release failed: {e}"))?;
        self.last_release = Some(Instant::now());
        self.last_used = Instant::now();
        Ok(())
    }

    pub async fn button(&mut self, name: &str, hold_override_ms: Option<u64>) -> Result<(), String> {
        let (page, usage, default_hold) = parse_button(name)?;
        if self.indigo.is_none() {
            let indigo = timeout(
                Duration::from_secs(6),
                IndigoHidClient::connect_rsd(&mut self.adapter, &mut self.rsd),
            )
            .await
            .map_err(|_| "indigo HID connect timed out".to_string())?
            .map_err(|e| format!("indigo HID connect failed: {e}"))?;
            self.indigo = Some(indigo);
            let _ = timeout(Duration::from_secs(3), self.hid.list_connected_services()).await;
            tokio::time::sleep(WARMUP).await;
        }
        let indigo = self.indigo.as_mut().unwrap();
        indigo
            .send_button(page, usage, ButtonState::Down)
            .await
            .map_err(|e| format!("button down failed: {e}"))?;
        tokio::time::sleep(Duration::from_millis(hold_override_ms.unwrap_or(default_hold))).await;
        indigo
            .send_button(page, usage, ButtonState::Up)
            .await
            .map_err(|e| format!("button up failed: {e}"))?;
        self.last_release = Some(Instant::now());
        self.last_used = Instant::now();
        Ok(())
    }

    pub async fn press_keys(&mut self, combos: &[(u64, Vec<u64>)]) -> Result<(), String> {
        let to_usage = |raw: u64| {
            KeyboardUsage::new(raw as u16).map_err(|e| format!("invalid key usage {raw:#x}: {e}"))
        };
        for (k, mods) in combos {
            to_usage(*k)?;
            for m in mods {
                to_usage(*m)?;
            }
        }
        if self.keyboard.is_none() {
            let mut kb = timeout(
                Duration::from_secs(6),
                UniversalHidServiceClient::connect_rsd(&mut self.adapter, &mut self.rsd),
            )
            .await
            .map_err(|_| "keyboard HID connect timed out".to_string())?
            .map_err(|e| format!("keyboard HID connect failed: {e}"))?;
            let _ = timeout(Duration::from_secs(3), kb.list_connected_services()).await;
            tokio::time::sleep(WARMUP).await;
            self.keyboard = Some(kb);
        }
        let kb = self.keyboard.as_mut().unwrap();
        let mut board = kb
            .create_main_keyboard()
            .await
            .map_err(|e| format!("register virtual keyboard: {e}"))?;
        tokio::time::sleep(KEYBOARD_ATTACH_WAIT).await;

        let res: Result<(), String> = async {
            for (k, mods) in combos {
                for m in mods {
                    kb.main_keyboard_key_down(&mut board, to_usage(*m)?)
                        .await
                        .map_err(|e| format!("modifier down: {e}"))?;
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                kb.main_keyboard_key_down(&mut board, to_usage(*k)?)
                    .await
                    .map_err(|e| format!("key down: {e}"))?;
                tokio::time::sleep(Duration::from_millis(40)).await;
                kb.set_main_keyboard_usages(&mut board, std::iter::empty())
                    .await
                    .map_err(|e| format!("key up: {e}"))?;
                tokio::time::sleep(Duration::from_millis(80)).await;
            }
            Ok(())
        }
        .await;

        let _ = kb.remove_main_keyboard(&mut board).await;
        self.last_used = Instant::now();
        res
    }

    pub async fn close(mut self) {
        if let Some(t) = self.last_release {
            let elapsed = t.elapsed();
            if elapsed < SETTLE_ON_CLOSE {
                tokio::time::sleep(SETTLE_ON_CLOSE - elapsed).await;
            }
        }
        let id = self.session_id.to_string();
        let _ = timeout(Duration::from_secs(5), self.media.stop_session(&id)).await;
    }
}

pub async fn fast_screenshot_png(
    adapter: &mut AdapterHandle,
    rsd: &mut RsdHandshake,
) -> Result<Vec<u8>, String> {
    let mut sc = timeout(
        Duration::from_secs(6),
        ScreenCaptureServiceClient::connect_rsd(adapter, rsd),
    )
    .await
    .map_err(|_| "screencaptureservice connect timed out".to_string())?
    .map_err(|e| format!("screencaptureservice connect failed: {e}"))?;
    timeout(
        Duration::from_secs(10),
        sc.take_screenshot(None, ImageFormat::Png),
    )
    .await
    .map_err(|_| "screencaptureservice take_screenshot timed out".to_string())?
    .map_err(|e| format!("screencaptureservice take_screenshot failed: {e}"))
}

pub async fn clipboard_get(
    adapter: &mut AdapterHandle,
    rsd: &mut RsdHandshake,
) -> Result<(Option<String>, Option<i64>), String> {
    let mut pb = timeout(
        Duration::from_secs(6),
        PasteboardServiceClient::connect_rsd(adapter, rsd),
    )
    .await
    .map_err(|_| "pasteboardservice connect timed out".to_string())?
    .map_err(|e| format!("pasteboardservice connect failed: {e}"))?;
    let snap = timeout(Duration::from_secs(6), pb.get(GENERAL_PASTEBOARD))
        .await
        .map_err(|_| "pasteboard get timed out".to_string())?
        .map_err(|e| format!("pasteboard get failed: {e}"))?;
    Ok((snap.text(), snap.change_count))
}

pub async fn clipboard_set(
    adapter: &mut AdapterHandle,
    rsd: &mut RsdHandshake,
    text: &str,
) -> Result<(), String> {
    let mut pb = timeout(
        Duration::from_secs(6),
        PasteboardServiceClient::connect_rsd(adapter, rsd),
    )
    .await
    .map_err(|_| "pasteboardservice connect timed out".to_string())?
    .map_err(|e| format!("pasteboardservice connect failed: {e}"))?;
    timeout(Duration::from_secs(6), pb.set_text(text, GENERAL_PASTEBOARD))
        .await
        .map_err(|_| "pasteboard set_text timed out".to_string())?
        .map_err(|e| format!("pasteboard set_text failed: {e}"))
}

pub fn parse_button(name: &str) -> Result<(u64, u64, u64), String> {
    match name.trim().to_lowercase().replace('-', "_").as_str() {
        "home" => Ok((0x0C, 0x40, 80)),
        "lock" | "power" => Ok((0x0C, 0x30, 200)),
        "volume_up" | "vol_up" => Ok((0x0C, 0xE9, 80)),
        "volume_down" | "vol_down" => Ok((0x0C, 0xEA, 80)),
        other => Err(format!(
            "unknown button `{other}` (use home, lock, volume_up, volume_down)"
        )),
    }
}

pub fn parse_key_combo(input: &str) -> Result<(u64, Vec<u64>), String> {
    let lower = input.trim().to_lowercase();
    if lower.is_empty() {
        return Err("empty key".into());
    }
    let parts: Vec<&str> = if lower == "+" {
        vec!["+"]
    } else {
        lower.split('+').collect()
    };
    let (key, mods) = parts.split_last().unwrap();
    let mut modifiers = Vec::new();
    for m in mods {
        let code = match m.trim() {
            "cmd" | "command" => MOD_COMMAND,
            "ctrl" | "control" => MOD_CONTROL,
            "opt" | "option" | "alt" => MOD_OPTION,
            "shift" => MOD_SHIFT,
            other => return Err(format!("unknown modifier `{other}` (cmd, ctrl, opt, shift)")),
        };
        modifiers.push(code);
    }
    let k = key.trim();
    let usage = match k {
        "return" | "enter" => KEY_RETURN,
        "esc" | "escape" => 0x29,
        "backspace" => 0x2A,
        "tab" => 0x2B,
        "space" => 0x2C,
        "delete" | "forward_delete" => 0x4C,
        "right" => 0x4F,
        "left" => 0x50,
        "down" => 0x51,
        "up" => 0x52,
        "home" => 0x4A,
        "end" => 0x4D,
        "pageup" => 0x4B,
        "pagedown" => 0x4E,
        "-" => 0x2D,
        "=" => 0x2E,
        "[" => 0x2F,
        "]" => 0x30,
        "\\" => 0x31,
        ";" => 0x33,
        "'" => 0x34,
        "`" => 0x35,
        "," => 0x36,
        "." => 0x37,
        "/" => 0x38,
        other => {
            if let Some(hex) = other.strip_prefix("0x") {
                u64::from_str_radix(hex, 16).map_err(|_| format!("invalid hex key `{other}`"))?
            } else if other.chars().count() == 1 {
                match other.chars().next().unwrap() {
                    c @ 'a'..='z' => 0x04 + (c as u64 - 'a' as u64),
                    c @ '1'..='9' => 0x1E + (c as u64 - '1' as u64),
                    '0' => 0x27,
                    _ => return Err(format!("unknown key `{other}`")),
                }
            } else {
                return Err(format!("unknown key `{other}`"));
            }
        }
    };
    if usage == 0 || usage > 0xE7 {
        return Err(format!("key usage {usage:#x} out of range"));
    }
    Ok((usage, modifiers))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_keys_and_buttons() {
        assert_eq!(parse_key_combo("cmd+v").unwrap(), (KEY_V, vec![MOD_COMMAND]));
        assert_eq!(parse_key_combo("return").unwrap(), (KEY_RETURN, vec![]));
        assert_eq!(parse_button("home").unwrap(), (0x0C, 0x40, 80));
        assert_eq!(parse_button("vol_up").unwrap().1, 0xE9);
        assert!(parse_button("invalid").is_err());
    }

    #[test]
    fn parses_png_ihdr_dimensions() {
        let mut hdr = Vec::new();
        hdr.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        hdr.extend_from_slice(&13u32.to_be_bytes());
        hdr.extend_from_slice(b"IHDR");
        hdr.extend_from_slice(&1206u32.to_be_bytes());
        hdr.extend_from_slice(&2622u32.to_be_bytes());
        assert_eq!(parse_png_dimensions(&hdr), Some((1206, 2622)));
        assert_eq!(parse_png_dimensions(b"not a png"), None);
    }
}
