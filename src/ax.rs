//! Accessibility tree reader, single-attribute query, and native AX action
//! client over `com.apple.accessibility.axAuditDaemon.remoteAXService`.
//!
//! Protocol structures adapted from MIT-licensed `iphone-cli` (NSKeyedArchiver
//! + AXPTranslatorRequest/AXPTranslatorResponse over DTX).

use idevice::{
    dvt::{message::AuxValue, remote_server::RemoteServerClient},
    rsd::RsdHandshake,
    tcp::handle::AdapterHandle,
};
use plist::{Dictionary, Uid, Value as PlistValue};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    io::Cursor,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, oneshot, watch};

pub const SERVICE: &str = "com.apple.accessibility.axAuditDaemon.remoteAXService";
const SUBSCRIBE: &str = "clientNeedsAccessibility:";
const PUSH: &str = "processDataFromRemoteDevice:";
const ASK: &str = "processDataFromHost:";
const ANSWER_AT_LEAST: Duration = Duration::from_millis(650);
const DEFAULT_ARCHIVE_BUDGET: usize = 400_000;
const MAX_ARCHIVE_DEPTH: usize = 200;

pub mod attrs {
    pub const LABEL: i64 = 3;
    pub const CHILDREN: i64 = 8;
    pub const VISIBLE_CHILDREN: i64 = 9;
    pub const FRAME: i64 = 21;
    pub const HINT: i64 = 23;
    pub const IDENTIFIER: i64 = 25;
    pub const LABEL_PLAIN: i64 = 33;
    pub const ROLE: i64 = 45;
    pub const VALUE: i64 = 53;
    pub const TRAITS: i64 = 77;

    pub mod traits {
        pub const BUTTON: u64 = 1 << 0;
        pub const LINK: u64 = 1 << 1;
        pub const IMAGE: u64 = 1 << 2;
        pub const SELECTED: u64 = 1 << 3;
        pub const PLAYS_SOUND: u64 = 1 << 4;
        pub const KEYBOARD_KEY: u64 = 1 << 5;
        pub const STATIC_TEXT: u64 = 1 << 6;
        pub const SUMMARY: u64 = 1 << 7;
        pub const NOT_ENABLED: u64 = 1 << 8;
        pub const UPDATES_FREQUENTLY: u64 = 1 << 9;
        pub const SEARCH_FIELD: u64 = 1 << 10;
        pub const STARTS_MEDIA: u64 = 1 << 11;
        pub const ADJUSTABLE: u64 = 1 << 12;
        pub const DIRECT_INTERACTION: u64 = 1 << 13;
        pub const CAUSES_PAGE_TURN: u64 = 1 << 14;
        pub const TAB_BAR: u64 = 1 << 15;
        pub const HEADER: u64 = 1 << 16;
        pub const TEXT_ENTRY: u64 = 1 << 18;
        pub const IS_EDITING: u64 = 1 << 21;
        pub const SECURE_TEXT: u64 = 1 << 24;
        pub const BACK_BUTTON: u64 = 1 << 27;
        pub const TAB_BUTTON: u64 = 1 << 28;
        pub const TOGGLE: u64 = 1 << 53;
    }

    const TRAIT_NAMES: &[(u64, &str)] = &[
        (traits::BUTTON, "button"),
        (traits::LINK, "link"),
        (traits::IMAGE, "image"),
        (traits::SELECTED, "selected"),
        (traits::PLAYS_SOUND, "plays_sound"),
        (traits::KEYBOARD_KEY, "keyboard_key"),
        (traits::STATIC_TEXT, "static_text"),
        (traits::SUMMARY, "summary"),
        (traits::NOT_ENABLED, "not_enabled"),
        (traits::UPDATES_FREQUENTLY, "updates_frequently"),
        (traits::SEARCH_FIELD, "search_field"),
        (traits::STARTS_MEDIA, "starts_media"),
        (traits::ADJUSTABLE, "adjustable"),
        (traits::DIRECT_INTERACTION, "direct_interaction"),
        (traits::CAUSES_PAGE_TURN, "causes_page_turn"),
        (traits::TAB_BAR, "tab_bar"),
        (traits::HEADER, "header"),
        (traits::TEXT_ENTRY, "text_entry"),
        (traits::IS_EDITING, "editing"),
        (traits::SECURE_TEXT, "secure_text"),
        (traits::BACK_BUTTON, "back_button"),
        (traits::TAB_BUTTON, "tab_button"),
        (traits::TOGGLE, "toggle"),
    ];

    pub fn trait_names(bits: u64) -> Vec<&'static str> {
        TRAIT_NAMES
            .iter()
            .filter(|(bit, _)| bits & bit != 0)
            .map(|(_, name)| *name)
            .collect()
    }

    pub fn role_name(role: Option<i64>, bits: u64, is_application: bool, has_text: bool) -> &'static str {
        if is_application || role == Some(1) {
            return "application";
        }
        if bits & traits::SECURE_TEXT != 0 {
            return "secure_text_field";
        }
        if bits & traits::SEARCH_FIELD != 0 {
            return "search_field";
        }
        if bits & traits::TEXT_ENTRY != 0 {
            return "text_field";
        }
        if bits & traits::TOGGLE != 0 || role == Some(3) {
            return "switch";
        }
        if bits & traits::KEYBOARD_KEY != 0 {
            return "key";
        }
        if bits & traits::TAB_BUTTON != 0 {
            return "tab";
        }
        if bits & traits::ADJUSTABLE != 0 {
            return "adjustable";
        }
        if bits & traits::LINK != 0 {
            return "link";
        }
        if bits & traits::BUTTON != 0 || role == Some(2) {
            return "button";
        }
        if bits & traits::HEADER != 0 {
            return "header";
        }
        if bits & traits::IMAGE != 0 {
            return "image";
        }
        if bits & traits::STATIC_TEXT != 0 {
            return "text";
        }
        if bits & traits::TAB_BAR != 0 {
            return "tab_bar";
        }
        if has_text { "text" } else { "other" }
    }

    pub fn parse_attr_name(name: &str) -> Result<i64, String> {
        match name.trim().to_lowercase().as_str() {
            "label" => Ok(LABEL),
            "label_plain" => Ok(LABEL_PLAIN),
            "value" => Ok(VALUE),
            "frame" => Ok(FRAME),
            "identifier" | "id" => Ok(IDENTIFIER),
            "hint" => Ok(HINT),
            "role" => Ok(ROLE),
            "traits" => Ok(TRAITS),
            other => other
                .parse::<i64>()
                .map_err(|_| format!("unknown AX attribute `{other}` (use label, value, frame, identifier, hint, role, traits, or numeric ID)")),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Ka {
    Null,
    Bool(bool),
    Int(i64),
    UInt(u64),
    Real(f64),
    Str(String),
    Data(Vec<u8>),
    Array(Vec<Ka>),
    Dict(Vec<(Ka, Ka)>),
    Obj {
        class: String,
        fields: Vec<(String, Ka)>,
    },
}

impl Ka {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Ka::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Ka::UInt(u) => Some(*u),
            Ka::Int(i) => Some(*i as u64),
            Ka::Bool(b) => Some(*b as u64),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Ka::Int(i) => Some(*i),
            Ka::UInt(u) => i64::try_from(*u).ok(),
            Ka::Bool(b) => Some(*b as i64),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Ka]> {
        match self {
            Ka::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn class(&self) -> Option<&str> {
        match self {
            Ka::Obj { class, .. } => Some(class),
            _ => None,
        }
    }

    pub fn get(&self, name: &str) -> Option<&Ka> {
        match self {
            Ka::Obj { fields, .. } => fields.iter().find(|(k, _)| k == name).map(|(_, v)| v),
            Ka::Dict(entries) => entries
                .iter()
                .find(|(k, _)| k.as_str() == Some(name))
                .map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn text(&self) -> Option<String> {
        match self {
            Ka::Str(s) => Some(s.clone()),
            Ka::Obj { class, .. } if class.contains("AttributedString") => {
                self.get("NSString").and_then(|s| s.text())
            }
            _ => None,
        }
    }

    pub fn to_json(&self) -> Value {
        match self {
            Ka::Null => Value::Null,
            Ka::Bool(b) => json!(b),
            Ka::Int(i) => json!(i),
            Ka::UInt(u) => json!(u),
            Ka::Real(r) => serde_json::Number::from_f64(*r)
                .map(Value::Number)
                .unwrap_or(Value::Null),
            Ka::Str(s) => json!(s),
            Ka::Data(d) => json!({ "$data": d.len() }),
            Ka::Array(a) => Value::Array(a.iter().map(Ka::to_json).collect()),
            Ka::Dict(entries) => {
                let mut m = serde_json::Map::new();
                for (k, v) in entries {
                    let key = match k {
                        Ka::Str(s) => s.clone(),
                        Ka::Int(i) => i.to_string(),
                        Ka::UInt(u) => u.to_string(),
                        other => other.to_json().to_string(),
                    };
                    m.insert(key, v.to_json());
                }
                Value::Object(m)
            }
            Ka::Obj { class, fields } => {
                let mut m = serde_json::Map::new();
                m.insert("$class".into(), json!(class));
                for (k, v) in fields {
                    m.insert(k.clone(), v.to_json());
                }
                Value::Object(m)
            }
        }
    }
}

fn decode_archive(bytes: &[u8]) -> Result<Ka, String> {
    let top = PlistValue::from_reader(Cursor::new(bytes)).map_err(|e| format!("not a plist: {e}"))?;
    let dict = top
        .as_dictionary()
        .ok_or_else(|| "archive is not a dictionary".to_string())?;
    let objects = dict
        .get("$objects")
        .and_then(|o| o.as_array())
        .ok_or_else(|| "archive has no $objects".to_string())?;
    let root = dict
        .get("$top")
        .and_then(|t| t.as_dictionary())
        .and_then(|t| t.get("root").or_else(|| t.values().next()))
        .ok_or_else(|| "archive has no $top root".to_string())?;
    let mut resolver = Resolver {
        objects,
        active: vec![false; objects.len()],
        depth: 0,
        left: DEFAULT_ARCHIVE_BUDGET,
    };
    resolver.value(root)
}

struct Resolver<'a> {
    objects: &'a [PlistValue],
    active: Vec<bool>,
    depth: usize,
    left: usize,
}

impl Resolver<'_> {
    fn value(&mut self, v: &PlistValue) -> Result<Ka, String> {
        Ok(match v {
            PlistValue::Uid(u) => return self.object(u.get() as usize),
            PlistValue::Boolean(b) => Ka::Bool(*b),
            PlistValue::Integer(i) => match i.as_signed() {
                Some(s) => Ka::Int(s),
                None => Ka::UInt(i.as_unsigned().unwrap_or(0)),
            },
            PlistValue::Real(r) => Ka::Real(*r),
            PlistValue::String(s) => Ka::Str(s.clone()),
            PlistValue::Data(d) => Ka::Data(d.clone()),
            PlistValue::Array(a) => Ka::Array(
                a.iter()
                    .map(|x| self.value(x))
                    .collect::<Result<Vec<_>, _>>()?,
            ),
            PlistValue::Dictionary(d) => Ka::Dict(
                d.iter()
                    .map(|(k, x)| Ok((Ka::Str(k.clone()), self.value(x)?)))
                    .collect::<Result<Vec<_>, String>>()?,
            ),
            PlistValue::Date(d) => Ka::Str(d.to_xml_format()),
            _ => Ka::Null,
        })
    }

    fn object(&mut self, index: usize) -> Result<Ka, String> {
        if index == 0 {
            return Ok(Ka::Null);
        }
        let obj = self
            .objects
            .get(index)
            .ok_or_else(|| format!("archive points at missing object {index}"))?;
        let Some(dict) = obj.as_dictionary().filter(|d| d.contains_key("$class")) else {
            return self.value(obj);
        };
        if self.active[index] || self.depth >= MAX_ARCHIVE_DEPTH {
            return Ok(Ka::Null);
        }
        if self.left == 0 {
            return Err("archive unfolds into too many objects".into());
        }
        self.left -= 1;
        self.active[index] = true;
        self.depth += 1;
        let out = self.instance(dict);
        self.depth -= 1;
        self.active[index] = false;
        out
    }

    fn class_name(&self, dict: &Dictionary) -> String {
        dict.get("$class")
            .and_then(|c| match c {
                PlistValue::Uid(u) => self.objects.get(u.get() as usize),
                _ => None,
            })
            .and_then(|c| c.as_dictionary())
            .and_then(|c| c.get("$classname"))
            .and_then(|n| n.as_string())
            .unwrap_or("")
            .to_string()
    }

    fn list(&mut self, dict: &Dictionary, key: &str) -> Result<Vec<Ka>, String> {
        match dict.get(key).and_then(|v| v.as_array()) {
            Some(items) => items.iter().map(|x| self.value(x)).collect(),
            None => Ok(Vec::new()),
        }
    }

    fn instance(&mut self, dict: &Dictionary) -> Result<Ka, String> {
        let class = self.class_name(dict);
        match class.as_str() {
            "NSArray" | "NSMutableArray" | "NSSet" | "NSMutableSet" | "NSOrderedSet"
            | "NSMutableOrderedSet" => Ok(Ka::Array(self.list(dict, "NS.objects")?)),
            "NSDictionary" | "NSMutableDictionary" => {
                let keys = self.list(dict, "NS.keys")?;
                let values = self.list(dict, "NS.objects")?;
                Ok(Ka::Dict(keys.into_iter().zip(values).collect()))
            }
            "NSString" | "NSMutableString" => {
                if let Some(s) = dict.get("NS.string").and_then(|s| s.as_string()) {
                    Ok(Ka::Str(s.to_string()))
                } else if let Some(b) = dict.get("NS.bytes").and_then(|b| b.as_data()) {
                    Ok(Ka::Str(String::from_utf8_lossy(b).into_owned()))
                } else {
                    Ok(Ka::Str(String::new()))
                }
            }
            "NSData" | "NSMutableData" => Ok(Ka::Data(
                dict.get("NS.data")
                    .and_then(|d| d.as_data())
                    .map(|d| d.to_vec())
                    .unwrap_or_default(),
            )),
            _ => {
                let mut fields = Vec::with_capacity(dict.len());
                for (k, v) in dict {
                    if k == "$class" {
                        continue;
                    }
                    fields.push((k.clone(), self.value(v)?));
                }
                Ok(Ka::Obj { class, fields })
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ObjKey {
    pub pid: i64,
    pub object_id: u64,
}

impl ObjKey {
    fn from_ka(v: &Ka) -> Option<Self> {
        if v.class() != Some("AXPTranslationObject") {
            return None;
        }
        Some(Self {
            pid: v.get("pid")?.as_i64()?,
            object_id: v.get("objectID")?.as_u64()?,
        })
    }

    pub fn parse_raw(s: &str) -> Option<Self> {
        let (p, o) = s.split_once(':')?;
        Some(Self {
            pid: p.parse().ok()?,
            object_id: o.parse().ok()?,
        })
    }
}

const REQUEST_ATTRIBUTE: u64 = 2;
const REQUEST_ACTION: u64 = 7;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AxAction {
    Press = 5,
    ScrollDownByPage = 6,
    ScrollUpByPage = 12,
}

impl AxAction {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_lowercase().replace('-', "_").as_str() {
            "press" | "tap" => Ok(Self::Press),
            "scroll_down" | "page_down" => Ok(Self::ScrollDownByPage),
            "scroll_up" | "page_up" => Ok(Self::ScrollUpByPage),
            other => Err(format!(
                "unknown AX action `{other}` (use press, scroll_down, scroll_up)"
            )),
        }
    }
}

fn archive_class(name: &str, chain: &[&str]) -> PlistValue {
    let mut d = Dictionary::new();
    d.insert("$classname".into(), PlistValue::String(name.into()));
    d.insert(
        "$classes".into(),
        PlistValue::Array(chain.iter().map(|c| PlistValue::String((*c).into())).collect()),
    );
    PlistValue::Dictionary(d)
}

fn encode_archive(objects: Vec<PlistValue>) -> Vec<u8> {
    let mut top = Dictionary::new();
    top.insert("root".into(), PlistValue::Uid(Uid::new(1)));
    let mut d = Dictionary::new();
    d.insert("$version".into(), PlistValue::Integer(100_000.into()));
    d.insert("$archiver".into(), PlistValue::String("NSKeyedArchiver".into()));
    d.insert("$top".into(), PlistValue::Dictionary(top));
    d.insert("$objects".into(), PlistValue::Array(objects));
    let mut out = Vec::new();
    PlistValue::Dictionary(d)
        .to_writer_binary(&mut out)
        .expect("binary plist write to memory");
    out
}

fn encode_translator_request(key: ObjKey, kind: u64, attribute: i64, action: u64) -> Vec<u8> {
    let null = PlistValue::String("$null".into());
    let mut req = Dictionary::new();
    req.insert("requestType".into(), PlistValue::Integer(kind.into()));
    req.insert("attributeType".into(), PlistValue::Integer(attribute.into()));
    req.insert("actionType".into(), PlistValue::Integer(action.into()));
    req.insert("clientType".into(), PlistValue::Integer(0.into()));
    req.insert("translation".into(), PlistValue::Uid(Uid::new(2)));
    req.insert("parameters".into(), PlistValue::Uid(Uid::new(0)));
    req.insert("$class".into(), PlistValue::Uid(Uid::new(5)));

    let mut obj = Dictionary::new();
    obj.insert("pid".into(), PlistValue::Integer(key.pid.into()));
    obj.insert("objectID".into(), PlistValue::Uid(Uid::new(3)));
    obj.insert("isApplicationElement".into(), PlistValue::Boolean(false));
    obj.insert("didPopuldateAppInfo".into(), PlistValue::Boolean(true));
    obj.insert("rawElementData".into(), PlistValue::Uid(Uid::new(0)));
    obj.insert("bridgeDelegateToken".into(), PlistValue::Uid(Uid::new(0)));
    obj.insert("$class".into(), PlistValue::Uid(Uid::new(4)));

    let inner = encode_archive(vec![
        null.clone(),
        PlistValue::Dictionary(req),
        PlistValue::Dictionary(obj),
        PlistValue::Integer(key.object_id.into()),
        archive_class("AXPTranslationObject", &["AXPTranslationObject", "NSObject"]),
        archive_class("AXPTranslatorRequest", &["AXPTranslatorRequest", "NSObject"]),
    ]);
    let mut data = Dictionary::new();
    data.insert("NS.data".into(), PlistValue::Data(inner));
    data.insert("$class".into(), PlistValue::Uid(Uid::new(2)));
    encode_archive(vec![
        null,
        PlistValue::Dictionary(data),
        archive_class("NSMutableData", &["NSMutableData", "NSData", "NSObject"]),
    ])
}

#[derive(Debug, Clone, Default)]
struct RawElement {
    is_application: bool,
    attrs: BTreeMap<i64, Ka>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DumpKind {
    Initial,
    Additional,
    Other(String),
}

#[derive(Debug, Clone)]
struct Dump {
    kind: DumpKind,
    applications: Vec<ObjKey>,
    elements: HashMap<ObjKey, RawElement>,
    order: Vec<ObjKey>,
}

#[derive(Debug, Clone)]
struct Answer {
    key: Option<ObjKey>,
    attribute: i64,
    value: Ka,
}

#[derive(Debug, Clone)]
enum Payload {
    Dump(Dump),
    Notification(#[allow(dead_code)] i64),
    Answer(Answer),
    ActionResult(Option<bool>),
}

fn unwrap_layers(bytes: &[u8]) -> Result<Ka, String> {
    let mut current = decode_archive(bytes)?;
    for _ in 0..4 {
        match current {
            Ka::Data(ref inner) if inner.starts_with(b"bplist00") => {
                current = decode_archive(inner)?;
            }
            _ => return Ok(current),
        }
    }
    Err("too many nested archive layers".into())
}

impl Payload {
    fn parse(bytes: &[u8]) -> Result<Self, String> {
        let root = unwrap_layers(bytes)?;
        if root.get("associatedRequestType").and_then(Ka::as_u64) == Some(REQUEST_ACTION) {
            let accepted = match root.get("error").and_then(Ka::as_i64) {
                Some(0) => match root.get("resultData").and_then(Ka::as_u64) {
                    Some(1) => Some(true),
                    Some(0) => Some(false),
                    _ => None,
                },
                Some(_) => Some(false),
                None => None,
            };
            return Ok(Payload::ActionResult(accepted));
        }
        let result = root
            .get("resultData")
            .ok_or_else(|| "payload is not a translator response".to_string())?;
        if result.get("treeDump").is_none() {
            let notif = root.get("notification").and_then(Ka::as_i64).unwrap_or(0);
            if notif != 0 {
                return Ok(Payload::Notification(notif));
            }
            return Ok(Payload::Answer(Answer {
                key: root.get("associatedTranslationObject").and_then(ObjKey::from_ka),
                attribute: root.get("attribute").and_then(Ka::as_i64).unwrap_or(0),
                value: result.clone(),
            }));
        }
        Dump::from_response(result).map(Payload::Dump)
    }
}

impl Dump {
    fn from_response(result: &Ka) -> Result<Self, String> {
        let entries = result
            .get("treeDump")
            .and_then(Ka::as_array)
            .ok_or_else(|| "payload has no treeDump".to_string())?;
        let kind = match result.get("treeDumpType").and_then(Ka::as_str) {
            Some("AXPTreeDumpTypeInitialDump") => DumpKind::Initial,
            Some("AXPTreeDumpTypeAdditionalData") => DumpKind::Additional,
            Some(other) => DumpKind::Other(other.to_string()),
            None => DumpKind::Other(String::new()),
        };
        let mut dump = Dump {
            kind,
            applications: Vec::new(),
            elements: HashMap::new(),
            order: Vec::new(),
        };
        for entry in entries {
            let req_type = entry
                .get("associatedRequestType")
                .and_then(Ka::as_i64)
                .unwrap_or(-1);
            let data = entry.get("resultData").unwrap_or(&Ka::Null);
            let subject = entry
                .get("associatedTranslationObject")
                .and_then(ObjKey::from_ka);
            match req_type {
                4 => {
                    if let Some(key) = ObjKey::from_ka(data) {
                        dump.touch(key).is_application = true;
                        if !dump.applications.contains(&key) {
                            dump.applications.push(key);
                        }
                    }
                }
                5 => {
                    if let (Some(key), Ka::Dict(pairs)) = (subject, data) {
                        let el = dump.touch(key);
                        for (k, v) in pairs {
                            if let Some(n) = k.as_i64() {
                                el.attrs.insert(n, v.clone());
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(dump)
    }

    fn touch(&mut self, key: ObjKey) -> &mut RawElement {
        if !self.elements.contains_key(&key) {
            self.order.push(key);
        }
        self.elements.entry(key).or_default()
    }

    fn absorb(&mut self, extra: &Dump) {
        for (key, more) in &extra.elements {
            if let Some(el) = self.elements.get_mut(key) {
                for (n, v) in &more.attrs {
                    el.attrs.entry(*n).or_insert_with(|| v.clone());
                }
            }
        }
    }

    fn same_elements(&self, other: &Dump) -> bool {
        self.elements.len() == other.elements.len()
            && self.elements.keys().all(|k| other.elements.contains_key(k))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Rect {
    pub x: f64,
    pub y: f64,
    pub w: f64,
    pub h: f64,
}

impl Rect {
    pub fn center(&self) -> (f64, f64) {
        (round1(self.x + self.w / 2.0), round1(self.y + self.h / 2.0))
    }

    fn area(&self) -> f64 {
        self.w.max(0.0) * self.h.max(0.0)
    }

    fn intersection_area(&self, other: &Rect) -> f64 {
        let x1 = self.x.max(other.x);
        let y1 = self.y.max(other.y);
        let x2 = (self.x + self.w).min(other.x + other.w);
        let y2 = (self.y + self.h).min(other.y + other.h);
        (x2 - x1).max(0.0) * (y2 - y1).max(0.0)
    }

    pub fn visibility(&self, bounds: &Rect) -> &'static str {
        let area = self.area();
        if area <= 0.0 {
            return "offscreen";
        }
        if bounds.area() <= 0.0 {
            return "in_view";
        }
        let inter = self.intersection_area(bounds);
        if inter <= 0.0 {
            "offscreen"
        } else if inter >= area * 0.90 {
            "in_view"
        } else {
            "partial"
        }
    }

    pub fn parse(s: &str) -> Option<Rect> {
        let nums: Vec<f64> = s
            .split(|c: char| c == '{' || c == '}' || c == ',' || c.is_whitespace())
            .filter(|p| !p.is_empty())
            .map(|p| p.parse::<f64>())
            .collect::<Result<_, _>>()
            .ok()?;
        if nums.len() != 4 || nums.iter().any(|n| !n.is_finite()) {
            return None;
        }
        Some(Rect {
            x: round1(nums[0]),
            y: round1(nums[1]),
            w: round1(nums[2]),
            h: round1(nums[3]),
        })
    }
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

#[derive(Debug, Clone, Serialize)]
pub struct Element {
    pub id: String,
    #[allow(dead_code)]
    pub role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frame: Option<Rect>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub center: Option<[f64; 2]>,
    pub visibility: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub traits: Vec<String>,
    pub enabled: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub selected: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub focused: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub is_text_input: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    pub depth: u32,
    pub pid: i64,
    #[serde(skip)]
    pub key: ObjKey,
    #[serde(skip)]
    pub app_pid: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AppInfo {
    pub pid: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CachedElement {
    pub key: ObjKey,
    pub frame: Option<Rect>,
    pub label: Option<String>,
    #[allow(dead_code)]
    pub role: String,
}

#[derive(Debug, Clone)]
pub struct Screen {
    pub width: f64,
    pub height: f64,
    pub apps: Vec<AppInfo>,
    pub elements: Vec<Element>,
}

fn handle_id(key: &ObjKey) -> String {
    let mut h = key.object_id ^ (key.object_id >> 32) ^ ((key.pid as u64) << 17);
    h = h.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    format!("{:08x}", (h >> 32) as u32)
}

fn value_text(v: Option<&Ka>) -> Option<String> {
    Some(match v? {
        Ka::Str(s) => s.clone(),
        other @ Ka::Obj { .. } => other.text()?,
        Ka::Int(i) => i.to_string(),
        Ka::UInt(u) => u.to_string(),
        Ka::Real(r) => r.to_string(),
        _ => return None,
    })
}

fn trimmed_text(v: Option<&Ka>) -> Option<String> {
    let s = value_text(v)?;
    let t = s.trim();
    (!t.is_empty()).then(|| t.to_string())
}

fn frame_of(raw: &RawElement) -> Option<Rect> {
    raw.attrs
        .get(&attrs::FRAME)
        .and_then(|v| v.get("NS.rectval"))
        .and_then(Ka::as_str)
        .and_then(Rect::parse)
}

fn children_of(raw: &RawElement, include_offscreen: bool) -> Vec<ObjKey> {
    let pick = |n: i64| -> Vec<ObjKey> {
        raw.attrs
            .get(&n)
            .and_then(Ka::as_array)
            .map(|a| a.iter().filter_map(ObjKey::from_ka).collect())
            .unwrap_or_default()
    };
    let (first, second) = if include_offscreen {
        (attrs::CHILDREN, attrs::VISIBLE_CHILDREN)
    } else {
        (attrs::VISIBLE_CHILDREN, attrs::CHILDREN)
    };
    let list = pick(first);
    if list.is_empty() { pick(second) } else { list }
}

impl Screen {
    fn build(dump: &Dump, include_offscreen: bool, all_apps: bool) -> Self {
        let mut width = 0.0f64;
        let mut height = 0.0f64;
        for key in &dump.applications {
            if let Some(f) = dump.elements.get(key).and_then(frame_of) {
                width = width.max(f.x + f.w);
                height = height.max(f.y + f.h);
            }
        }
        let bounds = Rect {
            x: 0.0,
            y: 0.0,
            w: width,
            h: height,
        };

        let mut apps = Vec::new();
        let mut elements = Vec::new();
        let mut seen = HashSet::new();
        let mut used_ids = HashSet::new();
        let mut stack: Vec<(ObjKey, Option<String>, u32, Option<i64>)> = dump
            .applications
            .iter()
            .rev()
            .map(|k| (*k, None, 0, Some(k.pid)))
            .collect();
        let mut orphans_added = false;

        loop {
            let Some((key, parent, depth, app_pid)) = stack.pop() else {
                if !orphans_added {
                    orphans_added = true;
                    let orphans: Vec<ObjKey> = dump
                        .order
                        .iter()
                        .filter(|k| !seen.contains(*k))
                        .copied()
                        .collect();
                    if !orphans.is_empty() {
                        for k in orphans.into_iter().rev() {
                            stack.push((k, None, 1, None));
                        }
                        continue;
                    }
                }
                break;
            };
            if !seen.insert(key) {
                continue;
            }
            let Some(raw) = dump.elements.get(&key) else {
                continue;
            };
            let bits = raw
                .attrs
                .get(&attrs::TRAITS)
                .and_then(Ka::as_u64)
                .unwrap_or(0);
            let role_num = raw.attrs.get(&attrs::ROLE).and_then(Ka::as_i64);
            let frame = frame_of(raw);

            let mut id = handle_id(&key);
            while !used_ids.insert(id.clone()) {
                id.push('x');
            }
            for child in children_of(raw, include_offscreen).into_iter().rev() {
                stack.push((child, Some(id.clone()), depth + 1, app_pid));
            }
            if raw.is_application {
                apps.push(AppInfo {
                    pid: key.pid,
                    name: trimmed_text(raw.attrs.get(&attrs::LABEL))
                        .or_else(|| trimmed_text(raw.attrs.get(&attrs::LABEL_PLAIN))),
                });
            }
            let visibility = match (&frame, raw.is_application) {
                (Some(f), _) => f.visibility(&bounds),
                (None, true) => "in_view",
                (None, false) => "offscreen",
            };
            let on_screen = visibility != "offscreen";
            if !on_screen && !include_offscreen && !raw.is_application {
                continue;
            }
            let label = trimmed_text(raw.attrs.get(&attrs::LABEL))
                .or_else(|| trimmed_text(raw.attrs.get(&attrs::LABEL_PLAIN)));
            let value = value_text(raw.attrs.get(&attrs::VALUE));
            let has_text = label.is_some() || value.as_ref().is_some_and(|v| !v.trim().is_empty());
            let role = attrs::role_name(role_num, bits, raw.is_application, has_text).to_string();
            let is_text_input = matches!(
                role.as_str(),
                "textfield" | "textview" | "searchfield" | "securetextfield"
            ) || (bits & attrs::traits::IS_EDITING != 0);
            let center = frame.map(|f| {
                let (cx, cy) = f.center();
                [cx, cy]
            });
            elements.push(Element {
                id,
                role,
                label,
                value,
                identifier: trimmed_text(raw.attrs.get(&attrs::IDENTIFIER)),
                hint: trimmed_text(raw.attrs.get(&attrs::HINT)),
                frame,
                center,
                visibility: visibility.to_string(),
                traits: attrs::trait_names(bits)
                    .into_iter()
                    .map(String::from)
                    .collect(),
                enabled: bits & attrs::traits::NOT_ENABLED == 0,
                selected: bits & attrs::traits::SELECTED != 0,
                focused: bits & attrs::traits::IS_EDITING != 0,
                is_text_input,
                parent,
                depth,
                pid: key.pid,
                key,
                app_pid,
            });
        }

        if !all_apps {
            if let Some(front_pid) = apps.first().map(|a| a.pid) {
                elements.retain(|e| e.app_pid.unwrap_or(e.pid) == front_pid);
                apps.retain(|a| a.pid == front_pid);
            }
        }

        Screen {
            width,
            height,
            apps,
            elements,
        }
    }

    pub fn visible_fingerprint(&self) -> Vec<(String, String, i32)> {
        self.elements
            .iter()
            .filter(|e| e.role != "application" && e.visibility != "offscreen")
            .filter(|e| e.frame.map(|f| f.y >= 60.0).unwrap_or(true))
            .filter_map(|e| {
                let text = e
                    .label
                    .as_deref()
                    .or(e.value.as_deref())
                    .or(e.identifier.as_deref())?;
                let y_bucket = e.frame.map(|f| (f.y / 4.0).round() as i32).unwrap_or(0);
                Some((e.role.clone(), text.to_string(), y_bucket))
            })
            .collect()
    }

    pub fn visible_texts(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for e in &self.elements {
            if e.role == "application" || e.visibility == "offscreen" {
                continue;
            }
            if e.frame.is_some_and(|f| f.y < 60.0) {
                continue;
            }
            for t in [e.label.as_deref(), e.value.as_deref()]
                .into_iter()
                .flatten()
            {
                let trimmed = t.trim();
                if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
                    out.push(trimmed.to_string());
                }
            }
        }
        out
    }

    pub fn find_matches(&self, query: &str, role: Option<&str>, exact: bool) -> Vec<(u8, u8, &Element)> {
        let q = query.trim().to_lowercase();
        if q.is_empty() {
            return Vec::new();
        }
        let role_q = role.map(|r| r.trim().to_lowercase()).filter(|r| !r.is_empty());
        let mut ranked: Vec<(u8, u8, &Element)> = Vec::new();

        for el in &self.elements {
            if el.role == "application" {
                continue;
            }
            if let Some(ref rq) = role_q {
                if !el.role.eq_ignore_ascii_case(rq) {
                    continue;
                }
            }
            let lbl = el.label.as_deref().map(str::to_lowercase);
            let idf = el.identifier.as_deref().map(str::to_lowercase);
            let val = el.value.as_deref().map(str::to_lowercase);
            let hnt = el.hint.as_deref().map(str::to_lowercase);

            let tier = if lbl.as_deref() == Some(q.as_str()) {
                Some(0)
            } else if idf.as_deref() == Some(q.as_str()) {
                Some(1)
            } else if val.as_deref() == Some(q.as_str()) {
                Some(2)
            } else if !exact {
                if lbl.as_deref().is_some_and(|s| s.contains(&q)) {
                    Some(3)
                } else if idf.as_deref().is_some_and(|s| s.contains(&q)) {
                    Some(4)
                } else if val.as_deref().is_some_and(|s| s.contains(&q))
                    || hnt.as_deref().is_some_and(|s| s.contains(&q))
                {
                    Some(5)
                } else {
                    None
                }
            } else {
                None
            };

            if let Some(t) = tier {
                let vis_rank = match el.visibility.as_str() {
                    "in_view" => 0,
                    "partial" => 1,
                    _ => 2,
                };
                ranked.push((t, vis_rank, el));
            }
        }
        ranked.sort_by_key(|(t, v, el)| (*t, *v, el.depth));
        ranked
    }
}

#[derive(Default)]
struct AxState {
    seq: u64,
    initial: Option<Arc<Dump>>,
    initial_at: Option<Instant>,
    asked_at: Option<Instant>,
    answer_due: bool,
    reply: Option<(Instant, u64, Arc<Dump>)>,
    full_seq: u64,
    full: Option<Arc<Dump>>,
    answers: VecDeque<(Instant, Answer)>,
    closed: bool,
}

enum Cmd {
    Subscribe,
    Ask(Vec<u8>),
    Action(Vec<u8>, oneshot::Sender<Option<bool>>),
}

pub struct AxSession {
    cmd: mpsc::UnboundedSender<Cmd>,
    state: Arc<Mutex<AxState>>,
    changed: watch::Receiver<u64>,
    task: tokio::task::JoinHandle<()>,
    elements_by_id: HashMap<String, CachedElement>,
    last_screen: Option<Screen>,
    pub last_screen_size: Option<(f64, f64)>,
}

impl Drop for AxSession {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn send_subscribe(
    dtx: &mut RemoteServerClient<Box<dyn idevice::ReadWrite>>,
) -> Result<(), String> {
    dtx.call_method(
        0,
        Some(SUBSCRIBE),
        Some(vec![AuxValue::archived_value(true)]),
        false,
    )
    .await
    .map_err(|e| format!("{SUBSCRIBE} failed: {e}"))
}

fn accept_dump(state: &Arc<Mutex<AxState>>, dump: Dump, arrived: Instant) -> bool {
    if dump.elements.is_empty() || dump.applications.is_empty() {
        return false;
    }
    match dump.kind {
        DumpKind::Initial => {
            let mut s = state.lock().unwrap();
            s.seq += 1;
            let arc = Arc::new(dump);
            s.initial = Some(arc.clone());
            s.initial_at = Some(arrived);
            if s.answer_due && s.asked_at.is_some_and(|at| arrived >= at + ANSWER_AT_LEAST) {
                s.reply = Some((arrived, s.seq, arc));
                s.answer_due = false;
            }
            true
        }
        DumpKind::Additional => {
            let (seq, initial) = {
                let s = state.lock().unwrap();
                match s.initial.clone() {
                    Some(i) => (s.seq, i),
                    None => return false,
                }
            };
            if !initial.same_elements(&dump) {
                return false;
            }
            let mut merged = (*initial).clone();
            merged.absorb(&dump);
            let mut s = state.lock().unwrap();
            if s.seq != seq {
                return false;
            }
            s.full = Some(Arc::new(merged));
            s.full_seq = seq;
            true
        }
        DumpKind::Other(_) => false,
    }
}

impl AxSession {
    pub async fn open(adapter: &mut AdapterHandle, rsd: &RsdHandshake) -> Result<Self, String> {
        let port = rsd
            .services
            .get(SERVICE)
            .ok_or_else(|| format!("device does not expose {SERVICE} (requires iOS 27+ and mounted DDI)"))?
            .port;
        let stream = adapter
            .connect(port)
            .await
            .map_err(|e| format!("connect {SERVICE} (port {port}): {e}"))?;
        let mut dtx = RemoteServerClient::new(Box::new(stream) as Box<dyn idevice::ReadWrite>);
        send_subscribe(&mut dtx).await?;
        let opened = Instant::now();

        let state = Arc::new(Mutex::new(AxState {
            asked_at: Some(opened),
            answer_due: true,
            ..Default::default()
        }));
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<Cmd>();
        let (changed_tx, changed_rx) = watch::channel(0u64);
        let task_state = state.clone();

        let task = tokio::spawn(async move {
            let mut ticks = 0u64;
            let mut action_reply: Option<oneshot::Sender<Option<bool>>> = None;
            loop {
                tokio::select! {
                    cmd = cmd_rx.recv() => match cmd {
                        Some(Cmd::Subscribe) => {
                            if send_subscribe(&mut dtx).await.is_err() {
                                break;
                            }
                        }
                        Some(Cmd::Ask(bytes)) => {
                            if dtx.call_method(0, Some(ASK), Some(vec![AuxValue::Array(bytes)]), false).await.is_err() {
                                break;
                            }
                        }
                        Some(Cmd::Action(bytes, reply)) => {
                            if reply.is_closed() {
                                continue;
                            }
                            action_reply = Some(reply);
                            if dtx.call_method(0, Some(ASK), Some(vec![AuxValue::Array(bytes)]), false).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    },
                    msg = dtx.read_message(0) => {
                        let Ok(msg) = msg else { break };
                        let is_push = matches!(&msg.data, Some(PlistValue::String(s)) if s == PUSH);
                        if !is_push {
                            continue;
                        }
                        let Some(AuxValue::Array(bytes)) =
                            msg.aux.and_then(|a| a.values.into_iter().next())
                        else {
                            continue;
                        };
                        let arrived = Instant::now();
                        match Payload::parse(&bytes) {
                            Ok(Payload::Dump(dump)) => {
                                if accept_dump(&task_state, dump, arrived) {
                                    ticks += 1;
                                    let _ = changed_tx.send(ticks);
                                }
                            }
                            Ok(Payload::ActionResult(accepted)) => {
                                if let Some(reply) = action_reply.take() {
                                    let _ = reply.send(accepted);
                                }
                            }
                            Ok(Payload::Answer(a)) => {
                                let mut s = task_state.lock().unwrap();
                                s.answers.push_back((arrived, a));
                                while s.answers.len() > 32 {
                                    s.answers.pop_front();
                                }
                                drop(s);
                                ticks += 1;
                                let _ = changed_tx.send(ticks);
                            }
                            Ok(Payload::Notification(_)) | Err(_) => {}
                        }
                    }
                }
            }
            task_state.lock().unwrap().closed = true;
            ticks += 1;
            let _ = changed_tx.send(ticks);
        });

        Ok(Self {
            cmd: cmd_tx,
            state,
            changed: changed_rx,
            task,
            elements_by_id: HashMap::new(),
            last_screen: None,
            last_screen_size: None,
        })
    }

    pub fn is_closed(&self) -> bool {
        self.state.lock().unwrap().closed
    }

    pub fn last_screen(&self) -> Option<&Screen> {
        self.last_screen.as_ref()
    }

    pub fn find_cached(&self, query: &str, role: Option<&str>, exact: bool) -> Result<Value, String> {
        let screen = self
            .last_screen
            .as_ref()
            .ok_or("no cached AX tree; run `ui tree` or pass `--refresh`")?;
        let matches = screen.find_matches(query, role, exact);
        if matches.is_empty() {
            return Ok(json!({
                "found": false,
                "query": query,
                "match_count": 0,
                "element": Value::Null,
                "alternatives": [],
                "hint": "No element matched in cached tree; try --refresh, omit --exact, or check ui tree labels.",
            }));
        }
        let best = matches[0].2;
        let alts: Vec<Value> = matches
            .iter()
            .skip(1)
            .take(5)
            .map(|(_, _, el)| {
                json!({
                    "id": el.id,
                    "role": el.role,
                    "label": el.label,
                    "value": el.value,
                    "identifier": el.identifier,
                    "visibility": el.visibility,
                    "center": el.center,
                })
            })
            .collect();
        let hint = if best.visibility == "offscreen" {
            Some("Best match is offscreen; use `ui page down/up` to scroll it into view before tapping.")
        } else if matches.len() > 1 {
            Some("Multiple matches found; verify `element` or pass `--role` to disambiguate.")
        } else {
            None
        };
        Ok(json!({
            "found": true,
            "query": query,
            "match_count": matches.len(),
            "element": best,
            "visibility": best.visibility,
            "alternatives": alts,
            "hint": hint,
        }))
    }

    pub fn resolve_element(&self, id: &str) -> Result<CachedElement, String> {
        if let Some(cached) = self.elements_by_id.get(id) {
            return Ok(cached.clone());
        }
        if let Some(key) = ObjKey::parse_raw(id) {
            return Ok(CachedElement {
                key,
                frame: None,
                label: None,
                role: "unknown".into(),
            });
        }
        Err(format!(
            "unknown element id `{id}` (run `ui tree` first to refresh element handles)"
        ))
    }

    pub async fn read_tree(
        &mut self,
        full: bool,
        timeout_ms: u64,
        include_offscreen: bool,
        all_apps: bool,
        filter: Option<&str>,
        role: Option<&str>,
        max_elements: Option<usize>,
    ) -> Result<Value, String> {
        let t0 = Instant::now();
        let asked_at = {
            let mut s = self.state.lock().unwrap();
            if s.closed {
                return Err("AX subscription closed".into());
            }
            if s.answer_due {
                s.asked_at.unwrap_or(t0)
            } else {
                let now = Instant::now();
                self.cmd
                    .send(Cmd::Subscribe)
                    .map_err(|_| "AX subscription closed".to_string())?;
                s.reply = None;
                s.asked_at = Some(now);
                s.answer_due = true;
                now
            }
        };

        let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(800));
        let (seq, initial_dump) = loop {
            {
                let s = self.state.lock().unwrap();
                if let Some((at, seq, dump)) = &s.reply {
                    if *at >= asked_at {
                        break (*seq, dump.clone());
                    }
                }
                if s.closed {
                    return Err("AX subscription closed while waiting for tree".into());
                }
            }
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                return Err(format!(
                    "AX tree timed out after {} ms (screen may be animating; retry or use fast screenshot + OCR)",
                    t0.elapsed().as_millis()
                ));
            };
            match tokio::time::timeout(left, self.changed.changed()).await {
                Ok(Ok(())) => {}
                _ => {
                    return Err(format!(
                        "AX tree timed out after {} ms (screen may be animating; retry or use fast screenshot + OCR)",
                        t0.elapsed().as_millis()
                    ));
                }
            }
        };

        let mut pass = "initial";
        let dump = if full {
            let full_deadline = Instant::now() + Duration::from_millis(900);
            loop {
                {
                    let s = self.state.lock().unwrap();
                    if s.full_seq == seq {
                        if let Some(d) = s.full.clone() {
                            pass = "full";
                            break d;
                        }
                    }
                    if s.seq > seq || s.closed {
                        break initial_dump;
                    }
                }
                let Some(left) = full_deadline.checked_duration_since(Instant::now()) else {
                    break initial_dump;
                };
                if tokio::time::timeout(left, self.changed.changed())
                    .await
                    .is_err()
                {
                    break initial_dump;
                }
            }
        } else {
            initial_dump
        };

        let screen = Screen::build(&dump, include_offscreen, all_apps);
        if screen.width > 0.0 && screen.height > 0.0 {
            self.last_screen_size = Some((screen.width, screen.height));
        }
        self.elements_by_id.clear();
        for el in &screen.elements {
            self.elements_by_id.insert(
                el.id.clone(),
                CachedElement {
                    key: el.key,
                    frame: el.frame,
                    label: el.label.clone(),
                    role: el.role.clone(),
                },
            );
        }

        let meaningful_count = screen
            .elements
            .iter()
            .filter(|e| {
                e.role != "application"
                    && e.visibility != "offscreen"
                    && (e.label.is_some()
                        || e.value.as_ref().is_some_and(|v| !v.trim().is_empty())
                        || e.identifier.is_some())
            })
            .count();
        let channel_recommended = if meaningful_count >= 2 { "tree" } else { "ocr" };
        let focused_id = screen
            .elements
            .iter()
            .find(|e| e.focused)
            .map(|e| e.id.clone());

        let filter_q = filter
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty());
        let role_q = role
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty());

        let total_elements = screen.elements.len();
        let mut filtered: Vec<&Element> = screen
            .elements
            .iter()
            .filter(|el| {
                if let Some(ref rq) = role_q {
                    if !el.role.eq_ignore_ascii_case(rq) {
                        return false;
                    }
                }
                if let Some(ref fq) = filter_q {
                    let hay = |o: &Option<String>| {
                        o.as_deref()
                            .is_some_and(|s| s.to_lowercase().contains(fq))
                    };
                    if !(hay(&el.label) || hay(&el.value) || hay(&el.identifier) || hay(&el.hint)) {
                        return false;
                    }
                }
                true
            })
            .collect();

        let truncated = if let Some(cap) = max_elements {
            if filtered.len() > cap {
                filtered.truncate(cap);
                true
            } else {
                false
            }
        } else {
            false
        };

        let hint = if channel_recommended == "ocr" {
            Some("Sparse accessibility tree; capture `screenshot` (uses `scale` for pixel->point conversion) and OCR for this screen, then return to `ui tree` on the next screen.")
        } else if truncated {
            Some("Elements truncated by max_elements; narrow with --filter or --role instead of re-reading.")
        } else {
            None
        };

        let out = json!({
            "width": screen.width,
            "height": screen.height,
            "pass": pass,
            "elapsed_ms": t0.elapsed().as_millis(),
            "apps": screen.apps,
            "total_elements": total_elements,
            "element_count": filtered.len(),
            "truncated": truncated,
            "channel_recommended": channel_recommended,
            "focused_id": focused_id,
            "hint": hint,
            "elements": filtered,
        });
        self.last_screen = Some(screen);
        Ok(out)
    }

    /// Single-element attribute query (~20-60 ms, bypasses the 1.1s tree debounce).
    pub async fn ask(
        &mut self,
        id: &str,
        attr_name: &str,
        timeout_ms: u64,
    ) -> Result<Value, String> {
        let target = self.resolve_element(id)?;
        let attr = attrs::parse_attr_name(attr_name)?;
        let t0 = Instant::now();
        let bytes = encode_translator_request(target.key, REQUEST_ATTRIBUTE, attr, 0);
        self.cmd
            .send(Cmd::Ask(bytes))
            .map_err(|_| "AX subscription closed".to_string())?;
        let deadline = t0 + Duration::from_millis(timeout_ms.max(200));

        let val = loop {
            {
                let mut s = self.state.lock().unwrap();
                let pos = s.answers.iter().position(|(at, a)| {
                    *at >= t0 && a.attribute == attr && a.key == Some(target.key)
                });
                if let Some(idx) = pos {
                    break s.answers.remove(idx).unwrap().1.value;
                }
                if s.closed {
                    return Err("AX subscription closed while waiting for answer".into());
                }
            }
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                return Err(format!("AX ask timed out after {} ms", t0.elapsed().as_millis()));
            };
            if tokio::time::timeout(left, self.changed.changed())
                .await
                .is_err()
            {
                return Err(format!("AX ask timed out after {} ms", t0.elapsed().as_millis()));
            }
        };

        let parsed = match attr {
            attrs::LABEL | attrs::LABEL_PLAIN | attrs::IDENTIFIER | attrs::HINT => {
                trimmed_text(Some(&val))
                    .map(Value::String)
                    .unwrap_or(Value::Null)
            }
            attrs::VALUE => value_text(Some(&val))
                .map(Value::String)
                .unwrap_or(Value::Null),
            attrs::FRAME => val
                .get("NS.rectval")
                .and_then(Ka::as_str)
                .and_then(Rect::parse)
                .map(|r| json!(r))
                .unwrap_or_else(|| val.to_json()),
            attrs::TRAITS => val
                .as_u64()
                .map(|bits| json!({ "bits": bits, "names": attrs::trait_names(bits) }))
                .unwrap_or_else(|| val.to_json()),
            _ => val.to_json(),
        };

        Ok(json!({
            "id": id,
            "attribute": attr_name,
            "attribute_id": attr,
            "exists": !matches!(val, Ka::Null),
            "value": parsed,
            "elapsed_ms": t0.elapsed().as_millis(),
        }))
    }

    /// Native accessibility action (`Press`, `ScrollDownByPage`, `ScrollUpByPage`).
    /// Does NOT open `displayservice` and returns in tens of milliseconds.
    pub async fn perform_action(&mut self, id: &str, action: AxAction) -> Result<Value, String> {
        let target = self.resolve_element(id)?;
        let t0 = Instant::now();
        let (tx, rx) = oneshot::channel();
        let bytes = encode_translator_request(target.key, REQUEST_ACTION, 0, action as u64);
        self.cmd
            .send(Cmd::Action(bytes, tx))
            .map_err(|_| "AX subscription closed".to_string())?;
        let accepted = match tokio::time::timeout(Duration::from_secs(4), rx).await {
            Ok(Ok(v)) => v,
            Ok(Err(_)) => return Err("AX subscription closed before action reply".into()),
            Err(_) => return Err("AX action timed out".into()),
        };
        Ok(json!({
            "id": id,
            "label": target.label,
            "action": format!("{action:?}"),
            "input_method": "ax",
            "accepted": accepted,
            "elapsed_ms": t0.elapsed().as_millis(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rect_and_computes_center() {
        let r = Rect::parse("{{20, 100}, {80, 40}}").unwrap();
        assert_eq!((r.x, r.y, r.w, r.h), (20.0, 100.0, 80.0, 40.0));
        assert_eq!(r.center(), (60.0, 120.0));
    }

    #[test]
    fn encodes_and_decodes_translator_attribute_request() {
        let key = ObjKey {
            pid: 1234,
            object_id: 9876543210,
        };
        let bytes = encode_translator_request(key, REQUEST_ATTRIBUTE, attrs::VALUE, 0);
        let root = unwrap_layers(&bytes).unwrap();
        assert_eq!(root.class(), Some("AXPTranslatorRequest"));
        assert_eq!(root.get("requestType").and_then(Ka::as_u64), Some(2));
        assert_eq!(root.get("attributeType").and_then(Ka::as_i64), Some(attrs::VALUE));
        assert_eq!(root.get("translation").and_then(ObjKey::from_ka), Some(key));
    }

    #[test]
    fn encodes_and_decodes_translator_action_request() {
        let key = ObjKey {
            pid: 42,
            object_id: 77,
        };
        let bytes = encode_translator_request(key, REQUEST_ACTION, 0, AxAction::Press as u64);
        let root = unwrap_layers(&bytes).unwrap();
        assert_eq!(root.get("requestType").and_then(Ka::as_u64), Some(7));
        assert_eq!(root.get("actionType").and_then(Ka::as_u64), Some(5));
        assert_eq!(root.get("translation").and_then(ObjKey::from_ka), Some(key));
    }

    #[test]
    fn classifies_rect_visibility() {
        let bounds = Rect { x: 0.0, y: 0.0, w: 400.0, h: 800.0 };
        assert_eq!(Rect { x: 10.0, y: 100.0, w: 100.0, h: 40.0 }.visibility(&bounds), "in_view");
        assert_eq!(Rect { x: 10.0, y: 780.0, w: 100.0, h: 40.0 }.visibility(&bounds), "partial");
        assert_eq!(Rect { x: 10.0, y: 900.0, w: 100.0, h: 40.0 }.visibility(&bounds), "offscreen");
    }

    #[test]
    fn find_matches_prefers_exact_and_in_view() {
        let make = |id: &str, role: &str, label: &str, vis: &str, y: f64| Element {
            id: id.into(),
            role: role.into(),
            label: Some(label.into()),
            value: None,
            identifier: None,
            hint: None,
            frame: Some(Rect { x: 10.0, y, w: 80.0, h: 40.0 }),
            center: Some([50.0, y + 20.0]),
            visibility: vis.into(),
            traits: vec![],
            enabled: true,
            selected: false,
            focused: false,
            is_text_input: false,
            parent: None,
            depth: 2,
            pid: 1,
            key: ObjKey { pid: 1, object_id: 1 },
            app_pid: Some(1),
        };
        let screen = Screen {
            width: 400.0,
            height: 800.0,
            apps: vec![],
            elements: vec![
                make("off", "button", "25", "offscreen", 900.0),
                make("sub", "button", "25 items", "in_view", 120.0),
                make("vis", "button", "25", "in_view", 200.0),
            ],
        };
        let matches = screen.find_matches("25", None, false);
        assert_eq!(matches.len(), 3);
        assert_eq!(matches[0].2.id, "vis");
        assert_eq!(matches[1].2.id, "off");
        assert_eq!(matches[2].2.id, "sub");

        let exact = screen.find_matches("25", Some("button"), true);
        assert_eq!(exact.len(), 2);
        assert_eq!(exact[0].2.id, "vis");
    }
}
