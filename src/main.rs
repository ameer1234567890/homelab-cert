use axum::{
    extract::{Path, Request, State},
    http::{header, HeaderMap, StatusCode},
    middleware::{from_fn_with_state, Next},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post, put},
    Json, Router,
};
use hmac::{Hmac, Mac};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rsa::{
    pkcs8::{EncodePrivateKey, LineEnding},
    RsaPrivateKey,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Sha256;
use std::{
    fs::{self, OpenOptions},
    io::Write,
    ops::Deref,
    os::unix::fs::OpenOptionsExt,
    path::{Path as FsPath, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use time::OffsetDateTime;

const VERSION: &str = match option_env!("APP_VERSION") { Some(v) => v, None => "dev" };

type R<T> = Result<T, String>;
fn es<E: ToString>(e: E) -> String { e.to_string() }
fn now() -> i64 { SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0) }
fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }

// ---------- errors ----------
struct ApiErr(StatusCode, String);
impl From<String> for ApiErr { fn from(s: String) -> Self { ApiErr(StatusCode::BAD_REQUEST, s) } }
impl From<&str> for ApiErr { fn from(s: &str) -> Self { ApiErr(StatusCode::BAD_REQUEST, s.to_string()) } }
impl IntoResponse for ApiErr {
    fn into_response(self) -> Response { (self.0, Json(json!({ "error": self.1 }))).into_response() }
}
type Res = Result<Json<Value>, ApiErr>;

// ---------- data ----------
#[derive(Serialize, Deserialize, Clone)]
struct Cert {
    id: u64, kind: String, name: String, sans: String, days: i64, kt: String,
    cert: String, key: String, not_after: i64, created: i64,
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(default)]
struct Settings { webhook_url: String, chat_id: String, thresholds: Vec<i64>, enabled: bool, check_interval_minutes: u64 }
impl Default for Settings {
    fn default() -> Self {
        Settings { webhook_url: String::new(), chat_id: String::new(), thresholds: vec![30, 14, 7, 1], enabled: true, check_interval_minutes: 60 }
    }
}
#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(default)]
struct Status { last_check: Option<i64>, last_notified: Option<i64>, last_notified_count: u64, last_error: Option<String>, last_error_at: Option<i64>,
    consecutive_failures: u32, next_retry_at: Option<i64>, failing_since: Option<i64>, failure_alerted: bool }
#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct Data { next_id: u64, root: Option<Cert>, certs: Vec<Cert>, settings: Settings, sent: Vec<(u64, i64)>, status: Status }

struct Inner { d: Mutex<Data>, path: PathBuf, user: String, pass: String, secret: Vec<u8>, public_root: bool }
#[derive(Clone)]
struct AppState(Arc<Inner>);
impl Deref for AppState { type Target = Inner; fn deref(&self) -> &Inner { &self.0 } }

fn write_private(path: &FsPath, bytes: &[u8]) -> R<()> {
    let mut f = OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path).map_err(es)?;
    f.write_all(bytes).map_err(es)?;
    f.sync_all().map_err(es)
}
impl Inner {
    fn lock(&self) -> MutexGuard<'_, Data> { self.d.lock().unwrap_or_else(|e| e.into_inner()) }
    fn save(&self, d: &Data) -> R<()> {
        let tmp = self.path.with_extension("tmp");
        write_private(&tmp, &serde_json::to_vec_pretty(d).map_err(es)?)?;
        fs::rename(&tmp, &self.path).map_err(es)
    }
}

fn view(c: &Cert) -> Value {
    json!({"id": c.id, "kind": c.kind, "name": c.name, "sans": c.sans, "days": c.days, "kt": c.kt,
           "not_after": c.not_after, "created": c.created,
           "days_left": (c.not_after - now()).div_euclid(86400)})
}
fn sv(v: &Value, k: &str, d: &str) -> String { v.get(k).and_then(|x| x.as_str()).unwrap_or(d).to_string() }
fn nv(v: &Value, k: &str, d: i64) -> R<i64> {
    match v.get(k) {
        None | Some(Value::Null) => Ok(d),
        Some(x) => x.as_i64().or_else(|| x.as_str().and_then(|s| s.trim().parse().ok())).ok_or(format!("{k} must be a number")),
    }
}

// ---------- crypto ----------
fn dn(cn: &str) -> DistinguishedName {
    let mut d = DistinguishedName::new();
    d.push(DnType::OrganizationName, "homelab-cert");
    d.push(DnType::CommonName, cn);
    d
}
fn gen_key(kt: &str, big: bool) -> R<KeyPair> {
    match kt {
        "ec" => KeyPair::generate().map_err(es),
        "rsa" => {
            let k = RsaPrivateKey::new(&mut rand::rngs::OsRng, if big { 4096 } else { 2048 }).map_err(es)?;
            let pem = k.to_pkcs8_pem(LineEnding::LF).map_err(es)?;
            KeyPair::from_pem(pem.as_str()).map_err(es)
        }
        _ => Err("Unknown key type".into()),
    }
}
/// returns (cert pem, key pem, not_after)
fn make_root(cn: &str, years: i64, kt: &str) -> R<(String, String, i64)> {
    let key = gen_key(kt, true)?;
    let t = now();
    let end = t + years * 365 * 86400;
    let mut p = CertificateParams::default();
    p.distinguished_name = dn(cn);
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    p.not_before = OffsetDateTime::from_unix_timestamp(t - 86400).map_err(es)?;
    p.not_after = OffsetDateTime::from_unix_timestamp(end).map_err(es)?;
    let cert = p.self_signed(&key).map_err(es)?;
    Ok((cert.pem(), key.serialize_pem(), end))
}
fn make_leaf(root: &Cert, name: &str, sans: &[String], days: i64, kt: &str) -> R<(String, String, i64)> {
    let rk = KeyPair::from_pem(&root.key).map_err(es)?;
    let rc = CertificateParams::from_ca_cert_pem(&root.cert).map_err(es)?.self_signed(&rk).map_err(es)?;
    let t = now();
    let end = (t + days * 86400).min(root.not_after);
    if end <= t { return Err("The root CA has expired - regenerate it".into()); }
    let key = gen_key(kt, false)?;
    let mut p = CertificateParams::new(sans.to_vec()).map_err(|e| format!("Invalid name or address: {e}"))?;
    p.distinguished_name = dn(name);
    p.is_ca = IsCa::NoCa;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    if kt == "rsa" { p.key_usages.push(KeyUsagePurpose::KeyEncipherment); }
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth, ExtendedKeyUsagePurpose::ClientAuth];
    p.not_before = OffsetDateTime::from_unix_timestamp(t - 300).map_err(es)?;
    p.not_after = OffsetDateTime::from_unix_timestamp(end).map_err(es)?;
    let cert = p.signed_by(&key, &rc, &rk).map_err(es)?;
    Ok((cert.pem(), key.serialize_pem(), end))
}
fn split_sans(name: &str, raw: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for s in raw.replace(',', " ").split_whitespace() {
        if !out.iter().any(|o| o == s) { out.push(s.to_string()); }
    }
    if !out.iter().any(|o| o == name) { out.insert(0, name.to_string()); }
    out
}

fn issue(st: &Inner, name: &str, sans_raw: &str, days: i64, kt: &str, renew: Option<u64>) -> R<u64> {
    let root = st.lock().root.clone().ok_or_else(|| "Create the root CA first".to_string())?;
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 64 { return Err("Name must be 1-64 characters".into()); }
    if !(1..=3650).contains(&days) { return Err("Validity must be 1-3650 days".into()); }
    if kt != "ec" && kt != "rsa" { return Err("Unknown key type".into()); }
    let sans = split_sans(name, sans_raw);
    let (cert, key, na) = make_leaf(&root, name, &sans, days, kt)?;
    let mut d = st.lock();
    let t = now();
    let id = match renew {
        Some(id) => {
            match d.certs.iter_mut().find(|c| c.id == id) {
                Some(c) => {
                    c.cert = cert; c.key = key; c.not_after = na; c.created = t;
                }
                None => return Err("Not found".into()),
            }
            d.sent.retain(|(i, _)| *i != id);
            id
        }
        None => {
            d.next_id += 1;
            let id = d.next_id;
            d.certs.push(Cert { id, kind: "leaf".into(), name: name.into(), sans: sans.join(","), days, kt: kt.into(),
                                cert, key, not_after: na, created: t });
            id
        }
    };
    st.save(&d)?;
    Ok(id)
}

fn replace_root(st: &Inner, name: &str, years: i64, kt: &str) -> R<()> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 64 { return Err("Root name must be 1-64 characters".into()); }
    if !(1..=30).contains(&years) { return Err("Root validity must be 1-30 years".into()); }
    if kt != "ec" && kt != "rsa" { return Err("Unknown key type".into()); }
    let (cert, key, na) = make_root(name, years, kt)?;
    let mut nr = Cert { id: 0, kind: "root".into(), name: name.into(), sans: String::new(), days: 365 * years,
                        kt: kt.into(), cert, key, not_after: na, created: now() };
    let leafs = st.lock().certs.clone();
    let mut out = Vec::new();
    for l in leafs {
        let (c, k, n) = make_leaf(&nr, &l.name, &split_sans(&l.name, &l.sans), l.days, &l.kt)?;
        out.push(Cert { cert: c, key: k, not_after: n, created: now(), ..l });
    }
    let mut d = st.lock();
    let cur = d.root.as_ref().map(|r| r.id);
    nr.id = match cur { Some(i) => i, None => { d.next_id += 1; d.next_id } };
    let mut ids: Vec<u64> = vec![nr.id];
    for o in out {
        ids.push(o.id);
        if let Some(x) = d.certs.iter_mut().find(|x| x.id == o.id) { *x = o; }
    }
    d.sent.retain(|(i, _)| !ids.contains(i));
    d.root = Some(nr);
    st.save(&d)
}

// ---------- notifications ----------
fn notify(text: &str, s: &Settings) -> R<()> {
    let url = s.webhook_url.trim();
    if url.is_empty() { return Err("Add a webhook URL first".into()); }
    let (target, body) = if url.contains("api.telegram.org") {
        let (base, query) = url.split_once('?').unwrap_or((url, ""));
        let chat = if !s.chat_id.is_empty() {
            s.chat_id.clone()
        } else {
            query.split('&').find_map(|kv| kv.strip_prefix("chat_id=")).unwrap_or("").to_string()
        };
        if chat.is_empty() { return Err("Telegram needs a chat ID".into()); }
        let mut b = base.trim_end_matches('/').to_string();
        if !b.ends_with("/sendMessage") { b.push_str("/sendMessage"); }
        (b, json!({"chat_id": chat, "text": text}))
    } else {
        (url.to_string(), json!({"text": text, "content": text, "message": text}))
    };
    // errors never echo the URL (it may contain a bot token)
    ureq::post(&target)
        .timeout(Duration::from_secs(10))
        .set("Content-Type", "application/json")
        .send_string(&body.to_string())
        .map(|_| ())
        .map_err(|e| match e {
            ureq::Error::Status(c, _) => format!("Webhook failed: HTTP {c}"),
            _ => "Webhook failed: could not connect".to_string(),
        })
}

const ALERT_AFTER: u32 = 3; // consecutive failed checks before we raise the alarm

enum Fail { Send(String), Internal(String) }
impl Fail {
    fn msg(&self) -> &str { match self { Fail::Send(m) | Fail::Internal(m) => m } }
}

/// Worth retrying: network trouble, timeouts, 5xx, 429. Config mistakes and 4xx are not.
fn retryable(e: &str) -> bool {
    e.contains("could not connect") || e.contains("HTTP 5") || e.contains("HTTP 429") || e.contains("HTTP 408")
}
/// Send with exponential backoff between attempts (2s, 4s, ...). Blocks, so call from a blocking thread.
fn notify_retry(text: &str, s: &Settings, attempts: u32) -> R<()> {
    let mut last = String::new();
    let mut used = 0;
    for i in 0..attempts {
        used = i + 1;
        match notify(text, s) {
            Ok(()) => return Ok(()),
            Err(e) => {
                let again = retryable(&e) && i + 1 < attempts;
                last = e;
                if !again { break; }
                std::thread::sleep(Duration::from_secs(2u64 << i));
            }
        }
    }
    Err(if used > 1 { format!("{last} (after {used} attempts)") } else { last })
}

/// None = skipped (notifications off or no webhook); Some(n) = ran, n certificates were notified.
fn check(st: &Inner) -> R<Option<usize>> {
    let s = st.lock().settings.clone();
    if !s.enabled || s.webhook_url.trim().is_empty() { return Ok(None); }
    let res = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run_check(st, &s))) {
        Ok(r) => r,
        Err(_) => Err(Fail::Internal("The checker crashed unexpectedly".to_string())),
    };
    let t = now();
    let iv = s.check_interval_minutes.max(1) as i64 * 60;
    let mut alert: Option<(u32, String)> = None;
    let mut recovered = false;
    {
        let mut d = st.lock();
        d.status.last_check = Some(t);
        match &res {
            Ok(n) => {
                if *n > 0 { d.status.last_notified = Some(t); d.status.last_notified_count = *n as u64; }
                recovered = d.status.failure_alerted;
                d.status.last_error = None;
                d.status.last_error_at = None;
                d.status.consecutive_failures = 0;
                d.status.next_retry_at = None;
                d.status.failing_since = None;
                d.status.failure_alerted = false;
            }
            Err(f) => {
                d.status.last_error = Some(f.msg().to_string());
                d.status.last_error_at = Some(t);
                d.status.consecutive_failures += 1;
                if d.status.failing_since.is_none() { d.status.failing_since = Some(t); }
                let n = d.status.consecutive_failures;
                // retry after 1, 2, 4, 8 ... minutes, but never later than the normal interval
                let backoff = (60i64 << (n - 1).min(10)).min(iv);
                d.status.next_retry_at = Some(t + backoff);
                // A broken webhook can't carry its own alarm (the UI banner covers that); other failures can.
                if n >= ALERT_AFTER && !d.status.failure_alerted && matches!(f, Fail::Internal(_)) {
                    alert = Some((n, f.msg().to_string()));
                }
            }
        }
        let _ = st.save(&d);
    }
    if let Some((n, msg)) = alert {
        let text = format!("homelab-cert ALERT: the expiry checker has failed {n} times in a row.\nLast error: {msg}");
        if notify_retry(&text, &s, 3).is_ok() {
            let mut d = st.lock();
            d.status.failure_alerted = true;
            let _ = st.save(&d);
        }
    }
    if recovered {
        let _ = notify_retry("homelab-cert: the expiry checker has recovered.", &s, 3);
    }
    match res {
        Ok(n) => Ok(Some(n)),
        Err(f) => Err(f.msg().to_string()),
    }
}

/// Returns how many certificates were included in a sent notification.
fn run_check(st: &Inner, s: &Settings) -> Result<usize, Fail> {
    let mut ths = s.thresholds.clone();
    ths.push(0);
    ths.sort_unstable();
    ths.dedup();
    let mut lines: Vec<String> = Vec::new();
    let mut marks: Vec<(u64, i64)> = Vec::new();
    {
        let d = st.lock();
        let t = now() as f64;
        for c in d.root.iter().chain(d.certs.iter()) {
            let left = (c.not_after as f64 - t) / 86400.0;
            let due: Vec<i64> = ths.iter().copied().filter(|th| left <= *th as f64 && !d.sent.contains(&(c.id, *th))).collect();
            if due.is_empty() { continue; }
            let state = if left <= 0.0 { "EXPIRED".to_string() } else { format!("expires in {} day(s)", left.ceil() as i64) };
            lines.push(format!("- {} ({}): {}", c.name, if c.kind == "root" { "root CA" } else { "certificate" }, state));
            marks.extend(due.into_iter().map(|th| (c.id, th)));
        }
    }
    if lines.is_empty() { return Ok(0); }
    notify_retry(&format!("homelab-cert: certificate expiry\n{}", lines.join("\n")), s, 3).map_err(Fail::Send)?;
    let mut d = st.lock();
    for m in marks { if !d.sent.contains(&m) { d.sent.push(m); } }
    st.save(&d).map_err(Fail::Internal)?;
    Ok(lines.len())
}

// ---------- auth ----------
fn sign(st: &Inner, exp: i64) -> String {
    let mut m = Hmac::<Sha256>::new_from_slice(&st.secret).expect("hmac key");
    m.update(format!("session|{exp}").as_bytes());
    hex(&m.finalize().into_bytes())
}
fn session_ok(st: &Inner, h: &HeaderMap) -> bool {
    let Some(c) = h.get(header::COOKIE).and_then(|v| v.to_str().ok()) else { return false };
    let Some(tok) = c.split(';').find_map(|p| p.trim().strip_prefix("hc_session=")) else { return false };
    let Some((exp, sig)) = tok.split_once('.') else { return false };
    let Ok(e) = exp.parse::<i64>() else { return false };
    e > now() && bool::from(sign(st, e).as_bytes().ct_eq(sig.as_bytes()))
}
async fn auth(State(st): State<AppState>, req: Request, next: Next) -> Response {
    if session_ok(&st, req.headers()) {
        next.run(req).await
    } else {
        ApiErr(StatusCode::UNAUTHORIZED, "Not signed in".into()).into_response()
    }
}

// ---------- handlers ----------
async fn index() -> Html<&'static str> { Html(include_str!("../static/index.html")) }

/// Unauthenticated: the root certificate is public by nature, so devices can fetch it to trust it.
async fn ca_download(State(st): State<AppState>) -> Response {
    let pem = if st.public_root { st.lock().root.as_ref().map(|r| r.cert.clone()) } else { None };
    match pem {
        Some(p) => (
            [
                (header::CONTENT_TYPE, "application/x-x509-ca-cert".to_string()),
                (header::CONTENT_DISPOSITION, "attachment; filename=\"root-ca.crt\"".to_string()),
            ],
            p,
        )
            .into_response(),
        None => ApiErr(StatusCode::NOT_FOUND, "Not found".into()).into_response(),
    }
}

fn xml_esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}
fn uuid_from(seed: &str) -> String {
    let h = <Sha256 as sha2::Digest>::digest(seed.as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&h[..16]);
    b[6] = (b[6] & 0x0f) | 0x50;
    b[8] = (b[8] & 0x3f) | 0x80;
    let x = hex(&b).to_uppercase();
    format!("{}-{}-{}-{}-{}", &x[0..8], &x[8..12], &x[12..16], &x[16..20], &x[20..32])
}
/// Apple configuration profile that installs the root CA (works on iOS, iPadOS and macOS).
fn mobileconfig(root: &Cert) -> String {
    let b64: String = root.cert.lines().filter(|l| !l.starts_with("-----")).map(|l| l.trim()).collect();
    let id = hex(&<Sha256 as sha2::Digest>::digest(root.cert.as_bytes()))[..8].to_string();
    let (u1, u2) = (uuid_from(&format!("cert:{}", root.cert)), uuid_from(&format!("profile:{}", root.cert)));
    let name = xml_esc(&root.name);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadCertificateFileName</key><string>root-ca.crt</string>
      <key>PayloadContent</key><data>{b64}</data>
      <key>PayloadDescription</key><string>Adds the {name} root certificate to your trusted certificates.</string>
      <key>PayloadDisplayName</key><string>{name}</string>
      <key>PayloadIdentifier</key><string>com.homelab-cert.root.{id}.cert</string>
      <key>PayloadType</key><string>com.apple.security.root</string>
      <key>PayloadUUID</key><string>{u1}</string>
      <key>PayloadVersion</key><integer>1</integer>
    </dict>
  </array>
  <key>PayloadDescription</key><string>Installs the {name} root certificate.</string>
  <key>PayloadDisplayName</key><string>{name}</string>
  <key>PayloadIdentifier</key><string>com.homelab-cert.root.{id}</string>
  <key>PayloadOrganization</key><string>homelab-cert</string>
  <key>PayloadType</key><string>Configuration</string>
  <key>PayloadUUID</key><string>{u2}</string>
  <key>PayloadVersion</key><integer>1</integer>
</dict>
</plist>
"#
    )
}
fn profile_response(root: Option<Cert>) -> Response {
    match root {
        Some(r) => (
            [
                (header::CONTENT_TYPE, "application/x-apple-aspen-config".to_string()),
                (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{}.mobileconfig\"", safe(&r.name))),
            ],
            mobileconfig(&r),
        )
            .into_response(),
        None => ApiErr(StatusCode::NOT_FOUND, "Not found".into()).into_response(),
    }
}
/// Unauthenticated, like /ca.crt, so a phone can fetch it directly.
async fn ca_profile(State(st): State<AppState>) -> Response {
    let root = if st.public_root { st.lock().root.clone() } else { None };
    profile_response(root)
}
async fn root_profile(State(st): State<AppState>) -> Response {
    let root = st.lock().root.clone();
    profile_response(root)
}

async fn login(State(st): State<AppState>, Json(b): Json<Value>) -> Response {
    let (u, p) = (sv(&b, "username", ""), sv(&b, "password", ""));
    let ok = bool::from(u.as_bytes().ct_eq(st.user.as_bytes()) & p.as_bytes().ct_eq(st.pass.as_bytes()));
    if !ok {
        tokio::time::sleep(Duration::from_secs(1)).await;
        return ApiErr(StatusCode::UNAUTHORIZED, "Wrong username or password".into()).into_response();
    }
    let exp = now() + 7 * 86400;
    let cookie = format!("hc_session={exp}.{}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}", sign(&st, exp), 7 * 86400);
    ([(header::SET_COOKIE, cookie)], Json(json!({"ok": true}))).into_response()
}
async fn logout() -> Response {
    ([(header::SET_COOKIE, "hc_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0".to_string())], Json(json!({"ok": true}))).into_response()
}

async fn state(State(st): State<AppState>) -> Json<Value> {
    let d = st.lock();
    let mut certs: Vec<&Cert> = d.certs.iter().collect();
    certs.sort_by_key(|c| c.not_after);
    Json(json!({
        "user": st.user,
        "version": VERSION,
        "public_root": st.public_root,
        "status": d.status,
        "alert_after": ALERT_AFTER,
        "root": d.root.as_ref().map(view),
        "settings": d.settings,
        "certs": certs.into_iter().map(view).collect::<Vec<_>>(),
    }))
}

async fn root_create(State(st): State<AppState>, Json(b): Json<Value>) -> Res {
    let name = sv(&b, "name", "Homelab Root CA");
    let kt = sv(&b, "key_type", "ec");
    let years = nv(&b, "years", 10)?;
    let confirm = b.get("confirm").and_then(|v| v.as_bool()).unwrap_or(false);
    if st.lock().root.is_some() && !confirm { return Err("Confirm to replace the existing root".into()); }
    tokio::task::spawn_blocking(move || replace_root(&st, &name, years, &kt)).await.map_err(es)??;
    Ok(Json(json!({"ok": true})))
}

async fn cert_create(State(st): State<AppState>, Json(b): Json<Value>) -> Res {
    let (name, sans, kt) = (sv(&b, "name", ""), sv(&b, "sans", ""), sv(&b, "key_type", "ec"));
    let days = nv(&b, "days", 365)?;
    let id = tokio::task::spawn_blocking(move || issue(&st, &name, &sans, days, &kt, None)).await.map_err(es)??;
    Ok(Json(json!({"id": id})))
}

async fn cert_renew(State(st): State<AppState>, Path(id): Path<u64>) -> Res {
    let c = st.lock().certs.iter().find(|c| c.id == id).cloned();
    let Some(c) = c else { return Err(ApiErr(StatusCode::NOT_FOUND, "Not found".into())) };
    tokio::task::spawn_blocking(move || issue(&st, &c.name, &c.sans, c.days, &c.kt, Some(id))).await.map_err(es)??;
    Ok(Json(json!({"ok": true})))
}

async fn cert_delete(State(st): State<AppState>, Path(id): Path<u64>) -> Res {
    let mut d = st.lock();
    d.certs.retain(|c| c.id != id);
    d.sent.retain(|(i, _)| *i != id);
    st.save(&d)?;
    Ok(Json(json!({"ok": true})))
}

fn safe(n: &str) -> String {
    n.replace('*', "wildcard")
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' })
        .collect()
}

async fn download(State(st): State<AppState>, Path((id, what)): Path<(u64, String)>) -> Response {
    let (c, root) = {
        let d = st.lock();
        (d.root.iter().chain(d.certs.iter()).find(|c| c.id == id).cloned(), d.root.clone())
    };
    let nf = || ApiErr(StatusCode::NOT_FOUND, "Not found".into()).into_response();
    let Some(c) = c else { return nf() };
    let chain = if c.kind == "leaf" {
        format!("{}{}", c.cert, root.as_ref().map(|r| r.cert.as_str()).unwrap_or(""))
    } else {
        c.cert.clone()
    };
    let base = safe(&c.name);
    let pem = "application/x-pem-file";
    let (data, fname, mime): (Vec<u8>, String, &str) = match what.as_str() {
        "cert" => (c.cert.clone().into_bytes(), format!("{base}.crt"), pem),
        "key" => (c.key.clone().into_bytes(), format!("{base}.key"), pem),
        "fullchain" => (chain.into_bytes(), format!("{base}-fullchain.crt"), pem),
        "bundle" => {
            let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
            let o = zip::write::FileOptions::default().compression_method(zip::CompressionMethod::Stored);
            let mut files = vec![
                (format!("{base}.crt"), c.cert.clone()),
                (format!("{base}.key"), c.key.clone()),
                (format!("{base}-fullchain.crt"), chain.clone()),
            ];
            if let Some(r) = &root { files.push(("root-ca.crt".to_string(), r.cert.clone())); }
            for (n, t) in files {
                if z.start_file(n, o).is_err() || z.write_all(t.as_bytes()).is_err() {
                    return ApiErr(StatusCode::INTERNAL_SERVER_ERROR, "Could not build zip".into()).into_response();
                }
            }
            let bytes = z.finish().map(|c| c.into_inner()).unwrap_or_default();
            (bytes, format!("{base}.zip"), "application/zip")
        }
        _ => return nf(),
    };
    (
        [
            (header::CONTENT_TYPE, mime.to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{fname}\"")),
        ],
        data,
    )
        .into_response()
}

async fn settings_save(State(st): State<AppState>, Json(b): Json<Value>) -> Res {
    let url = sv(&b, "webhook_url", "").trim().to_string();
    if !url.is_empty() && !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err("Webhook URL must start with http:// or https://".into());
    }
    let mut ths: Vec<i64> = Vec::new();
    for t in b.get("thresholds").and_then(|v| v.as_array()).cloned().unwrap_or_default() {
        let n = t.as_i64().or_else(|| t.as_str().and_then(|s| s.trim().parse().ok())).ok_or("Thresholds must be numbers of days")?;
        ths.push(n);
    }
    ths.sort_unstable_by(|a, b| b.cmp(a));
    ths.dedup();
    if ths.len() > 12 || ths.iter().any(|t| !(1..=3650).contains(t)) {
        return Err("Use up to 12 thresholds between 1 and 3650 days".into());
    }
    let iv = nv(&b, "check_interval_minutes", 60)?;
    if !(1..=1440).contains(&iv) { return Err("Check interval must be 1-1440 minutes".into()); }
    let s = Settings {
        check_interval_minutes: iv as u64,
        webhook_url: url,
        chat_id: sv(&b, "chat_id", "").trim().to_string(),
        thresholds: ths,
        enabled: b.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true),
    };
    let mut d = st.lock();
    d.settings = s.clone();
    st.save(&d)?;
    Ok(Json(json!(s)))
}

async fn check_now(State(st): State<AppState>) -> Res {
    let n = tokio::task::spawn_blocking(move || check(&st)).await.map_err(es)??;
    match n {
        Some(n) => Ok(Json(json!({"notified": n}))),
        None => Err("Turn notifications on and add a webhook URL first".into()),
    }
}

async fn settings_test(State(st): State<AppState>) -> Res {
    let s = st.lock().settings.clone();
    let r = tokio::task::spawn_blocking(move || notify("homelab-cert: test notification. Your webhook works.", &s)).await.map_err(es)?;
    {
        let mut d = st.lock();
        match &r {
            Ok(_) => { d.status.last_error = None; d.status.last_error_at = None; }
            Err(e) => { d.status.last_error = Some(format!("Test message failed: {e}")); d.status.last_error_at = Some(now()); }
        }
        let _ = st.save(&d);
    }
    r?;
    Ok(Json(json!({"ok": true})))
}

// ---------- main ----------
async fn shutdown() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("SIGTERM handler");
    tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
}

#[tokio::main]
async fn main() {
    let dir = PathBuf::from(std::env::var("DATA_DIR").unwrap_or_else(|_| "/data".into()));
    fs::create_dir_all(&dir).expect("cannot create data dir");
    let user = std::env::var("HOMELAB_CERT_USER").unwrap_or_else(|_| "admin".into());
    let pass = std::env::var("HOMELAB_CERT_PASSWORD").unwrap_or_else(|_| "changeme".into());
    if pass == "changeme" {
        eprintln!("WARNING: using default password 'changeme' - set HOMELAB_CERT_PASSWORD");
    }
    let sp = dir.join("secret.key");
    let secret = match fs::read_to_string(&sp) {
        Ok(s) if !s.trim().is_empty() => s.trim().as_bytes().to_vec(),
        _ => {
            let s = hex(&rand::random::<[u8; 32]>());
            write_private(&sp, s.as_bytes()).expect("cannot write secret.key");
            s.into_bytes()
        }
    };
    let path = dir.join("homelab-cert.json");
    let data: Data = match fs::read_to_string(&path) {
        Ok(s) => serde_json::from_str(&s).expect("homelab-cert.json is corrupt; fix or remove it"),
        Err(_) => Data::default(),
    };
    let public_root = !matches!(
        std::env::var("HOMELAB_CERT_PUBLIC_ROOT").map(|v| v.to_lowercase()).as_deref(),
        Ok("false") | Ok("0") | Ok("no")
    );
    let st = AppState(Arc::new(Inner { d: Mutex::new(data), path, user, pass, secret, public_root }));

    let st2 = st.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(10)).await;
        loop {
            let due = {
                let d = st2.lock();
                let iv = d.settings.check_interval_minutes.max(1) as i64 * 60;
                let due = match d.status.next_retry_at {
                    Some(t) if d.status.consecutive_failures > 0 => now() >= t,
                    _ => d.status.last_check.map_or(true, |t| now() - t >= iv),
                };
                due
            };
            if due {
                let s = st2.clone();
                match tokio::task::spawn_blocking(move || check(&s)).await {
                    Ok(Err(e)) => eprintln!("expiry check failed: {e}"),
                    Err(e) => eprintln!("expiry check crashed: {e}"),
                    _ => {}
                }
            }
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    });

    let api = Router::new()
        .route("/api/state", get(state))
        .route("/api/root", post(root_create))
        .route("/api/root/profile", get(root_profile))
        .route("/api/certs", post(cert_create))
        .route("/api/certs/:id", delete(cert_delete))
        .route("/api/certs/:id/renew", post(cert_renew))
        .route("/api/certs/:id/download/:what", get(download))
        .route("/api/settings", put(settings_save))
        .route("/api/settings/test", post(settings_test))
        .route("/api/check", post(check_now))
        .layer(from_fn_with_state(st.clone(), auth));
    let app = Router::new()
        .route("/", get(index))
        .route("/ca.crt", get(ca_download))
        .route("/ca.mobileconfig", get(ca_profile))
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .merge(api)
        .with_state(st);

    let port = std::env::var("PORT").unwrap_or_else(|_| "8080".into());
    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{port}")).await.expect("cannot bind port");
    println!("homelab-cert {VERSION} listening on :{port}");
    axum::serve(listener, app).with_graceful_shutdown(shutdown()).await.expect("server error");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read as _;

    fn test_state(tag: &str) -> AppState {
        let dir = std::env::temp_dir().join(format!("hc-test-{}-{}", std::process::id(), tag));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        AppState(Arc::new(Inner {
            d: Mutex::new(Data::default()),
            path: dir.join("homelab-cert.json"),
            user: "u".into(),
            pass: "p".into(),
            secret: b"0123456789abcdef0123456789abcdef".to_vec(),
            public_root: true,
        }))
    }
    fn cert_of(st: &AppState, name: &str) -> Cert {
        st.lock().certs.iter().find(|c| c.name == name).cloned().expect("certificate exists")
    }

    /// Tiny HTTP server: answers every request with `status`, forwards the raw request to the receiver.
    fn mock_webhook(status: u16) -> (String, std::sync::mpsc::Receiver<String>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/hook", listener.local_addr().unwrap());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { break };
                let mut data: Vec<u8> = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    let n = s.read(&mut buf).unwrap_or(0);
                    if n == 0 { break; }
                    data.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&data).to_string();
                    if let Some(i) = text.find("\r\n\r\n") {
                        let len = text[..i].to_lowercase().lines()
                            .find_map(|l| l.strip_prefix("content-length:").map(|v| v.trim().to_string()))
                            .and_then(|v| v.parse::<usize>().ok()).unwrap_or(0);
                        if data.len() >= i + 4 + len { break; }
                    }
                }
                let _ = tx.send(String::from_utf8_lossy(&data).to_string());
                let resp = format!("HTTP/1.1 {status} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                let _ = s.write_all(resp.as_bytes());
            }
        });
        (url, rx)
    }

    #[test]
    fn sans_always_include_the_name_and_dedupe() {
        assert_eq!(split_sans("a.lan", "b.lan, 10.0.0.1 b.lan"), vec!["a.lan", "b.lan", "10.0.0.1"]);
        assert_eq!(split_sans("a.lan", "a.lan"), vec!["a.lan"]);
        assert_eq!(split_sans("a.lan", ""), vec!["a.lan"]);
    }

    #[test]
    fn only_transient_errors_are_retried() {
        assert!(retryable("Webhook failed: could not connect"));
        assert!(retryable("Webhook failed: HTTP 503"));
        assert!(retryable("Webhook failed: HTTP 429"));
        assert!(!retryable("Webhook failed: HTTP 400"));
        assert!(!retryable("Webhook failed: HTTP 404"));
        assert!(!retryable("Telegram needs a chat ID"));
    }

    #[test]
    fn filenames_are_safe() {
        assert_eq!(safe("*.nas home/x"), "wildcard.nas_home_x");
        assert_eq!(safe("a\"b"), "a_b");
    }

    #[test]
    fn numbers_parse_from_json_numbers_and_strings() {
        let v = json!({"a": 5, "b": " 7 ", "c": "x"});
        assert_eq!(nv(&v, "a", 1), Ok(5));
        assert_eq!(nv(&v, "b", 1), Ok(7));
        assert_eq!(nv(&v, "missing", 9), Ok(9));
        assert!(nv(&v, "c", 1).is_err());
    }

    #[test]
    fn uuid_is_stable_and_well_formed_and_xml_is_escaped() {
        let a = uuid_from("x");
        assert_eq!(a, uuid_from("x"));
        assert_ne!(a, uuid_from("y"));
        assert_eq!(a.len(), 36);
        assert_eq!(a.matches('-').count(), 4);
        assert_eq!(xml_esc("A & <B> \"c\""), "A &amp; &lt;B&gt; &quot;c&quot;");
    }

    #[test]
    fn sessions_verify_and_reject_tampering_and_expiry() {
        let st = test_state("sess");
        let exp = now() + 100;
        let mut good = HeaderMap::new();
        good.insert(header::COOKIE, format!("a=b; hc_session={exp}.{}", sign(&st, exp)).parse().unwrap());
        assert!(session_ok(&st, &good));
        let mut tampered = HeaderMap::new();
        tampered.insert(header::COOKIE, format!("hc_session={exp}.deadbeef").parse().unwrap());
        assert!(!session_ok(&st, &tampered));
        let old = now() - 10;
        let mut expired = HeaderMap::new();
        expired.insert(header::COOKIE, format!("hc_session={old}.{}", sign(&st, old)).parse().unwrap());
        assert!(!session_ok(&st, &expired));
        assert!(!session_ok(&st, &HeaderMap::new()));
    }

    #[test]
    fn notify_validates_before_sending() {
        let mut s = Settings::default();
        assert_eq!(notify("x", &s), Err("Add a webhook URL first".to_string()));
        s.webhook_url = "https://api.telegram.org/bot1:abc".into();
        assert_eq!(notify("x", &s), Err("Telegram needs a chat ID".to_string()));
    }

    #[test]
    fn issue_rejects_bad_input() {
        let st = test_state("validate");
        assert!(issue(&st, "a.lan", "", 30, "ec", None).is_err(), "no root yet");
        assert!(replace_root(&st, "", 1, "ec").is_err());
        assert!(replace_root(&st, "R", 0, "ec").is_err());
        assert!(replace_root(&st, "R", 1, "dsa").is_err());
        replace_root(&st, "R", 1, "ec").unwrap();
        assert!(issue(&st, "", "", 30, "ec", None).is_err());
        assert!(issue(&st, &"x".repeat(65), "", 30, "ec", None).is_err());
        assert!(issue(&st, "a.lan", "", 0, "ec", None).is_err());
        assert!(issue(&st, "a.lan", "", 30, "dsa", None).is_err());
        assert!(issue(&st, "a.lan", "", 30, "ec", None).is_ok());
    }

    #[test]
    fn leaf_validity_is_capped_at_the_root_and_both_key_types_work() {
        let st = test_state("cap");
        replace_root(&st, "R", 1, "ec").unwrap();
        issue(&st, "long.lan", "", 3650, "ec", None).unwrap();
        issue(&st, "rsa.lan", "nas", 30, "rsa", None).unwrap();
        let root = st.lock().root.clone().unwrap();
        assert_eq!(cert_of(&st, "long.lan").not_after, root.not_after);
        let r = cert_of(&st, "rsa.lan");
        assert_eq!(r.kt, "rsa");
        assert_eq!(r.sans, "rsa.lan,nas");
    }

    #[test]
    fn renew_replaces_cert_and_key_but_keeps_identity() {
        let st = test_state("renew");
        replace_root(&st, "R", 1, "ec").unwrap();
        let id = issue(&st, "nas.lan", "nas 10.0.0.2", 90, "ec", None).unwrap();
        let before = cert_of(&st, "nas.lan");
        st.lock().sent.push((id, 7));
        issue(&st, &before.name, &before.sans, before.days, &before.kt, Some(id)).unwrap();
        let after = cert_of(&st, "nas.lan");
        assert_eq!(st.lock().certs.len(), 1);
        assert_eq!(after.id, id);
        assert_eq!(after.sans, before.sans);
        assert_ne!(after.cert, before.cert);
        assert_ne!(after.key, before.key);
        assert!(st.lock().sent.is_empty(), "alert history is reset on renew");
    }

    #[test]
    fn regenerating_the_root_resigns_every_certificate() {
        let st = test_state("regen");
        replace_root(&st, "Old", 1, "ec").unwrap();
        let id = issue(&st, "nas.lan", "", 90, "ec", None).unwrap();
        let old_root = st.lock().root.clone().unwrap();
        let old_leaf = cert_of(&st, "nas.lan");
        replace_root(&st, "New", 2, "ec").unwrap();
        let new_root = st.lock().root.clone().unwrap();
        let new_leaf = cert_of(&st, "nas.lan");
        assert_ne!(old_root.cert, new_root.cert);
        assert_eq!(new_root.name, "New");
        assert_eq!(new_leaf.id, id);
        assert_ne!(old_leaf.cert, new_leaf.cert);
        assert_eq!(st.lock().certs.len(), 1);
    }

    #[test]
    fn state_survives_a_reload_from_disk() {
        let st = test_state("persist");
        replace_root(&st, "R", 1, "ec").unwrap();
        issue(&st, "nas.lan", "", 30, "ec", None).unwrap();
        let loaded: Data = serde_json::from_str(&fs::read_to_string(&st.path).unwrap()).unwrap();
        assert_eq!(loaded.certs.len(), 1);
        assert!(loaded.root.is_some());
    }

    #[test]
    fn ios_profile_wraps_the_root_and_escapes_names() {
        let st = test_state("profile");
        replace_root(&st, "A & B", 1, "ec").unwrap();
        let root = st.lock().root.clone().unwrap();
        let p = mobileconfig(&root);
        assert!(p.contains("com.apple.security.root"));
        assert!(p.contains("A &amp; B"));
        assert!(!p.contains("A & B"));
        let b64: String = root.cert.lines().filter(|l| !l.starts_with("-----")).collect();
        assert!(p.contains(&b64));
    }

    #[test]
    fn nothing_is_sent_when_nothing_is_due() {
        let st = test_state("notdue");
        replace_root(&st, "R", 10, "ec").unwrap();
        issue(&st, "far.lan", "", 365, "ec", None).unwrap();
        let (url, rx) = mock_webhook(200);
        st.lock().settings.webhook_url = url;
        let s = st.lock().settings.clone();
        assert_eq!(run_check(&st, &s).ok(), Some(0));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn alert_is_sent_once_per_threshold() {
        let st = test_state("due");
        replace_root(&st, "R", 10, "ec").unwrap();
        issue(&st, "soon.lan", "", 5, "ec", None).unwrap();
        let (url, rx) = mock_webhook(200);
        {
            let mut d = st.lock();
            d.settings.webhook_url = url;
            d.settings.thresholds = vec![30, 14, 7, 1];
        }
        let s = st.lock().settings.clone();
        assert_eq!(run_check(&st, &s).ok(), Some(1));
        let body = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(body.contains("soon.lan"));
        assert_eq!(run_check(&st, &s).ok(), Some(0), "already notified");
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn failed_send_is_not_marked_as_sent() {
        let st = test_state("fail");
        replace_root(&st, "R", 10, "ec").unwrap();
        issue(&st, "soon.lan", "", 5, "ec", None).unwrap();
        let (url, _rx) = mock_webhook(400); // 4xx is not retried, so this stays fast
        st.lock().settings.webhook_url = url;
        let s = st.lock().settings.clone();
        assert!(matches!(run_check(&st, &s), Err(Fail::Send(_))));
        assert!(st.lock().sent.is_empty());
    }
}
