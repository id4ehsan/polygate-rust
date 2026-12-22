//! Browser identity draw for supervised signup windows
//! (original `backend/browser-identity.ts`, itself ported from the
//! Z.ai generator's `resources/generator/fingerprint.py`): a recent
//! Chrome-major UA, plausible viewport/cores/memory, locale and
//! timezone matched to the exit IP's country/zone, and per-identity
//! canvas/WebGL/audio noise seeds. Noise is deterministic per
//! identity: hashes differ between accounts but stay stable within
//! one session, because instability itself is a detection signal.
//!
//! Geo lookup rides the caller's exit client (the reserved signup
//! route) so the lookup itself never leaks the real IP for an HTTP
//! exit; SOCKS exits skip the live lookup (the original passed a
//! `proxy` fetch option Bun honours for http proxies only) and fall
//! back to a direct lookup of a public proxy-host IP literal.

use crate::providers::RouteClient;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

pub const CHROME_MAJORS: [u32; 13] = [
    131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143,
];

pub const VIEWPORTS: [(u32, u32); 7] = [
    (1280, 720),
    (1366, 768),
    (1440, 900),
    (1536, 864),
    (1600, 900),
    (1707, 1067),
    (1920, 1080),
];

/// country -> (locale, timezones). Order matches the original table.
pub const LOCALE_TZ: &[(&str, &str, &[&str])] = &[
    (
        "US",
        "en-US",
        &[
            "America/New_York",
            "America/Chicago",
            "America/Los_Angeles",
            "America/Denver",
        ],
    ),
    (
        "CA",
        "en-CA",
        &["America/Toronto", "America/Vancouver", "America/Edmonton"],
    ),
    ("GB", "en-GB", &["Europe/London"]),
    ("DE", "de-DE", &["Europe/Berlin"]),
    ("FR", "fr-FR", &["Europe/Paris"]),
    ("NL", "nl-NL", &["Europe/Amsterdam"]),
    ("ES", "es-ES", &["Europe/Madrid"]),
    ("IT", "it-IT", &["Europe/Rome"]),
    ("PL", "pl-PL", &["Europe/Warsaw"]),
    ("SE", "sv-SE", &["Europe/Stockholm"]),
    ("RU", "ru-RU", &["Europe/Moscow"]),
    ("UA", "uk-UA", &["Europe/Kyiv"]),
    ("TR", "tr-TR", &["Europe/Istanbul"]),
    ("BR", "pt-BR", &["America/Sao_Paulo"]),
    ("AR", "es-AR", &["America/Argentina/Buenos_Aires"]),
    ("CL", "es-CL", &["America/Santiago"]),
    ("MX", "es-MX", &["America/Mexico_City"]),
    ("IN", "en-IN", &["Asia/Kolkata"]),
    ("VN", "vi-VN", &["Asia/Ho_Chi_Minh"]),
    ("TH", "th-TH", &["Asia/Bangkok"]),
    ("ID", "id-ID", &["Asia/Jakarta"]),
    ("PH", "en-PH", &["Asia/Manila"]),
    ("MY", "en-MY", &["Asia/Kuala_Lumpur"]),
    ("SG", "en-SG", &["Asia/Singapore"]),
    ("JP", "ja-JP", &["Asia/Tokyo"]),
    ("KR", "ko-KR", &["Asia/Seoul"]),
    ("CN", "zh-CN", &["Asia/Shanghai"]),
    ("HK", "zh-HK", &["Asia/Hong_Kong"]),
    ("TW", "zh-TW", &["Asia/Taipei"]),
    ("AU", "en-AU", &["Australia/Sydney", "Australia/Melbourne"]),
    ("NZ", "en-NZ", &["Pacific/Auckland"]),
    ("ZA", "en-ZA", &["Africa/Johannesburg"]),
    ("AE", "en-AE", &["Asia/Dubai"]),
    ("SA", "en-SA", &["Asia/Riyadh"]),
    ("IL", "he-IL", &["Asia/Jerusalem"]),
    ("EG", "en-EG", &["Africa/Cairo"]),
    ("NG", "en-NG", &["Africa/Lagos"]),
    ("KE", "en-KE", &["Africa/Nairobi"]),
    ("BD", "en-BD", &["Asia/Dhaka"]),
    ("PK", "en-PK", &["Asia/Karachi"]),
];

pub const DEFAULT_LOCALE_TZ: (&str, &[&str]) = (
    "en-US",
    &["America/New_York", "America/Chicago", "America/Los_Angeles"],
);

pub const BROWSER_ARGS: &[&str] = &[
    "--disable-blink-features=AutomationControlled",
    "--disable-features=IsolateOrigins,site-per-process,BlockInsecurePrivateNetworkRequests,ImprovedCookieControls,SameSiteByDefaultCookies,CookieDeprecationFacilitatedTesting,PrivacySandboxAdsAPIsOverride,Fledge,Topics,AttributionReportingCrossAppWeb,AudioServiceOutOfProcess,ChromeWhatsNewUI,HttpsUpgrades,PasswordImport,PrivacySandboxSettings3,Quic,SafeBrowsing,Translate",
    "--disable-site-isolation-trials",
    "--disable-background-networking",
    "--disable-background-timer-throttling",
    "--disable-backgrounding-occluded-windows",
    "--disable-breakpad",
    "--disable-client-side-phishing-detection",
    "--disable-component-extensions-with-background-pages",
    "--disable-component-update",
    "--disable-default-apps",
    "--disable-dev-shm-usage",
    "--disable-domain-reliability",
    "--disable-extensions",
    "--disable-gpu",
    "--disable-hang-monitor",
    "--disable-ipc-flooding-protection",
    "--disable-notifications",
    "--disable-popup-blocking",
    "--disable-prompt-on-repost",
    "--disable-renderer-backgrounding",
    "--disable-setuid-sandbox",
    "--disable-sync",
    "--force-color-profile=srgb",
    "--hide-scrollbars",
    "--metrics-recording-only",
    "--no-first-run",
    "--no-sandbox",
    "--password-store=basic",
    "--use-mock-keychain",
];

pub fn browser_args(headless: bool) -> Vec<String> {
    BROWSER_ARGS
        .iter()
        .filter(|a| headless || (**a != "--hide-scrollbars" && **a != "--disable-gpu"))
        .map(|a| a.to_string())
        .collect()
}

#[derive(Debug, Clone, PartialEq)]
pub struct BrowserIdentity {
    pub country: String,
    pub user_agent: String,
    pub viewport: (u32, u32),
    pub locale: String,
    pub timezone_id: String,
    pub hardware_concurrency: u32,
    pub device_memory: u32,
    pub chrome_major: u32,
    pub canvas_seed: u32,
    pub webgl_seed: u32,
    pub audio_seed: u32,
}

/// mulberry32 PRNG, bit-exact with the JS original (i32 wrapping).
pub struct Mulberry32 {
    a: i32,
}
impl Mulberry32 {
    pub fn new(seed: u32) -> Self {
        Mulberry32 { a: seed as i32 }
    }
    pub fn next_f64(&mut self) -> f64 {
        self.a = self.a.wrapping_add(0x6D2B_79F5);
        let mut t = (self.a ^ ((self.a as u32 >> 15) as i32)).wrapping_mul(1 | self.a);
        t = t.wrapping_add((t ^ ((t as u32 >> 7) as i32)).wrapping_mul(61 | t)) ^ t;
        ((t ^ ((t as u32 >> 14) as i32)) as u32) as f64 / 4294967296.0
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[(self.next_f64() * items.len() as f64) as usize % items.len()]
    }
    fn int(&mut self, lo: u32, hi: u32) -> u32 {
        lo + (self.next_f64() * (hi - lo + 1) as f64) as u32
    }
}

pub fn random_user_agent(rng: &mut Mulberry32) -> String {
    let major = *rng.pick(&CHROME_MAJORS);
    let build = rng.int(6300, 6999);
    let patch = rng.int(20, 210);
    format!(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.{build}.{patch} Safari/537.36"
    )
}

pub fn proxy_host(proxy_url: Option<&str>) -> String {
    proxy_url
        .and_then(|u| reqwest::Url::parse(u).ok())
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_default()
}

pub fn is_socks_proxy(proxy_url: Option<&str>) -> bool {
    let raw = proxy_url.unwrap_or("").to_ascii_lowercase();
    [
        "socks4://",
        "socks5://",
        "socks://",
        "socks4a://",
        "socks5h://",
    ]
    .iter()
    .any(|p| raw.starts_with(p))
}

pub fn public_ip_literal(host: &str) -> bool {
    let value = host.trim().trim_start_matches('[').trim_end_matches(']');
    let Ok(ip) = value.parse::<std::net::IpAddr>() else {
        return false;
    };
    match ip {
        std::net::IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            if a == 0 || a == 10 || a == 127 || a >= 224 {
                return false;
            }
            if a == 100 && (64..=127).contains(&b) {
                return false;
            }
            if a == 169 && b == 254 {
                return false;
            }
            if a == 172 && (16..=31).contains(&b) {
                return false;
            }
            if a == 192 && (b == 168 || b == 0) {
                return false;
            }
            if a == 198 && (b == 18 || b == 19 || b == 51) {
                return false;
            }
            if a == 203 && b == 0 {
                return false;
            }
            true
        }
        std::net::IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6.is_loopback() {
                return false;
            }
            let seg = v6.segments();
            // fc00::/7 unique-local, fe80::/10 link-local.
            if seg[0] & 0xfe00 == 0xfc00 || seg[0] & 0xffc0 == 0xfe80 {
                return false;
            }
            if seg[0] == 0x2001 && seg[1] == 0x0db8 {
                return false;
            }
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return public_ip_literal(&mapped.to_string());
            }
            true
        }
    }
}

fn geo_cache() -> &'static Mutex<HashMap<String, (String, String)>> {
    static CACHE: OnceLock<Mutex<HashMap<String, (String, String)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}
pub fn clear_geo_cache() {
    geo_cache().lock().unwrap().clear();
}

/// One geo JSON read through `client` (the exit client for the live
/// lookup, a direct client for the proxy-host fallback). `None` on
/// any failure, exactly like the original.
async fn geo_json(client: &RouteClient, url: &str) -> Option<serde_json::Value> {
    let resp = client
        .get(url.to_string())
        .header("user-agent", "Mozilla/5.0")
        .timeout(Duration::from_millis(6000))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    resp.json().await.ok()
}

fn geo_fields(data: &Option<serde_json::Value>) -> (String, String) {
    let country = data
        .as_ref()
        .and_then(|d| d.get("countryCode"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_ascii_uppercase();
    let timezone = data
        .as_ref()
        .and_then(|d| d.get("timezone"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_string();
    let country = if country.len() == 2 && country.bytes().all(|b| b.is_ascii_uppercase()) {
        country
    } else {
        String::new()
    };
    (country, timezone)
}

/// Exit-IP geo: live lookup through the exit (HTTP proxies/direct),
/// else a direct lookup of the public proxy-host literal. Cached
/// per exit+fallback; failures are not cached.
pub async fn exit_ip_geo(
    exit_client: &RouteClient,
    proxy_url: Option<&str>,
    fallback_host: Option<&str>,
) -> (String, String) {
    let key = format!(
        "{}|{}",
        proxy_url.unwrap_or("__direct__"),
        fallback_host.unwrap_or("")
    );
    if let Some(hit) = geo_cache().lock().unwrap().get(&key) {
        return hit.clone();
    }
    let (mut country, mut timezone) = (String::new(), String::new());
    if !is_socks_proxy(proxy_url) {
        let data = geo_json(
            exit_client,
            "http://ip-api.com/json/?fields=countryCode,timezone",
        )
        .await;
        (country, timezone) = geo_fields(&data);
    }
    let has_proxy = proxy_url
        .map(|p| !p.is_empty() && p != "0")
        .unwrap_or(false);
    if country.is_empty() && (has_proxy || fallback_host.is_some()) {
        let direct_host = proxy_host(proxy_url);
        let fb = fallback_host.unwrap_or("");
        let fb_host = {
            let h = proxy_host(Some(fb));
            if h.is_empty() {
                fb.to_string()
            } else {
                h
            }
        };
        let host = if public_ip_literal(&direct_host) {
            direct_host
        } else if public_ip_literal(&fb_host) {
            fb_host
        } else {
            String::new()
        };
        if !host.is_empty() {
            let direct = RouteClient::direct();
            let data = geo_json(
                &direct,
                &format!(
                    "http://ip-api.com/json/{}?fields=countryCode,timezone",
                    percent_encode(&host)
                ),
            )
            .await;
            (country, timezone) = geo_fields(&data);
        }
    }
    let result = (country, timezone);
    if !result.0.is_empty() || !result.1.is_empty() {
        let mut cache = geo_cache().lock().unwrap();
        if cache.len() >= 500 {
            if let Some(oldest) = cache.keys().next().cloned() {
                cache.remove(&oldest);
            }
        }
        cache.insert(key, result.clone());
    }
    result
}

fn percent_encode(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Draw one identity. `seed` makes the draw reproducible (tests);
/// production passes `None` (CSPRNG seed). Geo is resolved through
/// `exit_client`; pass `None` to skip geo entirely (defaults).
pub async fn make_identity(
    exit_client: Option<&RouteClient>,
    proxy_url: Option<&str>,
    fallback_host: Option<&str>,
    seed: Option<u32>,
) -> BrowserIdentity {
    let seed = seed.unwrap_or_else(|| {
        let mut buf = [0u8; 4];
        getrandom::fill(&mut buf).expect("CSPRNG failure");
        u32::from_le_bytes(buf)
    });
    let mut rng = Mulberry32::new(seed);
    let (country, timezone) = match exit_client {
        Some(client) => exit_ip_geo(client, proxy_url, fallback_host).await,
        None => (String::new(), String::new()),
    };
    identity_from_geo(&mut rng, country, timezone)
}

/// The pure draw once geo is known (split out for mock tests).
pub fn identity_from_geo(
    rng: &mut Mulberry32,
    country: String,
    timezone: String,
) -> BrowserIdentity {
    let (locale, zones) = LOCALE_TZ
        .iter()
        .find(|(cc, _, _)| *cc == country)
        .map(|(_, locale, zones)| (*locale, *zones))
        .unwrap_or(DEFAULT_LOCALE_TZ);
    let timezone_id = if timezone.is_empty() {
        rng.pick(zones).to_string()
    } else {
        timezone
    };
    let viewport = *rng.pick(&VIEWPORTS);
    let user_agent = random_user_agent(rng);
    let chrome_major = user_agent
        .split("Chrome/")
        .nth(1)
        .and_then(|rest| rest.split('.').next())
        .and_then(|n| n.parse().ok())
        .unwrap_or(0);
    BrowserIdentity {
        country,
        user_agent,
        viewport,
        locale: locale.to_string(),
        timezone_id,
        hardware_concurrency: *rng.pick(&[4, 6, 8, 8, 12, 16]),
        device_memory: *rng.pick(&[4, 8, 8, 16]),
        chrome_major,
        canvas_seed: rng.int(1, 2147483646),
        webgl_seed: rng.int(1, 2147483646),
        audio_seed: rng.int(1, 2147483646),
    }
}

pub fn identity_log_line(id: &BrowserIdentity) -> String {
    format!(
        "{} · {}x{} · {}c/{}G · cc={} · tz={} · locale={}",
        id.chrome_major,
        id.viewport.0,
        id.viewport.1,
        id.hardware_concurrency,
        id.device_memory,
        if id.country.is_empty() {
            "?"
        } else {
            &id.country
        },
        id.timezone_id,
        id.locale
    )
}

/// Anti-detection init script (webdriver/plugins/vendor/platform/
/// languages/cores/memory), verbatim from the original.
pub fn base_script(id: &BrowserIdentity) -> String {
    let nav_target = "typeof Navigator !== 'undefined' ? Navigator.prototype : navigator";
    let langs: Vec<String> = if id.locale.to_ascii_lowercase().starts_with("en") {
        vec![id.locale.clone()]
    } else {
        vec![id.locale.clone(), "en".into()]
    };
    let langs_json = serde_json::to_string(&langs).unwrap_or_else(|_| "[]".into());
    format!(
        r#"
Object.defineProperty({nav_target}, 'webdriver', {{ get: () => undefined, configurable: true }});
Object.defineProperty({nav_target}, 'vendor', {{ get: () => 'Google Inc.', configurable: true }});
Object.defineProperty({nav_target}, 'platform', {{ get: () => 'Win32', configurable: true }});
Object.defineProperty({nav_target}, 'languages', {{ get: () => {langs_json}, configurable: true }});

window.chrome = {{
    app: {{ isInstalled: false }},
    runtime: {{}}
}};

Object.defineProperty({nav_target}, 'plugins', {{
    configurable: true,
    get: () => {{
        const items = [
            {{ name: 'PDF Viewer', filename: 'internal-pdf-viewer', description: 'Portable Document Format', length: 1 }},
            {{ name: 'Chrome PDF Viewer', filename: 'internal-pdf-viewer', description: 'Portable Document Format', length: 1 }},
            {{ name: 'Chromium PDF Viewer', filename: 'internal-pdf-viewer', description: 'Portable Document Format', length: 1 }},
            {{ name: 'Microsoft Edge PDF Viewer', filename: 'internal-pdf-viewer', description: 'Portable Document Format', length: 1 }},
            {{ name: 'WebKit built-in PDF', filename: 'internal-pdf-viewer', description: 'Portable Document Format', length: 1 }}
        ];
        if (typeof PluginArray !== 'undefined') {{
            const list = Object.create(PluginArray.prototype);
            for (var i = 0; i < items.length; i++) {{
                list[i] = items[i];
                list[items[i].name] = items[i];
            }}
            Object.defineProperty(list, 'length', {{ value: items.length }});
            list.item = function (idx) {{ return items[idx] || null; }};
            list.namedItem = function (n) {{ return list[n] || null; }};
            return list;
        }}
        return items;
    }}
}});

Object.defineProperty({nav_target}, 'hardwareConcurrency', {{ get: () => {cores}, configurable: true }});
Object.defineProperty({nav_target}, 'deviceMemory', {{ get: () => {memory}, configurable: true }});
"#,
        cores = id.hardware_concurrency,
        memory = id.device_memory,
    )
}

/// Canvas/WebGL/audio noise init script, verbatim from the original
/// (seeded with this identity's three seeds).
pub fn noise_script(id: &BrowserIdentity) -> String {
    format!(
        r#"
(function (CS, WS, AS) {{
  function mulberry32(seed) {{
    return function () {{
      seed |= 0; seed = seed + 0x6D2B79F5 | 0;
      var t = Math.imul(seed ^ seed >>> 15, 1 | seed);
      t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t;
      return ((t ^ t >>> 14) >>> 0) / 4294967296;
    }};
  }}
  function makeJitter(seed) {{
    var rand = mulberry32(seed);
    return function (v) {{
      var d = Math.floor(rand() * 3) - 1;
      return Math.max(0, Math.min(255, v + d));
    }};
  }}

  var origGetImageData = CanvasRenderingContext2D.prototype.getImageData;
  CanvasRenderingContext2D.prototype.getImageData = function () {{
    var img = origGetImageData.apply(this, arguments);
    try {{
      var jitterByte = makeJitter(CS);
      var d = img.data;
      for (var i = 0; i < d.length; i += 997) {{
        d[i] = jitterByte(d[i]);
      }}
    }} catch (e) {{}}
    return img;
  }};
  function jitterCanvasCopy(src) {{
    if (!src || !src.width || !src.height) return null;
    var ctx = src.getContext('2d');
    if (!ctx) return null;
    var copy = document.createElement('canvas');
    copy.width = src.width;
    copy.height = src.height;
    var copyCtx = copy.getContext('2d');
    if (!copyCtx) return null;
    var img = origGetImageData.apply(ctx, [0, 0, src.width, src.height]);
    var jitterByte = makeJitter(CS);
    var d = img.data;
    for (var i = 0; i < d.length; i += 997) d[i] = jitterByte(d[i]);
    copyCtx.putImageData(img, 0, 0);
    return copy;
  }}
  var origToDataURL = HTMLCanvasElement.prototype.toDataURL;
  HTMLCanvasElement.prototype.toDataURL = function () {{
    try {{
      var copy = jitterCanvasCopy(this);
      if (copy) return origToDataURL.apply(copy, arguments);
    }} catch (e) {{}}
    return origToDataURL.apply(this, arguments);
  }};
  var origToBlob = HTMLCanvasElement.prototype.toBlob;
  HTMLCanvasElement.prototype.toBlob = function (cb) {{
    try {{
      var copy = jitterCanvasCopy(this);
      if (copy) return origToBlob.apply(copy, arguments);
    }} catch (e) {{}}
    return origToBlob.apply(this, arguments);
  }};

  function patchGL(proto) {{
    var origReadPixels = proto.readPixels;
    proto.readPixels = function () {{
      origReadPixels.apply(this, arguments);
      try {{
        var px = arguments[6];
        if (px && typeof px.length === 'number' && px.length > 0) {{
          var jitterByte = makeJitter(CS);
          for (var i = 0; i < px.length; i += 251) px[i] = jitterByte(px[i]);
        }}
      }} catch (e) {{}}
    }};
  }}
  try {{ patchGL(WebGLRenderingContext.prototype); }} catch (e) {{}}
  try {{ patchGL(WebGL2RenderingContext.prototype); }} catch (e) {{}}

  try {{
    var AC = window.OfflineAudioContext || window.webkitOfflineAudioContext;
    if (AC) {{
      var jitteredAudio = typeof WeakSet !== 'undefined' ? new WeakSet() : null;
      var origGetChannelData = AudioBuffer.prototype.getChannelData;
      AudioBuffer.prototype.getChannelData = function () {{
        var arr = origGetChannelData.apply(this, arguments);
        try {{
          if (jitteredAudio) {{
            if (jitteredAudio.has(arr)) return arr;
            jitteredAudio.add(arr);
          }}
          var aRand = mulberry32(AS);
          for (var i = 0; i < arr.length; i += 411) {{
            arr[i] = arr[i] + (aRand() - 0.5) * 1e-7;
          }}
        }} catch (e) {{}}
        return arr;
      }};
    }}
  }} catch (e) {{}}
}})({canvas}, {webgl}, {audio});
"#,
        canvas = id.canvas_seed,
        webgl = id.webgl_seed,
        audio = id.audio_seed,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeded_identities_reproducible_and_distinct() {
        let a = identity_from_geo(&mut Mulberry32::new(42), String::new(), String::new());
        let b = identity_from_geo(&mut Mulberry32::new(42), String::new(), String::new());
        assert_eq!(a, b);
        let c = identity_from_geo(&mut Mulberry32::new(43), String::new(), String::new());
        assert_ne!(a.canvas_seed, c.canvas_seed);
        assert!(CHROME_MAJORS.contains(&a.chrome_major));
        assert!(VIEWPORTS.contains(&a.viewport));
        assert_eq!(a.locale, "en-US");
    }

    #[test]
    fn locale_timezone_follow_country() {
        let de = identity_from_geo(&mut Mulberry32::new(7), "DE".into(), "Europe/Berlin".into());
        assert_eq!(de.locale, "de-DE");
        assert_eq!(de.timezone_id, "Europe/Berlin");
        let jp = identity_from_geo(&mut Mulberry32::new(7), "JP".into(), String::new());
        assert_eq!(jp.locale, "ja-JP");
        assert_eq!(jp.timezone_id, "Asia/Tokyo");
        assert!(base_script(&de).contains("[\"de-DE\",\"en\"]"));
        assert!(noise_script(&de).contains(&de.canvas_seed.to_string()));
    }

    #[test]
    fn proxy_classification() {
        assert!(is_socks_proxy(Some("socks5h://127.0.0.1:1080")));
        assert!(!is_socks_proxy(Some("http://127.0.0.1:8080")));
        assert_eq!(
            proxy_host(Some("http://user:pass@203.0.113.9:8080")),
            "203.0.113.9"
        );
        assert!(public_ip_literal("8.8.8.8"));
        assert!(!public_ip_literal("192.168.1.1"));
        assert!(!public_ip_literal("100.64.0.1"));
        assert!(!public_ip_literal("203.0.113.9"));
        assert!(!public_ip_literal("::1"));
        assert!(!public_ip_literal("example.com"));
        assert!(browser_args(true).iter().any(|a| a == "--hide-scrollbars"));
        assert!(!browser_args(false).iter().any(|a| a == "--hide-scrollbars"));
    }
}
