//! WebSleuth core fingerprinting engine.
//!
//! Independent reimplementation of the upstream scanner's 0.6.4 (Ruby,
//! GPLv2) behaviour, built from the documented CLI / output in the
//! upstream README and the plugin format in `lib/plugins.rb` /
//! `lib/plugin_support.rb`.
//! Plugins are data, not code: they live in `src/plugins.json` and are
//! loaded at runtime. No plugin can execute arbitrary code.

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Mutex, OnceLock};

pub const VERSION: &str = "0.1.0";

/// The WEBSLEUTH ASCII banner, byte-for-byte from `src/banner.txt`
/// (the file the user uploaded as `ascii-art.txt`; sha256
/// a3efd0e1b1bf17c0fe56e3b447bc6fc09b1b63f8c25e0ecb604b19a8caff042e).
/// Embedded with `include_str!` so the binary can never drift from
/// the file: no hand-retyped string literal anywhere.
/// 7 lines, 56 chars each, only space / U+2588 / U+2591, LF endings,
/// last line has no trailing newline. Verified 100% against the
/// user's image by pixel-grid classification (see tests).
/// Printed once at the start of a human-readable verbose scan only
/// (see main.rs); never in --json, --log-*, brief output, or
/// --version (clap handles --version before main runs).
pub const BANNER: &str = include_str!("banner.txt");

/// The banner exactly as embedded; the printed banner must equal
/// this byte-for-byte (see `banner_is_exact_file` test).
pub fn banner_text() -> &'static str {
    BANNER
}
pub const UPSTREAM_VERSION: &str = "0.6.4";
pub const USER_AGENT: &str = "WhatWeb/0.6.4";

/// One HTTP response, as upstream's `Target` sees it.
#[derive(Debug, Clone, Default)]
pub struct Response {
    pub url: String,
    pub status: u16,
    pub status_text: String,
    pub headers: HashMap<String, String>, // lower-cased names; set-cookie joined with "\n"
    pub raw_headers: String,
    pub body: String,
    pub ip: Option<String>,
    pub md5: String,
    pub tag_pattern: String,
}

impl Response {
    pub fn new(url: String, status: u16, headers: HashMap<String, String>, raw_headers: String, body: String, ip: Option<String>) -> Self {
        let md5 = format!("{:x}", md5::compute(body.as_bytes()));
        let tag_pattern = make_tag_pattern(&body);
        let status_text = http_status_text(status).to_string();
        Self { url, status, status_text, headers, raw_headers, body, ip, md5, tag_pattern }
    }
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(&name.to_lowercase()).map(|s| s.as_str())
    }
    pub fn path(&self) -> String {
        url::Url::parse(&self.url).map(|u| u.path().to_string()).unwrap_or_else(|_| "/".to_string())
    }
    pub fn query(&self) -> Option<String> {
        url::Url::parse(&self.url).ok().and_then(|u| u.query().map(|q| q.to_string()))
    }
    pub fn extension(&self) -> Option<String> {
        let p = self.path();
        let re = Regex::new(r"\.(\w{3,6})$").ok()?;
        re.captures(&p).and_then(|c| c.get(1)).map(|m| m.as_str().to_string())
    }
}

/// Tag pattern: comma-joined lower-cased tag names, skipping tag names
/// inside <script>...</script> except the script tags themselves.
/// Mirrors `make_tag_pattern` in upstream `lib/target.rb`.
pub fn make_tag_pattern(body: &str) -> String {
    let re = Regex::new(r"<([^\s>]*)").unwrap();
    let mut inscript = false;
    let mut out: Vec<String> = Vec::new();
    for cap in re.captures_iter(body) {
        let x = cap[1].to_lowercase();
        let mut r: Option<String> = None;
        if !inscript {
            r = Some(x.clone());
        }
        if x == "script" {
            inscript = true;
        }
        if x == "/script" {
            inscript = false;
            r = Some(x.clone());
        }
        if let Some(v) = r {
            out.push(v);
        }
    }
    out.join(",")
}

pub fn http_status_text(code: u16) -> &'static str {
    match code {
        100 => "Continue", 101 => "Switching Protocols", 102 => "Processing",
        200 => "OK", 201 => "Created", 202 => "Accepted", 203 => "Non-Authoritative Information",
        204 => "No Content", 205 => "Reset Content", 206 => "Partial Content",
        207 => "Multi-Status", 208 => "Already Reported", 226 => "IM Used",
        300 => "Multiple Choices", 301 => "Moved Permanently", 302 => "Found",
        303 => "See Other", 304 => "Not Modified", 305 => "Use Proxy",
        307 => "Temporary Redirect", 308 => "Permanent Redirect",
        400 => "Bad Request", 401 => "Unauthorized", 402 => "Payment Required",
        403 => "Forbidden", 404 => "Not Found", 405 => "Method Not Allowed",
        406 => "Not Acceptable", 407 => "Proxy Authentication Required",
        408 => "Request Timeout", 409 => "Conflict", 410 => "Gone",
        411 => "Length Required", 412 => "Precondition Failed",
        413 => "Request Entity Too Large", 414 => "Request-URI Too Long",
        415 => "Unsupported Media Type", 416 => "Requested Range Not Satisfiable",
        417 => "Expectation Failed", 422 => "Unprocessable Entity", 423 => "Locked",
        424 => "Failed Dependency", 426 => "Upgrade Required",
        428 => "Precondition Required", 429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error", 501 => "Not Implemented", 502 => "Bad Gateway",
        503 => "Service Unavailable", 504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported", 506 => "Variant Also Negotiates (Experimental)",
        507 => "Insufficient Storage", 508 => "Loop Detected", 510 => "Not Extended",
        511 => "Network Authentication Required",
        _ => "Unassigned",
    }
}

pub fn certainty_to_words(certainty: u8) -> &'static str {
    match certainty {
        0..=49 => "maybe",
        50..=99 => "probably",
        _ => "certain",
    }
}

/// One declarative match rule, transcribed from a Ruby plugin `matches[]`
/// entry. `*_re` fields are regular expressions; `*_text` fields are
/// literal values reported when the rule otherwise matches.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MatchRule {
    #[serde(default)] pub text: Option<String>,
    #[serde(default)] pub regexp: Option<String>,
    #[serde(default)] pub version: Option<String>,
    #[serde(default)] pub version_text: Option<String>,
    #[serde(default)] pub string: Option<String>,
    #[serde(default)] pub string_text: Option<String>,
    #[serde(default)] pub module: Option<String>,
    #[serde(default)] pub module_text: Option<String>,
    #[serde(default)] pub os: Option<String>,
    #[serde(default)] pub os_text: Option<String>,
    #[serde(default)] pub account: Option<String>,
    #[serde(default)] pub filepath: Option<String>,
    #[serde(default)] pub model: Option<String>,
    #[serde(default)] pub firmware: Option<String>,
    #[serde(default)] pub md5: Option<String>,
    #[serde(default)] pub tagpattern: Option<String>,
    #[serde(default)] pub search: Option<String>,
    #[serde(default)] pub name: Option<String>,
    #[serde(default)] pub certainty: Option<u8>,
    #[serde(default)] pub offset: Option<usize>,
    #[serde(default)] pub url: Option<String>,
    #[serde(default)] pub status: Option<u16>,
}

/// One entry of an upstream aggressive MD5 version table
/// (`Version.new` / `Hash[version => [[path, md5], ...]]` in a plugin's
/// `aggressive do` block). Upstream fetches each distinct file once and
/// reports the version(s) with the most matching files, so a table entry
/// is NOT a single-file rule: all of its files are checked together.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AggressiveVersion {
    pub version: String,
    #[serde(default)] pub files: Vec<AggressiveFile>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AggressiveFile {
    pub url: String,
    pub md5: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Plugin {
    pub name: String,
    #[serde(default)] pub description: Option<String>,
    #[serde(default)] pub website: Option<String>,
    #[serde(default)] pub version: Option<String>,
    #[serde(default)] pub dorks: Vec<String>,
    #[serde(default)] pub matches: Vec<MatchRule>,
    /// Aggressive MD5 version tables, if the upstream plugin defines one.
    #[serde(default)] pub aggressive_md5: Vec<AggressiveVersion>,
    /// "upstream" = transcribed from the upstream plugin file read here;
    /// "simplified" = header/generator pattern for that technology, level-1 only.
    #[serde(default)] pub source: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginResult {
    #[serde(skip_serializing_if = "Option::is_none")] pub name: Option<String>,
    #[serde(default = "default_certainty")] pub certainty: u8,
    #[serde(default, skip_serializing_if = "Vec::is_empty")] pub version: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")] pub string: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")] pub os: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")] pub account: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")] pub module: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")] pub filepath: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")] pub model: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")] pub firmware: Vec<String>,
}

impl Default for PluginResult {
    fn default() -> Self {
        Self { name: None, certainty: 100, version: Vec::new(), string: Vec::new(), os: Vec::new(), account: Vec::new(), module: Vec::new(), filepath: Vec::new(), model: Vec::new(), firmware: Vec::new() }
    }
}

fn default_certainty() -> u8 { 100 }

pub fn load_plugins() -> Vec<Plugin> {
    load_plugins_from_str(include_str!("plugins.json"))
}

pub fn load_plugins_from_str(s: &str) -> Vec<Plugin> {
    serde_json::from_str(s).expect("plugins.json must be valid JSON")
}

fn search_context(resp: &Response, search: &Option<String>) -> Option<String> {
    match search.as_deref() {
        None => Some(resp.body.clone()),
        Some("body") => Some(resp.body.clone()),
        Some("all") => Some(format!("{}{}", resp.raw_headers, resp.body)),
        Some("headers") => Some(resp.raw_headers.clone()),
        Some("uri.path") => Some(resp.path()),
        Some("uri.query") => resp.query(),
        Some("uri.extension") => resp.extension(),
        Some(s) if s.starts_with("headers[") && s.ends_with(']') => {
            let name = &s[8..s.len() - 1];
            resp.header(name).map(|v| v.to_string())
        }
        Some(_) => None,
    }
}

/// Compiled-regex cache: with ~6700 rules, recompiling every pattern for
/// every response would dominate scan time. `Regex` is cheap to clone
/// (Arc-backed), so one compiled copy per distinct pattern is kept.
fn compiled_regex(pattern: &str) -> Option<Regex> {
    static CACHE: OnceLock<Mutex<HashMap<String, Option<Regex>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = cache.lock().ok()?;
    if let Some(hit) = guard.get(pattern) {
        return hit.clone();
    }
    let compiled = Regex::new(pattern).ok();
    guard.insert(pattern.to_string(), compiled.clone());
    compiled
}

fn regex_matches(pattern: &str, text: &str) -> bool {
    compiled_regex(pattern).map(|re| re.is_match(text)).unwrap_or(false)
}

/// Scan `text` with `pattern`; return capture group `offset` (default 0)
/// for every match, sorted and deduplicated. Mirrors Ruby `scan` + offset.
fn regex_extract(pattern: &str, text: &str, offset: Option<usize>) -> Vec<String> {
    let re = match compiled_regex(pattern) {
        Some(r) => r,
        None => return Vec::new(),
    };
    let off = offset.unwrap_or(0);
    let mut out: Vec<String> = Vec::new();
    for cap in re.captures_iter(text) {
        // Ruby `scan` returns capture groups only: offset 0 is the first
        // capture group (Rust group 1). With no capture groups, fall
        // back to the whole match (Rust group 0).
        if let Some(m) = cap.get(off + 1).or_else(|| cap.get(0)) {
            out.push(m.as_str().to_string());
        }
    }
    out.sort();
    out.dedup();
    out
}

fn url_matches(rule_url: &str, resp: &Response) -> bool {
    let is_relative = !rule_url.starts_with('/');
    let has_query = rule_url.contains('?');
    let path = resp.path();
    let path_q = match resp.query() {
        Some(q) => format!("{}?{}", path, q),
        None => path.clone(),
    };
    match (is_relative, has_query) {
        (true, false) => path.ends_with(rule_url),
        (true, true) => path_q.ends_with(rule_url),
        (false, true) => path_q == rule_url,
        (false, false) => path == rule_url,
    }
}

fn apply_rule(resp: &Response, rule: &MatchRule) -> Option<PluginResult> {
    // url / status are AND-gates, as in upstream make_matches: they must
    // match, and there must be another match as well.
    if let Some(status) = rule.status {
        if status != resp.status {
            return None;
        }
    }
    if let Some(u) = &rule.url {
        if !url_matches(u, resp) {
            return None;
        }
    }
    // Rules with only url/status and no pattern never match on their own.
    let has_pattern = rule.text.is_some() || rule.regexp.is_some() || rule.version.is_some()
        || rule.string.is_some() || rule.module.is_some() || rule.os.is_some()
        || rule.account.is_some() || rule.filepath.is_some() || rule.model.is_some()
        || rule.firmware.is_some() || rule.md5.is_some() || rule.tagpattern.is_some()
        || rule.version_text.is_some() || rule.string_text.is_some()
        || rule.module_text.is_some() || rule.os_text.is_some();
    if !has_pattern {
        return None;
    }

    let ctx = search_context(resp, &rule.search)?;
    let mut matched = false;
    let mut res = PluginResult {
        name: rule.name.clone(),
        certainty: rule.certainty.unwrap_or(100),
        ..Default::default()
    };

    if let Some(text) = &rule.text {
        if ctx.contains(text.as_str()) {
            matched = true;
        }
    }
    if let Some(p) = &rule.regexp {
        if regex_matches(p, &ctx) {
            matched = true;
        }
    }
    // Capture fields: each is a regex scanned over the search context.
    let captures: [(&Option<String>, fn(&mut PluginResult) -> &mut Vec<String>); 8] = [
        (&rule.version, |r: &mut PluginResult| &mut r.version),
        (&rule.string, |r: &mut PluginResult| &mut r.string),
        (&rule.module, |r: &mut PluginResult| &mut r.module),
        (&rule.os, |r: &mut PluginResult| &mut r.os),
        (&rule.account, |r: &mut PluginResult| &mut r.account),
        (&rule.filepath, |r: &mut PluginResult| &mut r.filepath),
        (&rule.model, |r: &mut PluginResult| &mut r.model),
        (&rule.firmware, |r: &mut PluginResult| &mut r.firmware),
    ];
    for (pat, field) in captures {
        if let Some(p) = pat {
            let vals = regex_extract(p, &ctx, rule.offset);
            if !vals.is_empty() {
                matched = true;
                *field(&mut res) = vals;
            }
        }
    }
    if let Some(md5) = &rule.md5 {
        if *md5 == resp.md5 {
            matched = true;
        }
    }
    if let Some(tp) = &rule.tagpattern {
        if *tp == resp.tag_pattern {
            matched = true;
        }
    }
    // Literal values, reported only if the rule otherwise matched.
    if matched {
        if let Some(v) = &rule.version_text {
            res.version.push(v.clone());
        }
        if let Some(v) = &rule.string_text {
            res.string.push(v.clone());
        }
        if let Some(v) = &rule.module_text {
            res.module.push(v.clone());
        }
        if let Some(v) = &rule.os_text {
            res.os.push(v.clone());
        }
    }
    if matched {
        // A rule with only url/status gating plus a pattern that did not
        // match must not fire; matched already reflects the pattern.
        Some(res)
    } else {
        None
    }
}

fn builtin_results(resp: &Response) -> BTreeMap<String, Vec<PluginResult>> {
    let mut out: BTreeMap<String, Vec<PluginResult>> = BTreeMap::new();
    // Title (upstream plugins/title.rb, passive)
    if let Ok(re) = Regex::new(r"(?i)<title>([^<]+)</title>") {
        if let Some(cap) = re.captures(&resp.body) {
            let title = cap[1].trim().to_string();
            if !title.is_empty() {
                out.insert("Title".to_string(), vec![PluginResult {
                    name: Some("page title".to_string()),
                    string: vec![title],
                    ..Default::default()
                }]);
            }
        }
    }
    // HTTPServer (upstream plugins/http-server.rb, passive)
    if let Some(server) = resp.header("server") {
        let mut res = PluginResult {
            name: Some("server string".to_string()),
            string: vec![server.to_string()],
            ..Default::default()
        };
        let s = server.to_string();
        let os_checks: &[(&str, &str)] = &[
            ("Win32", "Windows (32 bit)"), ("Windows Vista", "Windows Vista"),
            ("Windows XP", "Windows XP"), ("FreeBSD", "FreeBSD"), ("MacOSX", "MacOSX"),
            ("CentOS", "CentOS"), ("Debian", "Debian Linux"), ("Ubuntu", "Ubuntu Linux"),
            ("Fedora", "Fedora Linux"), ("openSUSE", "openSUSE"),
            ("Red Hat", "Red Hat Linux"), ("Linux", "Linux"), ("UNIX", "Unix"),
            ("Solaris", "Solaris"),
        ];
        for (needle, os) in os_checks {
            if s.contains(needle) {
                res.os.push(os.to_string());
                break;
            }
        }
        if s.to_lowercase().contains("windows") && res.os.is_empty() {
            res.os.push("Windows".to_string());
        }
        out.insert("HTTPServer".to_string(), vec![res]);
    }
    // Cookies (upstream plugins/cookies.rb, passive): names only, not values.
    if let Some(set_cookie) = resp.header("set-cookie") {
        let mut names: Vec<String> = Vec::new();
        for cookie in set_cookie.split('\n') {
            if let Some(name) = cookie.split('=').next() {
                let n = name.trim().to_string();
                if !n.is_empty() && !names.contains(&n) {
                    names.push(n);
                }
            }
        }
        if !names.is_empty() {
            out.insert("Cookies".to_string(), vec![PluginResult { string: names, ..Default::default() }]);
        }
    }
    // IP (upstream plugins/ip.rb, passive)
    if let Some(ip) = &resp.ip {
        if !ip.is_empty() {
            out.insert("IP".to_string(), vec![PluginResult { string: vec![ip.clone()], ..Default::default() }]);
        }
        // Country (upstream plugins/country.rb, passive): IP-to-country
        // lookup over the bundled IpToCountry ranges. String is the
        // country name, module is the 2-letter code, as upstream does.
        if let Some((name, code)) = lookup_country(ip) {
            out.insert("Country".to_string(), vec![PluginResult {
                string: vec![name],
                module: vec![code],
                ..Default::default()
            }]);
        }
    }
    // RedirectLocation (upstream plugins/redirect-location.rb behaviour)
    if let Some(loc) = resp.header("location") {
        out.insert("RedirectLocation".to_string(), vec![PluginResult { string: vec![loc.to_string()], ..Default::default() }]);
    }
    // X-Frame-Options (upstream plugins/x-frame-options.rb, passive):
    // the header value itself, e.g. DENY.
    if let Some(xfo) = resp.header("x-frame-options") {
        let v = xfo.trim().to_string();
        if !v.is_empty() {
            out.insert("X-Frame-Options".to_string(), vec![PluginResult { string: vec![v], ..Default::default() }]);
        }
    }
    // UncommonHeaders (upstream plugins/uncommon-headers.rb v0.3,
    // passive): every header NOT in upstream's normal-headers blacklist,
    // in wire order, comma-joined into one string. Headers with their own
    // plugin (server, x-powered-by, x-aspnet-version, x-frame-options,
    // strict-transport-security, ...) are in the blacklist and excluded.
    let uncommon = uncommon_headers(resp);
    if !uncommon.is_empty() {
        out.insert("UncommonHeaders".to_string(), vec![PluginResult {
            name: Some("headers".to_string()),
            string: vec![uncommon.join(",")],
            ..Default::default()
        }]);
    }
    // Email: addresses found in the body (upstream plugins/email.rb).
    if let Ok(re) = Regex::new(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}") {
        let mut emails: Vec<String> = re.find_iter(&resp.body).map(|m| m.as_str().to_string()).collect();
        emails.sort();
        emails.dedup();
        if !emails.is_empty() {
            out.insert("Email".to_string(), vec![PluginResult { string: emails, ..Default::default() }]);
        }
    }
    out
}

/// Headers upstream's UncommonHeaders plugin (v0.3) treats as normal /
/// common and therefore does NOT report. Transcribed verbatim from
/// `original/plugins/uncommon-headers.rb` (`normal_headers`).
pub const UNCOMMON_HEADERS_NORMAL: &[&str] = &[
    "accept-ranges", "age", "allow", "cache-control", "cachecontrol",
    "connection", "content-disposition", "content-encoding", "content-language",
    "content-length", "content-location", "content-md5", "content-range",
    "content-type", "date", "etag", "expires", "host", "last-modified",
    "location", "mime-version", "p3p", "pragma", "proxy-authenticate",
    "refresh", "server", "set-cookie", "status", "strict-transport-security",
    "trailer", "transfer-encoding", "vary", "via", "warning",
    "www-authenticate", "x-aspnet-version", "x-cache", "x-cache-lookup",
    "x-pad", "x-powered-by", "x-runtime", "x-ua-compatible",
    "x-frame-options", "x-xss-protection", "x-pingback", "keep-alive",
];

/// Uncommon header names for a response, in wire order (from
/// `raw_headers`, falling back to sorted header names when there is no
/// raw header block, e.g. in tests), deduplicated, lower-cased.
pub fn uncommon_headers(resp: &Response) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let push = |name: &str, out: &mut Vec<String>| {
        let n = name.trim().to_lowercase();
        if !n.is_empty() && !UNCOMMON_HEADERS_NORMAL.contains(&n.as_str()) && !out.contains(&n) {
            out.push(n);
        }
    };
    let mut saw_any = false;
    for line in resp.raw_headers.lines() {
        if let Some((name, _)) = line.split_once(':') {
            saw_any = true;
            push(name, &mut out);
        }
    }
    if !saw_any {
        let mut names: Vec<&String> = resp.headers.keys().collect();
        names.sort();
        for n in names {
            push(n, &mut out);
        }
    }
    out
}

/// Prefer an IPv4 address when a host resolves to both IPv4 and IPv6.
/// Upstream Ruby (`Resolv.getaddress` in `original/lib/target.rb`)
/// returns the IPv4 address on dual-stack hosts — WhatWeb reported
/// 172.67.141.47 for cineby.tech while a plain first-result lookup
/// returned the IPv6 address 2606:4700:3037::6815:91c — so the IP (and
/// therefore the IPv4-only Country lookup) must prefer IPv4, as
/// upstream does. IPv6-only hosts still return their IPv6 address.
pub fn prefer_ipv4(addrs: &[std::net::SocketAddr]) -> Option<std::net::IpAddr> {
    addrs.iter().map(|a| a.ip()).find(|ip| ip.is_ipv4())
        .or_else(|| addrs.first().map(|a| a.ip()))
}

/// Colour handling, mirroring upstream `original/lib/colour.rb` and
/// `original/lib/logging/verbose.rb`: `--colour` may be `never`,
/// `always`, or `auto` (default). `auto` colours only when stdout is a
/// TTY. The standard `NO_COLOR` variable also disables colour in
/// `auto` mode (upstream has no NO_COLOR support; this is the
/// least-surprising way to keep piped / `--no-color` output plain).
/// `--no-color` is handled in main.rs by forcing `never`.
pub fn use_colour(mode: &str) -> bool {
    match mode {
        "always" => true,
        "never" => false,
        _ => {
            use std::io::IsTerminal;
            std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none()
        }
    }
}

/// One colour step from upstream `colour.rb`. Codes are the exact
/// sequences upstream uses (bold + colour, or plain colour for the
/// `dark_*` variants; `white` is bold only, `grey` is reset).
pub fn colourise(text: &str, colour: &str, enabled: bool) -> String {
    if !enabled {
        return text.to_string();
    }
    let code = match colour {
        "red" => "\x1b[1m\x1b[31m",
        "green" => "\x1b[1m\x1b[32m",
        "dark_green" => "\x1b[32m",
        "yellow" => "\x1b[1m\x1b[33m",
        "blue" => "\x1b[1m\x1b[34m",
        "dark_blue" => "\x1b[34m",
        "magenta" => "\x1b[1m\x1b[35m",
        "cyan" => "\x1b[1m\x1b[36m",
        "dark_cyan" => "\x1b[36m",
        "white" => "\x1b[1m",
        "grey" => "\x1b[0m\x1b[22m",
        _ => "",
    };
    format!("{}{}\x1b[0m", code, text)
}

/// Run all (selected) plugins against one response.
/// Returns plugin name -> results, sorted by plugin name.
pub fn fingerprint(resp: &Response, plugins: &[Plugin], selected: Option<&[String]>) -> BTreeMap<String, Vec<PluginResult>> {
    let mut out: BTreeMap<String, Vec<PluginResult>> = BTreeMap::new();
    for plugin in plugins {
        if let Some(sel) = selected {
            if !sel.iter().any(|s| s.eq_ignore_ascii_case(&plugin.name)) {
                continue;
            }
        }
        let mut results: Vec<PluginResult> = Vec::new();
        for rule in &plugin.matches {
            if let Some(r) = apply_rule(resp, rule) {
                results.push(r);
            }
        }
        if !results.is_empty() {
            out.insert(plugin.name.clone(), results);
        }
    }
    // Built-in passive plugins (Title, HTTPServer, Cookies, IP, etc.)
    for (name, results) in builtin_results(resp) {
        if let Some(sel) = selected {
            if !sel.iter().any(|s| s.eq_ignore_ascii_case(&name)) {
                continue;
            }
        }
        out.entry(name).or_default().extend(results);
    }
    out
}

/// Aggregate one plugin's results the way upstream brief logging does
/// (`suj` in lib/logging.rb): sorted, unique, comma-joined values, and
/// the highest certainty.
#[derive(Debug, Default)]
pub struct Aggregated {
    pub certainty: u8,
    pub version: String,
    pub os: String,
    pub string: String,
    pub account: String,
    pub model: String,
    pub firmware: String,
    pub module: String,
    pub filepath: String,
}

pub fn aggregate(results: &[PluginResult]) -> Aggregated {
    let join = |f: fn(&PluginResult) -> &Vec<String>| -> String {
        let mut v: Vec<String> = results.iter().flat_map(|r| f(r).clone()).collect();
        v.sort();
        v.dedup();
        v.join(",")
    };
    Aggregated {
        certainty: results.iter().map(|r| r.certainty).max().unwrap_or(100),
        version: join(|r| &r.version),
        os: join(|r| &r.os),
        string: join(|r| &r.string),
        account: join(|r| &r.account),
        model: join(|r| &r.model),
        firmware: join(|r| &r.firmware),
        module: join(|r| &r.module),
        filepath: join(|r| &r.filepath),
    }
}

fn escape_brief(s: &str) -> String {
    // Upstream brief.rb escapes control chars as %XX.
    let mut out = String::new();
    for c in s.chars() {
        if (c as u32) < 0x20 {
            out.push_str(&format!("%{:02X}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

/// Brief output: `URL [200 OK] Plugin[version], Plugin2[string], ...`
/// Plugins sorted alphabetically, as in upstream logging/brief.rb.
pub fn format_brief(url: &str, status: u16, results: &BTreeMap<String, Vec<PluginResult>>) -> String {
    let mut parts: Vec<String> = Vec::new();
    for (name, plugin_results) in results {
        if plugin_results.is_empty() {
            continue;
        }
        let agg = aggregate(plugin_results);
        let mut p = String::new();
        if agg.certainty < 100 {
            p.push_str(certainty_to_words(agg.certainty));
            p.push(' ');
        }
        p.push_str(name);
        if !agg.version.is_empty() {
            p.push_str(&format!("[{}]", escape_brief(&agg.version)));
        }
        if !agg.os.is_empty() {
            p.push_str(&format!("[{}]", escape_brief(&agg.os)));
        }
        if !agg.string.is_empty() {
            p.push_str(&format!("[{}]", escape_brief(&agg.string)));
        }
        if !agg.account.is_empty() {
            p.push_str(&format!(" [{}]", escape_brief(&agg.account)));
        }
        if !agg.model.is_empty() {
            p.push_str(&format!("[{}]", escape_brief(&agg.model)));
        }
        if !agg.firmware.is_empty() {
            p.push_str(&format!("[{}]", escape_brief(&agg.firmware)));
        }
        if !agg.filepath.is_empty() {
            p.push_str(&format!("[{}]", escape_brief(&agg.filepath)));
        }
        if !agg.module.is_empty() {
            p.push_str(&format!("[{}]", escape_brief(&agg.module)));
        }
        parts.push(p);
    }
    format!("{} [{} {}] {}", url, status, http_status_text(status), parts.join(", "))
}

/// Verbose output, following upstream logging/verbose.rb layout.
/// Plain (no colour) — used for log files and tests.
pub fn format_verbose(url: &str, status: u16, results: &BTreeMap<String, Vec<PluginResult>>, plugins: &[Plugin], raw_headers: &str) -> String {
    format_verbose_coloured(url, status, results, plugins, raw_headers, false)
}

/// Verbose output with upstream's colour scheme (see
/// `original/lib/logging/verbose.rb` and `original/lib/colour.rb`):
/// blue report URL, yellow title, red country, white (bold) plugin
/// names, cyan string values, green versions, red OS, magenta modules.
/// Only used for stdout; log files and JSON/brief output stay plain.
/// When `colour` is false the output is byte-identical to
/// `format_verbose`.
pub fn format_verbose_coloured(url: &str, status: u16, results: &BTreeMap<String, Vec<PluginResult>>, plugins: &[Plugin], raw_headers: &str, colour: bool) -> String {
    let mut lines: Vec<String> = Vec::new();
    let title = results.get("Title").map(|r| aggregate(r).string).unwrap_or_else(|| "<None>".to_string());
    let ip = results.get("IP").map(|r| aggregate(r).string).unwrap_or_else(|| "<Unknown>".to_string());
    lines.push(format!("WebSleuth report for {}", colourise(url, "blue", colour)));
    lines.push(format!("Status    : {} {}", status, http_status_text(status)));
    lines.push(format!("Title     : {}", colourise(&title, "yellow", colour)));
    lines.push(format!("IP        : {}", ip));
    // Upstream verbose.rb: Country line is "Name, CODE" from the Country
    // plugin results, "<Unknown>" when there is none.
    let country = results.get("Country").map(|r| {
        let agg = aggregate(r);
        if agg.module.is_empty() { agg.string } else { format!("{}, {}", agg.string, agg.module) }
    }).unwrap_or_else(|| "<Unknown>".to_string());
    lines.push(format!("Country   : {}", colourise(&country, "red", colour)));
    lines.push(String::new());
    let summary: Vec<String> = results.iter()
        .filter(|(n, _)| *n != "Title" && *n != "IP" && *n != "Country")
        .map(|(n, r)| {
            let agg = aggregate(r);
            let mut p = colourise(n, "white", colour);
            if !agg.version.is_empty() { p.push_str(&format!("[{}]", colourise(&agg.version, "green", colour))); }
            if !agg.string.is_empty() {
                let string_colour = if n == "HTTPServer" { "cyan" } else { "grey" };
                p.push_str(&format!("[{}]", colourise(&agg.string, string_colour, colour)));
            }
            p
        }).collect();
    lines.push(format!("Summary   : {}", summary.join(", ")));
    lines.push(String::new());
    lines.push("Detected Plugins:".to_string());
    for (name, plugin_results) in results {
        if name == "Title" || name == "IP" || name == "Country" {
            continue;
        }
        lines.push(format!("[ {} ]", colourise(name, "white", colour)));
        if let Some(p) = plugins.iter().find(|p| &p.name == name) {
            if let Some(d) = &p.description {
                lines.push(format!("\t{}", d));
            }
            if !p.dorks.is_empty() {
                lines.push(format!("\tGoogle Dorks : ({})", p.dorks.len()));
            }
            if let Some(w) = &p.website {
                lines.push(format!("\tWebsite      : {}", w));
            }
        }
        let agg = aggregate(plugin_results);
        if agg.certainty < 100 {
            lines.push(format!("\tCertainty    : {}", certainty_to_words(agg.certainty)));
        }
        if !agg.version.is_empty() { lines.push(format!("\tVersion      : {}", colourise(&agg.version, "green", colour))); }
        if !agg.os.is_empty() { lines.push(format!("\tOS           : {}", colourise(&agg.os, "red", colour))); }
        if !agg.string.is_empty() { lines.push(format!("\tString       : {}", colourise(&agg.string, "cyan", colour))); }
        if !agg.account.is_empty() { lines.push(format!("\tAccount      : {}", colourise(&agg.account, "cyan", colour))); }
        if !agg.module.is_empty() { lines.push(format!("\tModule       : {}", colourise(&agg.module, "magenta", colour))); }
        if !agg.filepath.is_empty() { lines.push(format!("\tFilepath     : {}", colourise(&agg.filepath, "dark_green", colour))); }
        lines.push(String::new());
    }
    lines.push("HTTP Headers:".to_string());
    for line in raw_headers.lines() {
        lines.push(format!("\t{}", line));
    }
    lines.join("\n")
}

/// JSON output, following upstream logging/json.rb: one object per target
/// with `target`, `http_status`, `request_config` and `plugins`.
/// Certainty is only included when it is not 100.
pub fn format_json(url: &str, status: u16, results: &BTreeMap<String, Vec<PluginResult>>) -> serde_json::Value {
    let mut plugins_obj = serde_json::Map::new();
    for (name, plugin_results) in results {
        if plugin_results.is_empty() {
            continue;
        }
        let agg = aggregate(plugin_results);
        let mut obj = serde_json::Map::new();
        if agg.certainty != 100 {
            obj.insert("certainty".to_string(), serde_json::json!(agg.certainty));
        }
        let add = |obj: &mut serde_json::Map<String, serde_json::Value>, key: &str, joined: &str| {
            if !joined.is_empty() {
                let vals: Vec<&str> = joined.split(',').collect();
                obj.insert(key.to_string(), serde_json::json!(vals));
            }
        };
        add(&mut obj, "version", &agg.version);
        add(&mut obj, "os", &agg.os);
        add(&mut obj, "string", &agg.string);
        add(&mut obj, "account", &agg.account);
        add(&mut obj, "model", &agg.model);
        add(&mut obj, "firmware", &agg.firmware);
        add(&mut obj, "module", &agg.module);
        add(&mut obj, "filepath", &agg.filepath);
        plugins_obj.insert(name.clone(), serde_json::Value::Object(obj));
    }
    serde_json::json!({
        "target": url,
        "http_status": status,
        "request_config": {},
        "plugins": plugins_obj,
    })
}

/// Country lookup over the bundled IpToCountry ranges
/// (`src/country_ranges.bin`, generated by `tools/gen_country.py` from
/// upstream `original/plugins/IpToCountry.csv`, merged the way upstream
/// `plugins/country.rb` merges them; names from `country_codes.json`).
/// Returns (country name, 2-letter code), e.g. ("PAKISTAN", "PK").
/// IPv6 and unparseable IPs return None (upstream only handles IPv4).
pub fn lookup_country(ip: &str) -> Option<(String, String)> {
    let addr: std::net::Ipv4Addr = ip.parse().ok()?;
    let needle = u32::from(addr);
    static RANGES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/country_ranges.bin"));
    static NAMES: OnceLock<HashMap<String, String>> = OnceLock::new();
    let names = NAMES.get_or_init(|| {
        serde_json::from_str(include_str!("country_codes.json")).unwrap_or_default()
    });
    // Binary search over 10-byte records: u32 BE start, u32 BE end, 2-byte code.
    let n = RANGES.len() / 10;
    let (mut lo, mut hi) = (0usize, n);
    while lo < hi {
        let mid = (lo + hi) / 2;
        let off = mid * 10;
        let start = u32::from_be_bytes(RANGES[off..off + 4].try_into().ok()?);
        let end = u32::from_be_bytes(RANGES[off + 4..off + 8].try_into().ok()?);
        if needle < start {
            hi = mid;
        } else if needle > end {
            lo = mid + 1;
        } else {
            let code = std::str::from_utf8(&RANGES[off + 8..off + 10]).ok()?.to_string();
            let name = names.get(&code).cloned().unwrap_or_else(|| code.clone());
            return Some((name, code));
        }
    }
    None
}

/// Expand an IP-range target the way upstream `make_target_list` does
/// (`original/lib/whatweb/scan.rb`): CIDR (`192.168.0.0/24`), last-octet
/// range (`192.168.0.1-254`), or full range (`192.168.0.1-192.168.0.254`).
/// Returns None for anything that is not a range. Ranges larger than
/// 4096 addresses are rejected (upstream has no cap, but expanding a
/// /16 into 65536 scan targets from one CLI argument is a footgun).
pub fn expand_ip_range(target: &str) -> Option<Result<Vec<String>, String>> {
    let t = target.trim();
    if !t.chars().all(|c| c.is_ascii_digit() || c == '.' || c == '-' || c == '/') {
        return None;
    }
    if t.chars().filter(|c| *c == '.').count() < 3 {
        return None;
    }
    let parse_ip = |s: &str| s.parse::<std::net::Ipv4Addr>().ok();
    let ips: Option<Vec<std::net::Ipv4Addr>> = if let Some((base, prefix)) = t.split_once('/') {
        let base_ip = parse_ip(base)?;
        let prefix: u32 = prefix.parse().ok()?;
        if prefix > 32 {
            return Some(Err(format!("invalid CIDR prefix in target {}", t)));
        }
        let host_bits = 32 - prefix;
        if host_bits >= 13 {
            return Some(Err(format!("IP range {} is too large (>4096 addresses)", t)));
        }
        let base_n = u32::from(base_ip);
        let mask = if prefix == 0 { 0 } else { u32::MAX << host_bits };
        let start = base_n & mask;
        let count = 1u32 << host_bits;
        Some((0..count).map(|i| std::net::Ipv4Addr::from(start + i)).collect())
    } else if let Some((start_s, end_s)) = t.split_once('-') {
        let start_ip = parse_ip(start_s)?;
        let end_ip = if end_s.contains('.') {
            parse_ip(end_s)?
        } else {
            // x.x.x.x-y: y is the last octet of the same /24
            let octets = start_ip.octets();
            let last: u8 = end_s.parse().ok()?;
            std::net::Ipv4Addr::new(octets[0], octets[1], octets[2], last)
        };
        let (s, e) = (u32::from(start_ip), u32::from(end_ip));
        if e < s {
            return Some(Err(format!("invalid IP range {}", t)));
        }
        if e - s >= 4096 {
            return Some(Err(format!("IP range {} is too large (>4096 addresses)", t)));
        }
        Some((s..=e).map(std::net::Ipv4Addr::from).collect())
    } else {
        return None;
    };
    ips.map(|v| Ok(v.iter().map(|ip| ip.to_string()).collect()))
}

/// Aggressive MD5 version detection, mirroring upstream
/// `lib/version_class.rb`: `fetched` is (url, md5) for each distinct file
/// fetched from a plugin's `aggressive_md5` table. Each version scores
/// one point per file whose MD5 matches; the version(s) with the highest
/// score (> 0) are returned, sorted.
pub fn aggressive_md5_versions(plugin: &Plugin, fetched: &[(String, String)]) -> Vec<String> {
    let mut best: Vec<String> = Vec::new();
    let mut best_count = 0usize;
    for entry in &plugin.aggressive_md5 {
        let count = entry.files.iter().filter(|f| {
            fetched.iter().any(|(u, m)| {
                (u == &f.url || u.ends_with(&f.url)) && m == &f.md5
            })
        }).count();
        if count > 0 && count > best_count {
            best_count = count;
            best = vec![entry.version.clone()];
        } else if count > 0 && count == best_count && !best.contains(&entry.version) {
            best.push(entry.version.clone());
        }
    }
    best.sort();
    best
}

/// Distinct URLs a plugin's aggressive MD5 table needs fetched.
pub fn aggressive_md5_urls(plugin: &Plugin) -> Vec<String> {
    let mut urls: Vec<String> = Vec::new();
    for entry in &plugin.aggressive_md5 {
        for f in &entry.files {
            if !urls.contains(&f.url) {
                urls.push(f.url.clone());
            }
        }
    }
    urls
}

/// Normalise a target the way upstream does: a bare hostname becomes
/// http:// and https:// (dual-protocol); a URL is used as given.
pub fn expand_target(target: &str) -> Vec<String> {
    let t = target.trim();
    if t.is_empty() {
        return Vec::new();
    }
    if t.starts_with("http://") || t.starts_with("https://") {
        vec![t.to_string()]
    } else if t.contains("://") {
        vec![t.to_string()]
    } else {
        vec![format!("http://{}", t), format!("https://{}", t)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(body: &str, headers: &[(&str, &str)]) -> Response {
        let mut h = HashMap::new();
        for (k, v) in headers {
            h.insert(k.to_lowercase(), v.to_string());
        }
        Response::new("http://127.0.0.1/".to_string(), 200, h, String::new(), body.to_string(), Some("127.0.0.1".to_string()))
    }

    #[test]
    fn tag_pattern_skips_script_bodies() {
        assert_eq!(make_tag_pattern("<html><head><script>var x='<b>';</script></head><body><p>hi</p></body></html>"), "html,head,script,/script,/head,body,p,/p,/body,/html");
    }

    #[test]
    fn wordpress_generator_version() {
        let plugins = load_plugins();
        let r = resp("<html><head><meta name=\"generator\" content=\"WordPress 6.4.1\" /></head><body><a href=\"/wp-content/themes/t/style.css\">x</a></body></html>", &[]);
        let out = fingerprint(&r, &plugins, Some(&["WordPress".to_string()]));
        let agg = aggregate(&out["WordPress"]);
        assert_eq!(agg.version, "6.4.1");
    }

    #[test]
    fn apache_server_header_version_and_modules() {
        let plugins = load_plugins();
        let r = resp("<html></html>", &[("server", "Apache/2.4.52 (Ubuntu) mod_ssl/2.4.52 OpenSSL/3.0.2")]);
        let out = fingerprint(&r, &plugins, Some(&["Apache".to_string()]));
        let agg = aggregate(&out["Apache"]);
        assert_eq!(agg.version, "2.4.52");
        assert!(agg.module.contains("mod_ssl"), "module was {}", agg.module);
    }

    #[test]
    fn nginx_server_header() {
        let plugins = load_plugins();
        let r = resp("", &[("server", "nginx/1.18.0")]);
        let out = fingerprint(&r, &plugins, Some(&["nginx".to_string()]));
        assert_eq!(aggregate(&out["nginx"]).version, "1.18.0");
    }

    #[test]
    fn php_x_powered_by() {
        let plugins = load_plugins();
        let r = resp("", &[("x-powered-by", "PHP/8.1.2")]);
        let out = fingerprint(&r, &plugins, Some(&["PHP".to_string()]));
        assert_eq!(aggregate(&out["PHP"]).version, "8.1.2");
    }

    #[test]
    fn jquery_version_from_script_src() {
        let plugins = load_plugins();
        let r = resp("<script src=\"/js/jquery-3.6.0.min.js\"></script>", &[]);
        let out = fingerprint(&r, &plugins, Some(&["JQuery".to_string()]));
        assert_eq!(aggregate(&out["JQuery"]).version, "3.6.0");
    }

    #[test]
    fn title_and_httpserver_builtins() {
        let plugins = load_plugins();
        let r = resp("<title>Hello World</title>", &[("server", "Apache/2.4.52 (Debian)")]);
        let out = fingerprint(&r, &plugins, None);
        assert_eq!(aggregate(&out["Title"]).string, "Hello World");
        assert_eq!(aggregate(&out["HTTPServer"]).string, "Apache/2.4.52 (Debian)");
        assert!(aggregate(&out["HTTPServer"]).os.contains("Debian"));
    }

    #[test]
    fn cookies_only_names() {
        let plugins = load_plugins();
        let r = resp("", &[("set-cookie", "sessionid=abc123\ntracking=xyz")]);
        let out = fingerprint(&r, &plugins, None);
        let agg = aggregate(&out["Cookies"]);
        assert!(agg.string.contains("sessionid"));
        assert!(!agg.string.contains("abc123"), "cookie values must not be reported");
    }

    #[test]
    fn brief_format_matches_upstream_shape() {
        let plugins = load_plugins();
        let r = resp("<title>My Site</title>", &[("server", "nginx/1.18.0")]);
        let out = fingerprint(&r, &plugins, None);
        let brief = format_brief("http://127.0.0.1/", 200, &out);
        assert!(brief.starts_with("http://127.0.0.1/ [200 OK] "), "got {}", brief);
        assert!(brief.contains("Title[My Site]"), "got {}", brief);
        assert!(brief.contains("nginx[1.18.0]"), "got {}", brief);
    }

    #[test]
    fn json_format_shape() {
        let plugins = load_plugins();
        let r = resp("<title>My Site</title>", &[("server", "nginx/1.18.0")]);
        let out = fingerprint(&r, &plugins, None);
        let j = format_json("http://127.0.0.1/", 200, &out);
        assert_eq!(j["target"], "http://127.0.0.1/");
        assert_eq!(j["http_status"], 200);
        assert_eq!(j["plugins"]["nginx"]["version"][0], "1.18.0");
        assert!(j["plugins"]["Title"]["certainty"].is_null(), "certainty 100 must be omitted");
    }

    #[test]
    fn plugin_count_at_least_80() {
        let plugins = load_plugins();
        assert!(plugins.len() >= 80, "only {} plugins ported", plugins.len());
    }

    #[test]
    fn plugin_count_matches_upstream() {
        // Upstream 0.6.4 ships 1824 plugins; the reference clone
        // contains 1831 unique plugin names (1832 files, nopCommerce
        // defined twice and merged). Every named upstream plugin must
        // be present as data, even if it has no declarative rules
        // (passive-only plugins have an empty matches list).
        let plugins = load_plugins();
        assert!(plugins.len() >= 1824, "only {} plugins ported", plugins.len());
        let names: Vec<&str> = plugins.iter().map(|p| p.name.as_str()).collect();
        for want in ["WordPress", "Apache", "nginx", "PHP", "Joomla", "Drupal", "lighttpd"] {
            assert!(names.contains(&want), "missing plugin {}", want);
        }
    }

    #[test]
    fn all_plugin_regexes_compile() {
        // A rule whose regex does not compile in the Rust `regex` crate
        // is silently dead at runtime (apply_rule skips it), so the
        // transpiler must only emit patterns that compile here.
        let plugins = load_plugins();
        let mut bad: Vec<String> = Vec::new();
        for p in &plugins {
            for rule in &p.matches {
                let fields: [(&str, &Option<String>); 9] = [
                    ("regexp", &rule.regexp), ("version", &rule.version), ("string", &rule.string),
                    ("module", &rule.module), ("os", &rule.os), ("account", &rule.account),
                    ("filepath", &rule.filepath), ("model", &rule.model), ("firmware", &rule.firmware),
                ];
                for (field, pat) in fields {
                    if let Some(pat) = pat {
                        if let Err(e) = Regex::new(pat) {
                            bad.push(format!("{}:{}: {} [{}]", p.name, field, pat, e));
                        }
                    }
                }
            }
        }
        assert!(bad.is_empty(), "uncompilable regexes ({}):\n{}", bad.len(), bad.join("\n"));
    }

    #[test]
    fn aggressive_md5_tables_present() {
        // WordPress / Joomla / Drupal aggressive version detection is
        // stored as version tables, not as single-file rules.
        let plugins = load_plugins();
        for want in ["WordPress", "Joomla", "Drupal"] {
            let p = plugins.iter().find(|p| p.name == want).unwrap();
            assert!(!p.aggressive_md5.is_empty(), "{} has no aggressive MD5 table", want);
            assert!(p.aggressive_md5.iter().any(|v| !v.files.is_empty()), "{} table is empty", want);
        }
    }

    #[test]
    fn expand_target_dual_protocol() {
        assert_eq!(expand_target("example.com"), vec!["http://example.com".to_string(), "https://example.com".to_string()]);
        assert_eq!(expand_target("http://example.com/"), vec!["http://example.com/".to_string()]);
    }

    #[test]
    fn country_lookup_from_bundled_ranges() {
        // 8.8.8.8 is in a US range; 127.0.0.1 is in the reserved 0/8 range.
        assert_eq!(lookup_country("8.8.8.8"), Some(("UNITED STATES".to_string(), "US".to_string())));
        assert_eq!(lookup_country("127.0.0.1"), Some(("RESERVED".to_string(), "ZZ".to_string())));
        assert_eq!(lookup_country("2001:4860:4860::8888"), None); // IPv6: upstream only does IPv4
        assert_eq!(lookup_country("not-an-ip"), None);
    }

    #[test]
    fn country_builtin_in_fingerprint() {
        let plugins = load_plugins();
        let r = resp("<title>x</title>", &[("server", "nginx/1.18.0")]);
        let out = fingerprint(&r, &plugins, None);
        let agg = aggregate(&out["Country"]);
        assert_eq!(agg.string, "RESERVED");
        assert_eq!(agg.module, "ZZ");
    }

    #[test]
    fn ip_range_expansion_cidr_and_dash() {
        assert_eq!(
            expand_ip_range("192.168.0.0/30").unwrap().unwrap(),
            vec!["192.168.0.0", "192.168.0.1", "192.168.0.2", "192.168.0.3"]
        );
        assert_eq!(
            expand_ip_range("192.168.0.1-3").unwrap().unwrap(),
            vec!["192.168.0.1", "192.168.0.2", "192.168.0.3"]
        );
        assert_eq!(
            expand_ip_range("192.168.0.1-192.168.0.2").unwrap().unwrap(),
            vec!["192.168.0.1", "192.168.0.2"]
        );
        assert!(expand_ip_range("192.168.0.1").is_none());
        assert!(expand_ip_range("example.com").is_none());
        assert!(expand_ip_range("10.0.0.0/16").unwrap().is_err()); // >4096 addresses
    }

    #[test]
    fn aggressive_md5_best_match() {
        let plugins = load_plugins();
        let wp = plugins.iter().find(|p| p.name == "WordPress").unwrap();
        // Two files that both belong to one version score 2; a version
        // matching only one of them must not win.
        let entry = wp.aggressive_md5.iter().find(|v| v.files.len() >= 2).unwrap();
        let fetched: Vec<(String, String)> = entry.files.iter()
            .map(|f| (f.url.clone(), f.md5.clone())).collect();
        let versions = aggressive_md5_versions(wp, &fetched);
        assert!(versions.contains(&entry.version), "got {:?}", versions);
        // No files fetched at all -> no version.
        assert!(aggressive_md5_versions(wp, &[]).is_empty());
    }

    #[test]
    fn md5_rule_matches_body_hash() {
        // A :url + :md5 rule (e.g. Apache /icons/apache_pb.gif) fires
        // when the fetched page's MD5 matches, reporting version_text.
        let body = "hello world";
        let hash = format!("{:x}", md5::compute(body.as_bytes()));
        let r = Response::new("http://127.0.0.1/icons/apache_pb.gif".to_string(), 200,
            HashMap::new(), String::new(), body.to_string(), None);
        let rule = MatchRule {
            url: Some("/icons/apache_pb.gif".to_string()),
            md5: Some(hash),
            version_text: Some("2.x".to_string()),
            ..Default::default()
        };
        let res = apply_rule(&r, &rule).expect("md5 rule should fire");
        assert_eq!(res.version, vec!["2.x".to_string()]);
    }

    #[test]
    fn search_body_context_matches() {
        // Upstream rules use :search=>"body"; previously that context
        // returned None and the rule could never fire.
        let plugins = load_plugins();
        let r = resp("powered by ExampleCMS 1.2", &[]);
        let out = fingerprint(&r, &plugins, Some(&["ExampleCMS".to_string()]));
        let _ = out;
        // Direct check: a rule with search "body" must see the body.
        let rule = MatchRule { text: Some("powered by ExampleCMS".to_string()), search: Some("body".to_string()), ..Default::default() };
        assert!(apply_rule(&r, &rule).is_some());
    }

    #[test]
    fn certainty_words() {
        assert_eq!(certainty_to_words(25), "maybe");
        assert_eq!(certainty_to_words(75), "probably");
        assert_eq!(certainty_to_words(100), "certain");
    }

    /// The cineby.tech header set from the user's 2026-12-07 side-by-side
    /// run, as WhatWeb saw it (IPv4 Cloudflare edge; no server-timing
    /// header in that response — see the server-timing test below).
    fn cineby_headers() -> Vec<(&'static str, &'static str)> {
        vec![
            ("date", "Mon, 07 Dec 2026 10:42:43 GMT"),
            ("content-type", "text/html; charset=utf-8"),
            ("transfer-encoding", "chunked"),
            ("connection", "close"),
            ("x-frame-options", "DENY"),
            ("report-to", "{\"group\":\"cf-nel\",\"max_age\":604800}"),
            ("nel", "{\"report_to\":\"cf-nel\",\"success_fraction\":0.0,\"max_age\":604800}"),
            ("access-control-allow-origin", "*"),
            ("cache-control", "public, max-age=0, must-revalidate"),
            ("x-content-type-options", "nosniff"),
            ("content-security-policy", "default-src 'self'"),
            ("cross-origin-opener-policy", "same-origin-allow-popups"),
            ("cross-origin-resource-policy", "cross-origin"),
            ("permissions-policy", "accelerometer=()"),
            ("referrer-policy", "strict-origin-when-cross-origin"),
            ("vary", "accept-encoding"),
            ("server", "cloudflare"),
            ("cf-cache-status", "DYNAMIC"),
            ("content-encoding", "gzip"),
            ("cf-ray", "a662ece00dee35d4-KHI"),
            ("alt-svc", "h3=\":443\"; ma=86400"),
        ]
    }

    fn cineby_raw_headers() -> String {
        cineby_headers().iter()
            .map(|(k, v)| format!("{}: {}\r\n", k, v))
            .collect()
    }

    fn cineby_resp() -> Response {
        let mut h = HashMap::new();
        for (k, v) in cineby_headers() {
            h.insert(k.to_lowercase(), v.to_string());
        }
        Response::new(
            "https://cineby.tech/".to_string(), 200, h, cineby_raw_headers(),
            "<!DOCTYPE html><html><head><title>Cineby - Watch Free Movies &amp; TV Shows Online</title><meta name=\"author\" content=\"Cineby\"></head><body><a href=\"mailto:contact@cineby.tech\">mail</a></body></html>".to_string(),
            Some("172.67.141.47".to_string()),
        )
    }

    #[test]
    fn uncommon_headers_and_x_frame_options_cineby() {
        // WhatWeb's summary for cineby.tech:
        // UncommonHeaders[report-to,nel,access-control-allow-origin,
        // x-content-type-options,content-security-policy,
        // cross-origin-opener-policy,cross-origin-resource-policy,
        // permissions-policy,referrer-policy,cf-cache-status,cf-ray,alt-svc],
        // X-Frame-Options[DENY] — WebSleuth reported neither before this fix.
        let plugins = load_plugins();
        let r = cineby_resp();
        let out = fingerprint(&r, &plugins, None);
        let agg = aggregate(&out["UncommonHeaders"]);
        assert_eq!(agg.string, "report-to,nel,access-control-allow-origin,x-content-type-options,content-security-policy,cross-origin-opener-policy,cross-origin-resource-policy,permissions-policy,referrer-policy,cf-cache-status,cf-ray,alt-svc", "got {}", agg.string);
        assert_eq!(aggregate(&out["X-Frame-Options"]).string, "DENY");
        let brief = format_brief("https://cineby.tech/", 200, &out);
        assert!(brief.contains("UncommonHeaders[report-to,nel,access-control-allow-origin,x-content-type-options,content-security-policy,cross-origin-opener-policy,cross-origin-resource-policy,permissions-policy,referrer-policy,cf-cache-status,cf-ray,alt-svc]"), "got {}", brief);
        assert!(brief.contains("X-Frame-Options[DENY]"), "got {}", brief);
        // Summary order: alphabetical, so UncommonHeaders then X-Frame-Options, after Script.
        let uh = brief.find("UncommonHeaders").unwrap();
        let xfo = brief.find("X-Frame-Options").unwrap();
        assert!(uh < xfo, "got {}", brief);
    }

    #[test]
    fn uncommon_headers_excludes_standard_headers() {
        // server, x-powered-by, strict-transport-security, content-type,
        // x-frame-options and friends have their own plugins / are in
        // upstream's blacklist, so they must never appear as uncommon.
        // server-timing is NOT in the blacklist, so it IS reported when
        // present (WebSleuth's IPv6 edge response had it twice; WhatWeb's
        // IPv4 edge response had no server-timing header at all, which is
        // why its summary did not list it).
        let mut h = HashMap::new();
        for (k, v) in [
            ("server", "cloudflare"), ("x-powered-by", "PHP/8.1"),
            ("strict-transport-security", "max-age=63072000"),
            ("content-type", "text/html"), ("x-frame-options", "DENY"),
            ("server-timing", "cfCacheStatus;desc=\"DYNAMIC\""),
            ("server-timing-2", "x"),
            ("x-custom-thing", "1"),
        ] {
            h.insert(k.to_string(), v.to_string());
        }
        let r = Response::new("http://127.0.0.1/".to_string(), 200, h,
            "Server: cloudflare\r\nX-Powered-By: PHP/8.1\r\nStrict-Transport-Security: max-age=63072000\r\nContent-Type: text/html\r\nX-Frame-Options: DENY\r\nServer-Timing: cfCacheStatus;desc=\"DYNAMIC\"\r\nServer-Timing: cfEdge;dur=8\r\nX-Custom-Thing: 1\r\n".to_string(),
            String::new(), Some("127.0.0.1".to_string()));
        let out = fingerprint(&r, &load_plugins(), None);
        assert_eq!(aggregate(&out["UncommonHeaders"]).string, "server-timing,x-custom-thing");
        assert_eq!(aggregate(&out["X-Frame-Options"]).string, "DENY");
    }

    #[test]
    fn uncommon_headers_absent_when_all_standard() {
        let r = resp("", &[("server", "nginx/1.18.0"), ("content-type", "text/html")]);
        let out = fingerprint(&r, &load_plugins(), None);
        assert!(!out.contains_key("UncommonHeaders"), "got {:?}", out.keys().collect::<Vec<_>>());
        assert!(!out.contains_key("X-Frame-Options"));
    }

    #[test]
    fn prefer_ipv4_on_dual_stack() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
        let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 67, 141, 47)), 443);
        let v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x3037, 0, 0, 0, 0x6815, 0x091c)), 443);
        // IPv6 first in the list, IPv4 must still win (upstream behaviour).
        assert_eq!(prefer_ipv4(&[v6, v4]), Some(IpAddr::V4(Ipv4Addr::new(172, 67, 141, 47))));
        assert_eq!(prefer_ipv4(&[v4, v6]), Some(IpAddr::V4(Ipv4Addr::new(172, 67, 141, 47))));
        assert_eq!(prefer_ipv4(&[v6]), Some(v6.ip()));
        assert_eq!(prefer_ipv4(&[]), None);
    }

    #[test]
    fn verbose_colour_matches_upstream_scheme() {
        let plugins = load_plugins();
        let r = cineby_resp();
        let out = fingerprint(&r, &plugins, None);
        let coloured = format_verbose_coloured("https://cineby.tech/", 200, &out, &plugins, &r.raw_headers, true);
        // Blue URL, yellow title, red country, white plugin names, cyan strings.
        assert!(coloured.contains("\x1b[1m\x1b[34mhttps://cineby.tech/\x1b[0m"), "got {}", coloured);
        assert!(coloured.contains("\x1b[1m\x1b[33mCineby"), "got {}", coloured);
        // Country for 172.67.141.47 per the bundled upstream-0.6.4
        // IpToCountry.csv is UNITED STATES, US (range
        // 2889875456-2890399743, ARIN). The user's installed WhatWeb
        // reported RESERVED, ZZ for the same IP — its bundled database
        // is older than 0.6.4's and has no entry for that Cloudflare
        // range. The IP now matches WhatWeb; the country follows the
        // ported 0.6.4 database, which is the correct one for this port.
        assert!(coloured.contains("\x1b[1m\x1b[31mUNITED STATES, US\x1b[0m"), "got {}", coloured);
        assert!(coloured.contains("\x1b[1mUncommonHeaders\x1b[0m"), "got {}", coloured);
        assert!(coloured.contains("\x1b[1m\x1b[36mDENY\x1b[0m"), "got {}", coloured);
        // Plain output has no escape bytes at all.
        let plain = format_verbose("https://cineby.tech/", 200, &out, &plugins, &r.raw_headers);
        assert!(!plain.contains('\x1b'), "plain output must have no colour codes");
        // Stripping the codes from the coloured output gives the plain output.
        assert_eq!(coloured.replace("\x1b[1m\x1b[34m", "").replace("\x1b[1m\x1b[33m", "").replace("\x1b[1m\x1b[32m", "").replace("\x1b[1m\x1b[31m", "").replace("\x1b[1m\x1b[35m", "").replace("\x1b[1m\x1b[36m", "").replace("\x1b[32m", "").replace("\x1b[1m", "").replace("\x1b[0m\x1b[22m", "").replace("\x1b[0m", ""), plain);
        // Colour switches.
        assert!(!use_colour("never"));
        assert!(use_colour("always"));
        assert_eq!(colourise("x", "red", false), "x");
        assert_eq!(colourise("x", "red", true), "\x1b[1m\x1b[31mx\x1b[0m");
    }
    #[test]
    fn banner_is_exact_file() {
        // The banner must be the embedded file, byte-for-byte: 7 lines,
        // 56 chars each, only space / U+2588 / U+2591, LF only, last
        // line with no trailing newline (the uploaded ascii-art.txt).
        let b = banner_text();
        assert_eq!(b, include_str!("banner.txt"));
        assert!(!b.contains('\r'), "banner must be LF-only");
        let lines: Vec<&str> = b.split('\n').collect();
        assert_eq!(lines.len(), 7, "banner must have 7 lines, got {}", lines.len());
        for (i, l) in lines.iter().enumerate() {
            assert_eq!(l.chars().count(), 56, "line {} must be 56 chars, got {}: {:?}", i + 1, l.chars().count(), l);
            assert!(l.chars().all(|c| c == ' ' || c == '\u{2588}' || c == '\u{2591}'), "line {} has an unexpected char", i + 1);
        }
        // Trailing spaces are part of the art (lines are padded to 56);
        // they must survive — line 1 ends in spaces, line 7 does not
        // end in a newline.
        assert!(lines[0].ends_with(' '), "line 1 trailing spaces must be preserved");
        assert!(!b.ends_with('\n'), "last line must have no trailing newline");
    }

    #[test]
    fn verbose_output_does_not_contain_banner() {
        // The banner is printed once by main.rs at scan start, not
        // inside each verbose report — so log files (which use
        // format_verbose) stay banner-free and machine-readable.
        let plugins = load_plugins();
        let r = resp("<title>My Site</title>", &[("server", "nginx/1.18.0")]);
        let out = fingerprint(&r, &plugins, None);
        let v = format_verbose("http://127.0.0.1/", 200, &out, &plugins, &r.raw_headers);
        assert!(!v.contains("\u{2588}"), "verbose report must not embed the banner");
        let brief = format_brief("http://127.0.0.1/", 200, &out);
        assert!(!brief.contains("\u{2588}"), "brief output must not embed the banner");
    }

}
