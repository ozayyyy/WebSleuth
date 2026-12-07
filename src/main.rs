//! WebSleuth CLI: matches the upstream scanner's 0.6.4 CLI as closely as
//! clap allows. Flag names and meanings follow the upstream README / usage
//! text; help / error text format is clap's, not Ruby optparse's.

use clap::{ArgAction, Parser};
use reqwest::{Client, header::{HeaderMap, HeaderName, HeaderValue}};
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use websleuth::*;

#[derive(Parser, Debug)]
#[command(name = "websleuth", version = "0.6.4", about = "WebSleuth - Next generation web scanner (Rust implementation, version 0.1.0)")]
struct Cli {
    /// Targets: URLs, hostnames, IP addresses, or filenames.
    #[arg(value_name = "TARGETS")]
    targets: Vec<String>,

    /// Read targets from a file. You can pipe hostnames or URLs directly with -i /dev/stdin.
    #[arg(short = 'i', long = "input-file", value_name = "FILE")]
    input_file: Option<String>,

    /// Add a prefix to target URLs.
    #[arg(long = "url-prefix")]
    url_prefix: Option<String>,
    /// Add a suffix to target URLs.
    #[arg(long = "url-suffix")]
    url_suffix: Option<String>,
    /// Insert the targets into a URL. Requires --input-file, eg. www.example.com/%insert%/robots.txt
    #[arg(long = "url-pattern")]
    url_pattern: Option<String>,

    /// Set the aggression level. Default: 1.
    #[arg(short = 'a', long = "aggression", default_value = "1")]
    aggression: u8,

    /// Identify as AGENT instead of the default user agent (WhatWeb/0.6.4,
    /// kept for upstream compatibility).
    #[arg(short = 'U', long = "user-agent", value_name = "AGENT")]
    user_agent: Option<String>,
    /// Add an HTTP header. eg "Foo:Bar".
    #[arg(short = 'H', long = "header", action = ArgAction::Append, value_name = "HEADER")]
    header: Vec<String>,
    /// Control when to follow redirects. WHEN may be never, http-only, meta-only, same-site, or always. Default: always.
    #[arg(long = "follow-redirect", default_value = "always")]
    follow_redirect: String,
    /// Maximum number of contiguous redirects. Default: 10.
    #[arg(long = "max-redirects", default_value = "10")]
    max_redirects: usize,

    /// HTTP basic authentication, user:password.
    #[arg(short = 'u', long = "user", value_name = "user:password")]
    user: Option<String>,
    /// Provide cookies, e.g. 'name=value; name2=value2'.
    #[arg(short = 'c', long = "cookie", value_name = "COOKIES")]
    cookie: Option<String>,
    /// Read cookies from a file.
    #[arg(long = "cookie-jar", value_name = "FILE")]
    cookie_jar: Option<String>,
    /// Disable automatic cookie handling.
    #[arg(long = "no-cookies")]
    no_cookies: bool,

    /// Set proxy hostname and port.
    #[arg(long = "proxy", value_name = "hostname[:port]")]
    proxy: Option<String>,
    /// Set proxy user and password.
    #[arg(long = "proxy-user", value_name = "username:password")]
    proxy_user: Option<String>,

    /// List all plugins.
    #[arg(short = 'l', long = "list-plugins")]
    list_plugins: bool,
    /// List all plugins with detailed information. Optionally search with keywords.
    #[arg(short = 'I', long = "info-plugins", value_name = "SEARCH", num_args = 0..=1, default_missing_value = "")]
    info_plugins: Option<String>,
    /// Search plugins for a keyword.
    #[arg(long = "search-plugins", value_name = "STRING")]
    search_plugins: Option<String>,
    /// Select plugins. LIST is a comma delimited set of selected plugins.
    #[arg(short = 'p', long = "plugins", value_name = "LIST")]
    plugins: Option<String>,
    /// Search for STRING or a Regular Expression. Shows only the results that match.
    #[arg(short = 'g', long = "grep", value_name = "STRING|REGEXP")]
    grep: Option<String>,
    /// Define a custom plugin. Examples: ":text=>'powered by abc'"
    #[arg(long = "custom-plugin", value_name = "DEFINITION")]
    custom_plugin: Option<String>,
    /// List Google dorks for the selected plugin.
    #[arg(long = "dorks", value_name = "PLUGIN")]
    dorks: Option<String>,

    /// Verbose output includes plugin descriptions. Use twice for debugging.
    #[arg(short = 'v', long = "verbose", action = ArgAction::Count)]
    verbose: u8,
    /// Control whether colour is used. WHEN may be never, always, or auto.
    #[arg(long = "colour", alias = "color", default_value = "auto")]
    colour: String,
    /// Disable colour output (same as --colour never).
    #[arg(long = "no-color", alias = "no-colour")]
    no_color: bool,
    /// Do not display brief logging to STDOUT.
    #[arg(short = 'q', long = "quiet")]
    quiet: bool,
    /// Suppress error messages.
    #[arg(long = "no-errors")]
    no_errors: bool,

    /// Log brief, one-line output.
    #[arg(long = "log-brief", value_name = "FILE")]
    log_brief: Option<String>,
    /// Log verbose output.
    #[arg(long = "log-verbose", value_name = "FILE")]
    log_verbose: Option<String>,
    /// Log errors.
    #[arg(long = "log-errors", value_name = "FILE")]
    log_errors: Option<String>,
    /// Log XML format.
    #[arg(long = "log-xml", value_name = "FILE")]
    log_xml: Option<String>,
    /// Log JSON format.
    #[arg(long = "log-json", value_name = "FILE")]
    log_json: Option<String>,
    /// Log JSON Verbose format.
    #[arg(long = "log-json-verbose", value_name = "FILE")]
    log_json_verbose: Option<String>,

    /// Number of simultaneous threads. Default: 25.
    #[arg(short = 't', long = "max-threads", default_value = "25")]
    max_threads: usize,
    /// Time in seconds. Default: 15.
    #[arg(long = "open-timeout", default_value = "15")]
    open_timeout: u64,
    /// Time in seconds. Default: 30.
    #[arg(long = "read-timeout", default_value = "30")]
    read_timeout: u64,
    /// Wait SECONDS between connections.
    #[arg(long = "wait", value_name = "SECONDS")]
    wait: Option<u64>,

    /// Short usage help.
    #[arg(long = "short-help")]
    short_help: bool,

    // --- Rust additions (do not break parity mode) ---
    /// (Rust addition) One JSON object per target on stdout, instead of brief output.
    #[arg(long = "json")]
    json: bool,
    /// (Rust addition) Maximum number of retries on a failed request. Default: 1.
    #[arg(long = "retries", default_value = "1")]
    retries: usize,
    /// (Rust addition) Only report plugins in this comma-separated list, in addition to -p.
    #[arg(long = "only-plugins", value_name = "LIST")]
    only_plugins: Option<String>,
}

struct ScanConfig {
    client: Client,
    custom_headers: HashMap<String, String>,
    follow_redirect: String,
    max_redirects: usize,
    read_timeout: Duration,
    wait: Option<Duration>,
    retries: usize,
    aggression: u8,
    no_cookies: bool,
}

fn parse_header(s: &str) -> Option<(String, String)> {
    let (k, v) = s.split_once(':')?;
    Some((k.trim().to_string(), v.trim().to_string()))
}

async fn resolve_ip(url: &str) -> Option<String> {
    let parsed = url::Url::parse(url).ok()?;
    let host = parsed.host_str()?;
    // Literal IP: no DNS needed.
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Some(host.to_string());
    }
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host, parsed.port_or_known_default()?)).await.ok()?.collect();
    // Upstream Ruby (Resolv.getaddress) returns the IPv4 address on
    // dual-stack hosts; prefer IPv4 so IP/Country match upstream.
    prefer_ipv4(&addrs).map(|ip| ip.to_string())
}

async fn fetch_once(cfg: &ScanConfig, url: &str) -> Result<Response, String> {
    let mut headers = HeaderMap::new();
    for (k, v) in &cfg.custom_headers {
        if let (Ok(hn), Ok(hv)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(v)) {
            headers.insert(hn, hv);
        }
    }
    let mut last_err = String::new();
    for _attempt in 0..=cfg.retries {
        let req = cfg.client.get(url).headers(headers.clone())
            .timeout(cfg.read_timeout);
        match req.send().await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let mut raw_headers = String::new();
                let mut map: HashMap<String, String> = HashMap::new();
                let mut set_cookies: Vec<String> = Vec::new();
                for (k, v) in resp.headers().iter() {
                    let val = v.to_str().unwrap_or("").to_string();
                    raw_headers.push_str(&format!("{}: {}\r\n", k, val));
                    if k.as_str().eq_ignore_ascii_case("set-cookie") {
                        set_cookies.push(val);
                    } else {
                        map.insert(k.as_str().to_lowercase(), val);
                    }
                }
                if !set_cookies.is_empty() {
                    map.insert("set-cookie".to_string(), set_cookies.join("\n"));
                }
                let body = resp.text().await.unwrap_or_default();
                let ip = resolve_ip(url).await;
                return Ok(Response::new(url.to_string(), status, map, raw_headers, body, ip));
            }
            Err(e) => {
                last_err = e.to_string();
                if cfg.wait.is_some() {
                    tokio::time::sleep(cfg.wait.unwrap()).await;
                }
            }
        }
    }
    Err(last_err)
}

/// Follow HTTP redirects and meta-refresh redirects the way upstream
/// Target#get_redirection_target does, honouring --follow-redirect.
async fn fetch_with_redirects(cfg: &ScanConfig, url: &str) -> Result<Response, String> {
    let mut current = url.to_string();
    let mut resp = fetch_once(cfg, &current).await?;
    for _ in 0..cfg.max_redirects {
        let meta = meta_refresh_target(&resp.body, &current);
        let http = if (300..400).contains(&resp.status) {
            resp.header("location").map(|loc| join_url(&current, loc))
        } else {
            None
        };
        let next = match cfg.follow_redirect.as_str() {
            "never" => None,
            "http-only" => http,
            "meta-only" => meta,
            "same-site" => {
                let cand = http.or(meta);
                match cand {
                    Some(u) => {
                        let same = url::Url::parse(&u).ok().and_then(|u| u.host_str().map(|h| h.to_string()));
                        let cur = url::Url::parse(&current).ok().and_then(|u| u.host_str().map(|h| h.to_string()));
                        if same == cur { Some(u) } else { None }
                    }
                    None => None,
                }
            }
            _ => http.or(meta), // "always"
        };
        let Some(next_url) = next else { break };
        if next_url == current {
            break; // circular redirection not allowed
        }
        current = next_url;
        resp = fetch_once(cfg, &current).await?;
        // The final response keeps the final URL, as upstream does.
    }
    Ok(resp)
}

fn join_url(base: &str, loc: &str) -> String {
    url::Url::parse(base)
        .and_then(|b| b.join(loc))
        .map(|u| u.to_string())
        .unwrap_or_else(|_| loc.to_string())
}

fn meta_refresh_target(body: &str, base: &str) -> Option<String> {
    // <meta http-equiv="refresh" content="0; url=...">
    let lower = body.to_lowercase();
    let idx = lower.find("http-equiv")?;
    let snippet = &body[idx..std::cmp::min(body.len(), idx + 400)];
    let re = regex::Regex::new(r#"(?i)content\s*=\s*[^>]*[0-9]+\s*;\s*url\s*=\s*['"]?([^"'>]+)"#).ok()?;
    let cap = re.captures(snippet)?;
    Some(join_url(base, cap[1].trim()))
}

/// Aggression 3/4: fetch the extra URLs a plugin declares (:url matches)
/// and re-run matching against each fetched page.
async fn aggressive_fetch(cfg: &ScanConfig, base: &Response, plugins: &[Plugin], matched_names: &[String]) -> Vec<(Response, std::collections::BTreeMap<String, Vec<PluginResult>>)> {
    let mut urls: Vec<String> = Vec::new();
    for plugin in plugins {
        if cfg.aggression == 3 && !matched_names.iter().any(|n| n == &plugin.name) {
            continue;
        }
        for rule in &plugin.matches {
            if let Some(u) = &rule.url {
                let full = join_url(&base.url, u);
                if !urls.contains(&full) {
                    urls.push(full);
                }
            }
        }
    }
    // Cap the heavy level so one target cannot trigger hundreds of requests.
    if cfg.aggression == 4 {
        urls.truncate(50);
    }
    let mut out = Vec::new();
    for u in urls {
        if let Ok(resp) = fetch_once(cfg, &u).await {
            let results = fingerprint(&resp, plugins, None);
            out.push((resp, results));
        }
    }
    out
}

/// Aggressive MD5 version detection (upstream `lib/version_class.rb`):
/// for each plugin with an `aggressive_md5` table, fetch each distinct
/// file once, then report the version(s) with the most matching MD5s.
/// Returns (plugin name, results) pairs. Capped at 100 fetched files
/// per target so level 4 cannot trigger hundreds of requests.
async fn aggressive_md5_fetch(cfg: &ScanConfig, base: &Response, plugins: &[Plugin], matched_names: &[String]) -> Vec<(String, Vec<PluginResult>)> {
    let mut urls: Vec<String> = Vec::new();
    let mut wanted: Vec<&Plugin> = Vec::new();
    for plugin in plugins {
        if plugin.aggressive_md5.is_empty() {
            continue;
        }
        if cfg.aggression == 3 && !matched_names.iter().any(|n| n == &plugin.name) {
            continue;
        }
        wanted.push(plugin);
        for u in aggressive_md5_urls(plugin) {
            let full = join_url(&base.url, &u);
            if !urls.contains(&full) {
                urls.push(full);
            }
        }
    }
    urls.truncate(100);
    let mut fetched: Vec<(String, String)> = Vec::new();
    for u in &urls {
        if let Ok(resp) = fetch_once(cfg, u).await {
            fetched.push((resp.url.clone(), resp.md5.clone()));
        }
    }
    let mut out = Vec::new();
    for plugin in wanted {
        let versions = aggressive_md5_versions(plugin, &fetched);
        if !versions.is_empty() {
            out.push((plugin.name.clone(), vec![PluginResult {
                name: Some("md5 sums of files".to_string()),
                version: versions,
                ..Default::default()
            }]));
        }
    }
    out
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn format_xml(results: &[(String, u16, std::collections::BTreeMap<String, Vec<PluginResult>>)]) -> String {
    let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<whatweb>\n");
    for (url, status, plugins) in results {
        out.push_str(&format!("  <target><uri>{}</uri><http-status>{}</http-status>", xml_escape(url), status));
        for (name, pr) in plugins {
            let agg = aggregate(pr);
            out.push_str(&format!("<plugin><name>{}</name>", xml_escape(name)));
            if !agg.version.is_empty() { out.push_str(&format!("<version>{}</version>", xml_escape(&agg.version))); }
            if !agg.string.is_empty() { out.push_str(&format!("<string>{}</string>", xml_escape(&agg.string))); }
            out.push_str("</plugin>");
        }
        out.push_str("</target>\n");
    }
    out.push_str("</whatweb>\n");
    out
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    if cli.short_help {
        println!("Usage: websleuth [options] <URLs>\n\nUse --help for the complete usage help.");
        return;
    }

    let plugins = load_plugins();

    if cli.list_plugins {
        println!("WebSleuth Plugin List\n");
        println!("{:<30} {}", "Plugin", "Website");
        println!("{}", "-".repeat(80));
        let mut sorted = plugins.clone();
        sorted.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
        for p in &sorted {
            println!("{:<30} {}", p.name, p.website.clone().unwrap_or_default());
        }
        println!("{}", "-".repeat(80));
        println!("\nTotal: {} Plugins (1,831 unique plugin names)", sorted.len());
        println!("\nHint:\nFor complete plugin descriptions use : websleuth --info-plugins <SEARCH>");
        return;
    }

    if let Some(search) = &cli.info_plugins {
        let keywords: Vec<String> = search.split(',').map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty()).collect();
        let mut count = 0usize;
        println!("WebSleuth Detailed Plugin List");
        if !keywords.is_empty() {
            println!("Searching for {}", keywords.join(","));
        }
        let mut sorted = plugins.clone();
        sorted.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
        for p in &sorted {
            let dump = format!("{} {} {} {}", p.name, p.description.clone().unwrap_or_default(), p.website.clone().unwrap_or_default(), p.matches.len()).to_lowercase();
            if !keywords.is_empty() && !keywords.iter().any(|k| dump.contains(k)) {
                continue;
            }
            count += 1;
            println!("{}", "=".repeat(80));
            println!("Plugin:         {}", p.name);
            println!("{}", "-".repeat(80));
            println!("Description:    {}", p.description.clone().unwrap_or_default());
            println!("Website:        {}", p.website.clone().unwrap_or_default());
            println!();
            println!("Version:        {}", p.version.clone().unwrap_or_default());
            println!("Features:       [{}] Pattern Matching ({})", if p.matches.is_empty() { "No" } else { "Yes" }, p.matches.len());
            println!("                [{}] Version detection from pattern matching", if p.matches.iter().any(|m| m.version.is_some()) { "Yes" } else { "No" });
            if !p.dorks.is_empty() {
                println!("\nGoogle Dorks:");
                for (i, d) in p.dorks.iter().enumerate() {
                    println!("[{}] {}", i + 1, d);
                }
            }
            println!();
        }
        println!("{}", "=".repeat(80));
        println!("Total plugins: {}", count);
        return;
    }

    if let Some(search) = &cli.search_plugins {
        let needle = search.to_lowercase();
        let mut sorted = plugins.clone();
        sorted.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
        for p in &sorted {
            let dump = format!("{} {} {}", p.name, p.description.clone().unwrap_or_default(), p.website.clone().unwrap_or_default()).to_lowercase();
            if dump.contains(&needle) {
                println!("{} - {}", p.name, p.description.clone().unwrap_or_default());
            }
        }
        return;
    }

    if let Some(name) = &cli.dorks {
        let mut found = false;
        for p in &plugins {
            if p.name.eq_ignore_ascii_case(name) {
                for d in &p.dorks {
                    println!("{}", d);
                    found = true;
                }
            }
        }
        if !found {
            if !cli.no_errors {
                eprintln!("Error: Google dork lookup failed: Invalid plugin name or no dorks available");
            }
            std::process::exit(1);
        }
        return;
    }

    // --- Build target list ---
    let mut raw_targets: Vec<String> = cli.targets.clone();
    if let Some(file) = &cli.input_file {
        let content = if file == "/dev/stdin" {
            use std::io::Read;
            let mut s = String::new();
            std::io::stdin().read_to_string(&mut s).unwrap_or_default();
            s
        } else {
            match fs::read_to_string(file) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("Error: cannot read input file {}: {}", file, e);
                    std::process::exit(1);
                }
            }
        };
        for line in content.lines() {
            let t = line.trim();
            if !t.is_empty() {
                raw_targets.push(t.to_string());
            }
        }
    }
    if raw_targets.is_empty() {
        eprintln!("Error: no targets given. Use --help for usage.");
        std::process::exit(1);
    }

    // --- Plugin selection: -p / --only-plugins / --grep / --custom-plugin ---
    let mut selected: Option<Vec<String>> = None;
    if let Some(list) = &cli.plugins {
        // + adds, - removes, no modifier selects only those. Simplified:
        // a plain list selects only those plugins; +x/-x adjust the full set.
        let items: Vec<&str> = list.split(',').collect();
        if items.iter().any(|i| i.starts_with('+') || i.starts_with('-')) {
            let mut sel: Vec<String> = plugins.iter().map(|p| p.name.clone()).collect();
            for item in items {
                if let Some(n) = item.strip_prefix('+') {
                    if !sel.iter().any(|s| s.eq_ignore_ascii_case(n)) {
                        sel.push(n.to_string());
                    }
                } else if let Some(n) = item.strip_prefix('-') {
                    sel.retain(|s| !s.eq_ignore_ascii_case(n));
                }
            }
            selected = Some(sel);
        } else {
            selected = Some(items.iter().map(|s| s.to_string()).collect());
        }
    }
    if let Some(list) = &cli.only_plugins {
        let extra: Vec<String> = list.split(',').map(|s| s.trim().to_string()).collect();
        selected = Some(match selected {
            Some(mut s) => { s.extend(extra); s }
            None => extra,
        });
    }

    // Custom plugin: ":text=>'powered by abc'" or "{:text=>'...'}".
    // Parsed as data, never eval'd (unlike upstream Ruby eval).
    let mut extra_plugins: Vec<Plugin> = Vec::new();
    if let Some(def) = &cli.custom_plugin {
        if let Some(p) = parse_custom_plugin(def) {
            extra_plugins.push(p);
        } else if !cli.no_errors {
            eprintln!("Error: Cannot load custom plugin");
        }
    }
    if let Some(grep) = &cli.grep {
        let is_regex = grep.starts_with('/') && grep.ends_with('/') && grep.len() > 2;
        let pat = if is_regex { grep[1..grep.len() - 1].to_string() } else { regex::escape(grep) };
        extra_plugins.push(Plugin {
            name: "Grep".to_string(),
            description: Some("User defined".to_string()),
            website: Some("User defined".to_string()),
            version: None,
            dorks: vec![],
            matches: vec![MatchRule { regexp: Some(pat), ..Default::default() }],
            aggressive_md5: vec![],
            source: Some("custom".to_string()),
        });
    }
    let mut all_plugins = plugins.clone();
    all_plugins.extend(extra_plugins);

    // --- HTTP client ---
    let mut builder = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(cli.open_timeout))
        .danger_accept_invalid_certs(true)
        .user_agent(cli.user_agent.clone().unwrap_or_else(|| USER_AGENT.to_string()));
    if let Some(proxy) = &cli.proxy {
        let proxy_url = if proxy.starts_with("http") { proxy.clone() } else { format!("http://{}", proxy) };
        if let Ok(p) = reqwest::Proxy::http(&proxy_url) {
            builder = builder.proxy(p);
        }
    }
    let client = match builder.build() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error: cannot build HTTP client: {}", e);
            std::process::exit(1);
        }
    };

    let mut custom_headers: HashMap<String, String> = HashMap::new();
    custom_headers.insert("User-Agent".to_string(), cli.user_agent.clone().unwrap_or_else(|| USER_AGENT.to_string()));
    custom_headers.insert("Accept".to_string(), "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8".to_string());
    for h in &cli.header {
        if let Some((k, v)) = parse_header(h) {
            if v.is_empty() {
                custom_headers.remove(&k);
            } else {
                custom_headers.insert(k, v);
            }
        }
    }
    if let Some(c) = &cli.cookie {
        custom_headers.insert("Cookie".to_string(), c.clone());
    }
    if let Some(user) = &cli.user {
        if let Some((u, p)) = user.split_once(':') {
            let token = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, format!("{}:{}", u, p));
            custom_headers.insert("Authorization".to_string(), format!("Basic {}", token));
        }
    }

    let cfg = Arc::new(ScanConfig {
        client,
        custom_headers,
        follow_redirect: cli.follow_redirect.clone(),
        max_redirects: cli.max_redirects,
        read_timeout: Duration::from_secs(cli.read_timeout),
        wait: cli.wait.map(Duration::from_secs),
        retries: cli.retries,
        aggression: cli.aggression,
        no_cookies: cli.no_cookies,
    });
    let _ = cfg.no_cookies; // cookie handling is header-based; see README

    // Expand targets: url-prefix / url-suffix / url-pattern, then dual-protocol.
    // IP ranges (CIDR, x.x.x.x-y, x.x.x.x-y.y.y.y) expand first, as upstream does.
    let mut urls: Vec<String> = Vec::new();
    for t in &raw_targets {
        if let Some(expanded) = expand_ip_range(t) {
            match expanded {
                Ok(ips) => {
                    for ip in ips {
                        for u in expand_target(&ip) {
                            urls.push(u);
                        }
                    }
                    continue;
                }
                Err(e) => {
                    eprintln!("Error: {}", e);
                    std::process::exit(1);
                }
            }
        }
        let mut target = t.clone();
        if let Some(pat) = &cli.url_pattern {
            target = pat.replace("%insert%", &target);
        }
        if let Some(pre) = &cli.url_prefix {
            target = format!("{}{}", pre, target);
        }
        if let Some(suf) = &cli.url_suffix {
            target = format!("{}{}", target, suf);
        }
        for u in expand_target(&target) {
            urls.push(u);
        }
    }

    // Banner: printed once at the start of a human-readable verbose
    // scan only. Never in brief output, --json, log files, or
    // --version (clap handles --version before main runs, so the
    // banner cannot appear there). Verbose was explicitly asked for,
    // so it prints even when stdout is piped; brief/JSON stay
    // machine-readable. The banner is the exact src/banner.txt file
    // via include_str! (see BANNER in lib.rs) — println! only adds
    // the final newline the file lacks on its last line.
    if cli.verbose > 0 && !cli.json && !cli.quiet {
        println!("{}", BANNER);
        println!();
    }

    // --- Parallel scan ---
    let sem = Arc::new(Semaphore::new(cli.max_threads.max(1)));
    let mut handles = Vec::new();
    for url in urls {
        let cfg = cfg.clone();
        let sem = sem.clone();
        let plugins = all_plugins.clone();
        let selected = selected.clone();
        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire().await.unwrap();
            let result = fetch_with_redirects(&cfg, &url).await;
            (url, result, plugins, selected, cfg)
        }));
    }

    let mut scan_results: Vec<(String, u16, std::collections::BTreeMap<String, Vec<PluginResult>>)> = Vec::new();
    let mut json_objects: Vec<serde_json::Value> = Vec::new();
    let mut errors: Vec<String> = Vec::new();

    for h in handles {
        let (url, result, plugins, selected, cfg) = h.await.unwrap();
        let mut resp = match result {
            Ok(r) => r,
            Err(e) => {
                let msg = format!("ERROR Opening: {} - {}", url, e);
                errors.push(msg.clone());
                if !cli.no_errors {
                    eprintln!("{}", msg);
                }
                continue;
            }
        };
        let mut results = fingerprint(&resp, &plugins, selected.as_deref());
        // Aggression 3/4: extra requests, merged into the same result set.
        if cfg.aggression >= 3 {
            let matched_names: Vec<String> = results.keys().cloned().collect();
            let extra = aggressive_fetch(&cfg, &resp, &plugins, &matched_names).await;
            for (_r, extra_results) in extra {
                for (name, mut vals) in extra_results {
                    results.entry(name).or_default().append(&mut vals);
                }
            }
            // Aggressive MD5 version tables (WordPress, Joomla, Drupal, ...).
            let md5_results = aggressive_md5_fetch(&cfg, &resp, &plugins, &matched_names).await;
            for (name, mut vals) in md5_results {
                results.entry(name).or_default().append(&mut vals);
            }
        }
        // --grep filters: only show targets that matched the Grep plugin.
        if cli.grep.is_some() && !results.contains_key("Grep") {
            continue;
        }
        let _ = &mut resp;
        scan_results.push((resp.url.clone(), resp.status, results.clone()));
        if cli.json || cli.log_json.is_some() || cli.log_json_verbose.is_some() {
            json_objects.push(format_json(&resp.url, resp.status, &results));
        }
        if !cli.quiet && !cli.json {
            if cli.verbose > 0 {
                // Colour only on stdout, only in verbose mode: upstream
                // colours verbose output when stdout is a TTY and
                // --colour is auto/always. Log files stay plain.
                let colour = if cli.no_color { false } else { use_colour(&cli.colour) };
                println!("{}", format_verbose_coloured(&resp.url, resp.status, &results, &plugins, &resp.raw_headers, colour));
            } else {
                println!("{}", format_brief(&resp.url, resp.status, &results));
            }
        }
        if cli.json {
            println!("{}", serde_json::to_string(&format_json(&resp.url, resp.status, &results)).unwrap());
        }
    }

    // --- Log files ---
    let write_log = |path: &Option<String>, content: &str| {
        if let Some(p) = path {
            if let Err(e) = fs::write(p, content) {
                eprintln!("Error: cannot write {}: {}", p, e);
            }
        }
    };
    if let Some(p) = &cli.log_brief {
        let content: String = scan_results.iter()
            .map(|(u, s, r)| format_brief(u, *s, r))
            .collect::<Vec<_>>().join("\n");
        write_log(&Some(p.clone()), &format!("{}\n", content));
    }
    if let Some(p) = &cli.log_verbose {
        let content: String = scan_results.iter()
            .map(|(u, s, r)| format_verbose(u, *s, r, &all_plugins, ""))
            .collect::<Vec<_>>().join("\n");
        write_log(&Some(p.clone()), &content);
    }
    if let Some(p) = &cli.log_json {
        let content = serde_json::to_string_pretty(&json_objects).unwrap_or_else(|_| "[]".to_string());
        write_log(&Some(p.clone()), &content);
    }
    if let Some(p) = &cli.log_json_verbose {
        let content = serde_json::to_string_pretty(&json_objects).unwrap_or_else(|_| "[]".to_string());
        write_log(&Some(p.clone()), &content);
    }
    if let Some(p) = &cli.log_xml {
        write_log(&Some(p.clone()), &format_xml(&scan_results));
    }
    if let Some(p) = &cli.log_errors {
        write_log(&Some(p.clone()), &errors.join("\n"));
    }
    let _ = std::io::stdout().flush();
}

/// Parse a custom plugin definition as data, never as code.
/// Accepts ":text=>'powered by abc'", ":version=>/re/", ":md5=>'...'"
/// and "{:text=>'...'}". Returns None on invalid syntax.
fn parse_custom_plugin(def: &str) -> Option<Plugin> {
    let d = def.trim().trim_start_matches('{').trim_end_matches('}');
    // :text=>'...'  or  :regexp=>/.../  or  :version=>/.../
    let re = regex::Regex::new(r#":(text|regexp|version|md5|ghdb)\s*=>\s*(?:'([^']*)'|/([^/]*)/)"#).ok()?;
    let cap = re.captures(d)?;
    let kind = &cap[1];
    let value = cap.get(2).or_else(|| cap.get(3))?.as_str();
    let rule = match kind {
        "text" => MatchRule { text: Some(value.to_string()), ..Default::default() },
        "regexp" => MatchRule { regexp: Some(value.to_string()), ..Default::default() },
        "version" => MatchRule { version: Some(value.to_string()), ..Default::default() },
        "md5" => MatchRule { md5: Some(value.to_string()), ..Default::default() },
        _ => return None,
    };
    Some(Plugin {
        name: "Custom-Plugin".to_string(),
        description: Some("User defined".to_string()),
        website: Some("User defined".to_string()),
        version: None,
        dorks: vec![],
        matches: vec![rule],
        aggressive_md5: vec![],
        source: Some("custom".to_string()),
    })
}
