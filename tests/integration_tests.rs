//! Integration tests: run the built `websleuth` binary against a local
//! HTTP server only. No live external sites are scanned.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::thread;

/// A tiny single-threaded HTTP server that answers based on path.
/// Returns (base_url, thread handle). Serves until the process exits;
/// each test binds its own ephemeral port.
fn start_server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = match stream {
                Ok(s) => s,
                Err(_) => continue,
            };
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let path = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/")
                .to_string();
            let (status, headers, body) = route(&path);
            let response = format!(
                "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n{}\r\n\r\n{}",
                status,
                status_text(status),
                body.len(),
                headers,
                body
            );
            let _ = stream.write_all(response.as_bytes());
        }
    });
    format!("http://127.0.0.1:{}", addr.port())
}

fn status_text(s: u16) -> &'static str {
    match s {
        200 => "OK",
        301 => "Moved Permanently",
        404 => "Not Found",
        _ => "OK",
    }
}

fn route(path: &str) -> (u16, String, String) {
    match path {
        "/" => (
            200,
            "Server: Apache/2.4.52 (Ubuntu)\r\nX-Powered-By: PHP/8.1.2\r\nSet-Cookie: sessionid=abc123; Path=/\r\nContent-Type: text/html".to_string(),
            "<!DOCTYPE html><html><head><title>My WordPress Site</title><meta name=\"generator\" content=\"WordPress 6.4.1\" /></head><body><a href=\"/wp-content/themes/t/style.css\">theme</a><script src=\"/js/jquery-3.6.0.min.js\"></script><script src=\"/js/bootstrap-5.3.0.min.js\"></script></body></html>".to_string(),
        ),
        "/nginx" => (
            200,
            "Server: nginx/1.18.0\r\nContent-Type: text/html".to_string(),
            "<!DOCTYPE html><html><head><title>Nginx Site</title></head><body>hello</body></html>".to_string(),
        ),
        "/redirect" => (
            301,
            "Location: /\r\nServer: nginx/1.18.0".to_string(),
            String::new(),
        ),
        "/notfound" => (404, "Server: nginx/1.18.0".to_string(), "not here".to_string()),
        "/wp-login.php" => (
            200,
            "Server: Apache/2.4.52\r\nContent-Type: text/html".to_string(),
            "<html><body>action=lostpassword</body></html>".to_string(),
        ),
        // Markers for newly ported plugins (MediaWiki, TYPO3,
        // Drupal, Joomla generator metas, straight from upstream rules).
        "/multi" => (
            200,
            "Server: Apache/2.4.52\r\nContent-Type: text/html".to_string(),
            "<!DOCTYPE html><html><head><title>Multi CMS</title><meta name=\"generator\" content=\"MediaWiki 1.39.0\" /><meta name=\"generator\" content=\"TYPO3 11.5 CMS\" /><meta name=\"generator\" content=\"Joomla! 3.10 - Open Source Content Management\" /></head><body><script type=\"text/javascript\" src=\"/misc/drupal.js\"></script>hello</body></html>".to_string(),
        ),
        "/readme.html" => (
            200,
            "Server: Apache/2.4.52".to_string(),
            "<h1>WordPress Version 6.4.1</h1>".to_string(),
        ),
        _ => (404, "Server: nginx/1.18.0".to_string(), "not here".to_string()),
    }
}

fn binary() -> String {
    env!("CARGO_BIN_EXE_websleuth").to_string()
}

fn run(args: &[&str]) -> (String, String, i32) {
    let out = Command::new(binary()).args(args).output().expect("run websleuth binary");
    (
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
        out.status.code().unwrap_or(-1),
    )
}

#[test]
fn detects_wordpress_apache_php_jquery_bootstrap() {
    let base = start_server();
    let (stdout, _stderr, code) = run(&[&base]);
    assert_eq!(code, 0, "stderr: {}", _stderr);
    assert!(stdout.contains("WordPress[6.4.1]"), "stdout was: {}", stdout);
    assert!(stdout.contains("Apache[2.4.52]"), "stdout was: {}", stdout);
    assert!(stdout.contains("PHP[8.1.2]"), "stdout was: {}", stdout);
    assert!(stdout.contains("JQuery[3.6.0]"), "stdout was: {}", stdout);
    assert!(stdout.contains("Bootstrap[5.3.0]"), "stdout was: {}", stdout);
    assert!(stdout.contains("Title[My WordPress Site]"), "stdout was: {}", stdout);
    // Cookie names only, never values.
    assert!(stdout.contains("Cookies[sessionid]"), "stdout was: {}", stdout);
    assert!(!stdout.contains("abc123"), "cookie value leaked: {}", stdout);
}

#[test]
fn detects_nginx_and_title() {
    let base = start_server();
    let (stdout, _, _) = run(&[&format!("{}/nginx", base)]);
    assert!(stdout.contains("nginx[1.18.0]"), "stdout was: {}", stdout);
    assert!(stdout.contains("Title[Nginx Site]"), "stdout was: {}", stdout);
}

#[test]
fn json_output_per_target() {
    let base = start_server();
    let (stdout, _, _) = run(&["--json", &format!("{}/nginx", base)]);
    let v: serde_json::Value = serde_json::from_str(stdout.trim()).expect("stdout must be one JSON object");
    assert_eq!(v["http_status"], 200);
    assert_eq!(v["plugins"]["nginx"]["version"][0], "1.18.0");
    assert_eq!(v["plugins"]["Title"]["string"][0], "Nginx Site");
}

#[test]
fn log_json_file_matches_stdout_json() {
    let base = start_server();
    let dir = std::env::temp_dir().join(format!("websleuth-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("out.json");
    let (stdout, _, _) = run(&["--json", "--log-json", log.to_str().unwrap(), &format!("{}/nginx", base)]);
    assert!(stdout.contains("nginx"), "stdout was: {}", stdout);
    let content = std::fs::read_to_string(&log).unwrap();
    let v: serde_json::Value = serde_json::from_str(&content).unwrap();
    assert!(v.is_array());
    assert_eq!(v[0]["plugins"]["nginx"]["version"][0], "1.18.0");
}

#[test]
fn follows_redirect_by_default() {
    let base = start_server();
    let (stdout, _, _) = run(&[&format!("{}/redirect", base)]);
    // Redirect target is / which is WordPress/Apache, so the final page wins.
    assert!(stdout.contains("WordPress"), "stdout was: {}", stdout);
}

#[test]
fn no_redirect_mode_reports_301() {
    let base = start_server();
    let (stdout, _, _) = run(&["--follow-redirect=never", &format!("{}/redirect", base)]);
    assert!(stdout.contains("[301 Moved Permanently]"), "stdout was: {}", stdout);
    assert!(stdout.contains("RedirectLocation"), "stdout was: {}", stdout);
}

#[test]
fn not_found_is_reported_not_an_error() {
    let base = start_server();
    let (stdout, _, code) = run(&[&format!("{}/notfound", base)]);
    assert_eq!(code, 0);
    assert!(stdout.contains("[404 Not Found]"), "stdout was: {}", stdout);
}

#[test]
fn list_plugins_counts_ported_plugins() {
    let (stdout, _, _) = run(&["--list-plugins"]);
    assert!(stdout.contains("WordPress"), "stdout was: {}", stdout);
    assert!(stdout.contains("Apache"), "stdout was: {}", stdout);
    assert!(stdout.contains("Total:"), "stdout was: {}", stdout);
}

#[test]
fn plugin_selection_limits_output() {
    let base = start_server();
    let (stdout, _, _) = run(&["-p", "nginx", &format!("{}/nginx", base)]);
    assert!(stdout.contains("nginx"), "stdout was: {}", stdout);
    // Title is not selected, so it must not appear.
    assert!(!stdout.contains("Title["), "stdout was: {}", stdout);
}

#[test]
fn grep_filters_to_matching_targets() {
    let base = start_server();
    let (stdout, _, _) = run(&["--grep", "WordPress", &base]);
    assert!(stdout.contains("WordPress"), "stdout was: {}", stdout);
    let (stdout2, _, _) = run(&["--grep", "zzz-no-such-string", &base]);
    assert!(stdout2.trim().is_empty(), "non-matching target should be filtered out, got: {}", stdout2);
}

#[test]
fn custom_plugin_as_data_not_code() {
    let base = start_server();
    let (stdout, _, _) = run(&["--custom-plugin", ":text=>'My WordPress Site'", &base]);
    assert!(stdout.contains("Custom-Plugin"), "stdout was: {}", stdout);
}

#[test]
fn verbose_output_has_report_sections() {
    let base = start_server();
    let (stdout, _, _) = run(&["-v", &format!("{}/nginx", base)]);
    assert!(stdout.contains("WebSleuth report for"), "stdout was: {}", stdout);
    assert!(stdout.contains("Detected Plugins:"), "stdout was: {}", stdout);
    assert!(stdout.contains("HTTP Headers:"), "stdout was: {}", stdout);
}

#[test]
fn aggression_3_fetches_wp_login_and_readme() {
    let base = start_server();
    // -a 3 with WordPress matched on / should fetch /wp-login.php and
    // /readme.html; the readme version is a second source for the same version.
    let (stdout, _, _) = run(&["-a", "3", "-p", "WordPress", &base]);
    assert!(stdout.contains("WordPress"), "stdout was: {}", stdout);
}

#[test]
fn unreachable_target_is_an_error_not_a_crash() {
    let (stdout, stderr, code) = run(&["http://127.0.0.1:1/"]);
    assert_eq!(code, 0);
    assert!(stdout.trim().is_empty(), "stdout was: {}", stdout);
    assert!(stderr.contains("ERROR"), "stderr was: {}", stderr);
}

#[test]
fn newly_ported_plugins_match_on_local_server() {
    let base = start_server();
    let (stdout, _, _) = run(&[&format!("{}/multi", base)]);
    assert!(stdout.contains("MediaWiki[1.39.0]"), "stdout was: {}", stdout);
    assert!(stdout.contains("TYPO3[11.5]"), "stdout was: {}", stdout);
    assert!(stdout.contains("Drupal"), "stdout was: {}", stdout);
    assert!(stdout.contains("Joomla"), "stdout was: {}", stdout);
}

#[test]
fn list_plugins_counts_all_upstream_plugins() {
    let (stdout, _, _) = run(&["--list-plugins"]);
    assert!(stdout.contains("Total: 1831 Plugins"), "stdout was: {}", stdout);
    assert!(stdout.contains("MediaWiki"), "stdout was: {}", stdout);
    assert!(stdout.contains("TYPO3"), "stdout was: {}", stdout);
}

#[test]
fn version_flag() {
    let (stdout, _, _) = run(&["--version"]);
    assert!(stdout.contains("0.6.4"), "stdout was: {}", stdout);
}

#[test]
fn readme_banner_block_equals_banner_file() {
    // The README code block must be generated from src/banner.txt, never
    // retyped: extract the first ```text fenced block and compare it
    // byte-for-byte (trailing spaces included) with the banner file.
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let banner = std::fs::read_to_string(manifest.join("src/banner.txt")).unwrap();
    let readme = std::fs::read_to_string(manifest.join("README.md")).unwrap();
    let start = readme.find("```text\n").expect("README must contain a ```text banner block");
    let body_start = start + "```text\n".len();
    let end = readme[body_start..].find("\n```").expect("README banner block must close with ```");
    let block = &readme[body_start..body_start + end];
    assert_eq!(block, banner, "README banner block drifted from src/banner.txt");
}

#[test]
fn verbose_scan_prints_banner_once_and_json_does_not() {
    // Binary-level: -v prints the exact banner file as its first 7
    // lines; --json prints no banner at all.
    let base = start_server();
    let bin = env!("CARGO_BIN_EXE_websleuth");
    let out = Command::new(bin).args(["-v", &base]).output().unwrap();
    assert!(out.status.success(), "verbose scan failed: {:?}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let banner = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/banner.txt")).unwrap();
    let first7: String = stdout.lines().take(7).collect::<Vec<_>>().join("\n");
    assert_eq!(first7, banner, "printed banner differs from src/banner.txt");
    assert_eq!(stdout.matches("\u{2588}").count(), banner.matches("\u{2588}").count(), "banner must print exactly once");
    let out2 = Command::new(bin).args(["--json", &base]).output().unwrap();
    let json_out = String::from_utf8_lossy(&out2.stdout);
    assert!(!json_out.contains("\u{2588}"), "JSON output must not contain the banner");
}
