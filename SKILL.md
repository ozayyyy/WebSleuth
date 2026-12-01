---
name: websleuth
description: Identify websites, plugins and versions with WebSleuth. Trigger on 'fingerprint a website', 'whatweb', 'identify web technology', 'what is this site running'.
---

# WebSleuth

WebSleuth is a web fingerprinting scanner: give it a website and it tells you what technologies, plugins and versions the site is running. It is an independent Rust implementation inspired by upstream WhatWeb 0.6.4, with a plugin database of 1,831 plugins matched as declarative data.

## When to use it

- Identify the CMS, server, framework, libraries or plugins behind a website.
- Check which version of a technology a site runs.
- Scan a list of targets from a file, or an IP range, and get structured results.
- List, search or inspect the plugin database, or look up Google dorks for a plugin.

## When NOT to use it

- Do not use it to attack, exploit or brute-force a site. It only fingerprints; it does not test for vulnerabilities or log in.
- Do not use it on a target you are not authorised to scan (see Safety below).

## Install / build

Requires Rust 1.63 or later.

```sh
cargo build --release
# binary: ./target/release/websleuth
```

## Common usage

```sh
# Scan a site (a bare hostname is tried as http:// then https://)
websleuth example.com
# Targets from a file, suppressing error lines
websleuth -i targets.txt --no-errors
# Scan an IP range (CIDR, or a last-octet / full range, capped at 4,096 addresses)
websleuth 192.168.0.0/24
# Verbose output, aggressive matching, specific plugins only
websleuth -v -a 3 -p WordPress,Apache www.example.com
# Machine-readable output on stdout
websleuth --json example.com
# Save results to files
websleuth --log-brief=brief.txt --log-json=results.json example.com
```

## Key flags

| Flag | What it does |
|---|---|
| `-a, --aggression <1\|3\|4>` | Matching depth. `1` is stealthy (one request per target, plus redirects). `3` is aggressive: if a plugin matched, fetch that plugin's extra pages for version detection. `4` is heavy: fetch extra pages from all plugins (capped at 50 URLs per target). Default: `1`. |
| `-p, --plugins <LIST>` | Only use these plugins, as a comma-separated list. Prefix with `+` to add to the default set or `-` to remove from it. |
| `--only-plugins <LIST>` | Only report plugins in this comma-separated list. |
| `-v, --verbose` | Detailed per-target report (status, title, IP, per-plugin details, headers). Repeat for more detail. |
| `--json` | Print one JSON object per target on stdout instead of brief output. |
| `-g, --grep <STRING\|REGEXP>` | Only show results matching a string or regular expression. |
| `-i, --input-file <FILE>` | Read targets from a file. Use `/dev/stdin` to pipe targets in. |
| `-t, --max-threads <N>` | Parallelism. Default: `25`. |
| `--retries <N>` | Retries per failed request. Default: `1`. |
| `--open-timeout <SEC>`, `--read-timeout <SEC>` | Connection timeout (default `15`) and read timeout (default `30`). |
| `-U, --user-agent <AGENT>` | Send a custom User-Agent instead of the default `WhatWeb/0.6.4`. |
| `-H, --header <HEADER>` | Add an HTTP header, e.g. `"Foo: Bar"`. Repeatable. |
| `--follow-redirect <WHEN>`, `--max-redirects <N>` | When to follow redirects: `never`, `http-only`, `meta-only`, `same-site` or `always` (default `always`); maximum redirects to follow (default `10`). |
| `-u, --user <user:password>` | HTTP basic authentication. |
| `-c, --cookie <COOKIES>` | Send cookies, e.g. `'name=value; name2=value2'`. `--no-cookies` disables cookie handling. |
| `--proxy <hostname[:port]>` | Scan through a proxy. `--proxy-user <username:password>` adds proxy authentication. |
| `-q, --quiet`, `--no-errors` | `--quiet` hides brief output; `--no-errors` suppresses error messages. |
| `--log-brief, --log-verbose, --log-json, --log-json-verbose, --log-xml, --log-errors <FILE>` | Write results in that format to a file. |

## Exploring plugins

```sh
# List every plugin
websleuth --list-plugins
# Detailed info on plugins matching a word
websleuth --info-plugins WordPress
# Search plugins by keyword
websleuth --search-plugins joomla
# Google dorks for a plugin
websleuth --dorks WordPress
```

## Output formats

Brief output is the default: one line per target, plugins sorted alphabetically, with versions and details in brackets:

```
http://example.com [200 OK] Apache[2.4.52], PHP[8.1.2], Title[My Site], WordPress[6.4.1]
```

A certainty below 100 is shown as `maybe` (0-49) or `probably` (50-99).

Verbose output (`-v`) prints a `WebSleuth report for ...` layout with status, title, IP, a summary, per-plugin details and HTTP headers.

JSON (`--json` on stdout, or `--log-json` / `--log-json-verbose` to a file) is one object per target:

```json
{"target": "http://example.com", "http_status": 200, "request_config": {}, "plugins": {"WordPress": {"version": ["6.4.1"]}, "nginx": {"version": ["1.18.0"]}}}
```

## What WebSleuth adds over upstream

- Plugins are declarative data, never executed code, so a hostile or broken plugin definition cannot run code.
- `--json` prints one JSON object per target on stdout, for piping into other tools.
- `--retries <n>` retries failed requests; failures are reported as `ERROR Opening: <url> - ...` and skipped.
- `--only-plugins <list>` filters reported plugins, in addition to `-p`.
- Async parallel scanning (default 25 threads, `--max-threads`), in a single static binary with no runtime dependencies.
- Aggressive MD5 version detection for WordPress, Joomla, Drupal, DotNetNuke, Concrete5, MODX-CMS, SilverStripe and Centreon; built-in country lookup for IPv4 addresses; CIDR / IP-range targets.

## Safety

- WebSleuth sends HTTP requests to the target. Only scan targets you are authorised to scan. If in doubt, ask the target owner first.
- Aggression levels 3 and 4 send extra requests to the target (fetching plugin pages for version detection). Use level 1 for the lightest touch.
- Results identify what a site runs; they are not proof of a vulnerability. Do not treat a version number alone as a finding.
