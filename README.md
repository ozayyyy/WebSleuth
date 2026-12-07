# WebSleuth

```text
█   █ █████ ████   ████ █     █████ █   █ █████ █   █   
█░  █░█░░░░░█░░░█ █ ░░░░█░    █░░░░░█░  █░ ░█░░░█░  █░  
█░█ █░████░░████░░ ███░░█░░   ████░░█░░ █░░ █░░░█████░░ 
██░██░█░░░░ █░░░█ ░ ░░█ █░░   █░░░░ █░░ █░░ █░░ █░░░█░░ 
█░░ █░█████░████░░████░░█████ █████░ ███ ░░ █░░ █░░░█░░ 
 ░░░ ░░░░░░░ ░░░░ ░░░░░ ░░░░░░ ░░░░░  ░░░ ░  ░░  ░░  ░░ 
  ░   ░ ░░░░░ ░░░░  ░░░░  ░░░░░ ░░░░░  ░░░    ░   ░   ░ 
```

[![Language: Rust](https://img.shields.io/badge/language-Rust-orange.svg)](https://www.rust-lang.org/)
[![Licence: GPL-2.0-or-later](https://img.shields.io/badge/license-GPL--2.0--or--later-blue.svg)](LICENSE)
[![Platform: Linux](https://img.shields.io/badge/platform-Linux-lightgrey.svg)](#platforms)
![Tests](https://img.shields.io/badge/tests-39%20passing-brightgreen)
![Plugins](https://img.shields.io/badge/plugins-1831%2F1831-brightgreen)

> **An independent Rust implementation, with Rust additions, inspired by upstream WhatWeb.**

WebSleuth is a web fingerprinting scanner that identifies what a website is running. Point it at a domain and it detects the web server, CMS, plugins, frameworks, and versions behind the site — useful for recon, security assessments, and keeping an inventory of your own websites. It scans many targets in parallel and reports results as brief text or JSON.

Upstream target: **version 0.6.4** (Ruby, GPLv2) by Andrew Horton and Brendan Coles. This is **not** the upstream project and **not** a fork: the fingerprint engine is original Rust, the CLI is `clap`, HTTP is `reqwest` (async, rustls), matching uses the `regex` crate, and JSON output uses `serde_json`. The plugin data in `src/plugins.json` is transcribed from the upstream plugin files (see [How the plugins are ported](#how-the-plugins-are-ported)) as declarative data — no upstream Ruby code is copied or executed here.

This implementation is also **GPL-2.0-or-later**.

## How it works

```mermaid
flowchart LR
    T[Targets<br/>host / file / CIDR] --> E[Expand targets<br/>http:// then https://]
    E --> F[Fetch with reqwest<br/>parallel, tokio]
    F --> M[Match against<br/>1,831 plugins as data]
    M --> A[Aggression 3/4:<br/>fetch plugin URLs<br/>+ MD5 version tables]
    A --> O[Output<br/>brief / verbose / JSON / XML]
```

A read-only reference copy of the upstream source is kept at `original/` for specification purposes only. It is not modified, not built, and not run.

## Quick facts

| | |
|---|---|
| **Upstream target** | Version 0.6.4 (Ruby, GPLv2) |
| **Plugins ported** | **1,831 / 1,831** plugin names |
| **Match rules** | **6,714** declarative rules, **1,052** dorks |
| **Aggressive MD5 tables** | **1,036** versions / **2,698** file entries across 8 plugins |
| **Tests** | **39 passing** |
| **Licence** | GPL-2.0-or-later |
| **Runtime** | Single static binary — no Ruby, no gems, no runtime dependencies |

## Features

- **Full plugin coverage** — all 1,831 plugin names ported as data (6,714 match rules, 1,052 dorks).
- **Aggressive MD5 version detection** — version tables for WordPress, Joomla, Drupal, DotNetNuke, Concrete5, MODX-CMS, SilverStripe and Centreon, scored the way upstream does (most matching files wins).
- **Country lookup** — built-in IpToCountry lookup from bundled data (211,762 rows merged to 113,246 ranges; IPv4 only, as upstream).
- **CIDR / IP-range targets** — `192.168.0.0/24`, `192.168.0.1-254`, `192.168.0.1-192.168.0.254`, capped at 4,096 addresses.
- **Parity output** — brief, verbose, JSON and XML logging in upstream shapes.
- **Rust additions** — async parallel scanning (tokio, default 25 threads), `--json` stdout output, `--retries`, `--only-plugins`, safe data plugins (no Ruby eval), and a compiled regex cache. See [Comparison with upstream WhatWeb](#comparison-with-upstream-whatweb).

## Comparison with upstream WhatWeb

| Feature | Upstream | WebSleuth |
|---|---|---|
| Plugin execution | Plugins are Ruby code, evaluated at runtime | Plugins are declarative data, never executed — a hostile or broken plugin definition cannot run code |
| JSON output | Log files only (`--log-json`, `--log-json-verbose`) | `--json` prints one JSON object per target on stdout, plus the same log files |
| Retrying failed requests | No equivalent flag | `--retries <n>` (default 1); each request has its own timeout, and failures are reported as `ERROR Opening: <url> - ...` and skipped |
| Extra plugin filter | Plugin selection through `-p` only | `--only-plugins <list>`, in addition to `-p` |
| Parallel scanning | Ruby threads (default 25) | Async tasks with tokio (default 25, `--max-threads`) |
| Installation | Ruby interpreter plus gems | Single static binary, no runtime dependencies |

## Install

```sh
cargo install --path .
# or build from source:
cargo build --release
# binary: target/release/websleuth
cargo test
```

Requires Rust 1.63+.

## Usage

```sh
# Scan a site (bare hostname is tried as http:// then https://, as upstream does)
websleuth example.com

# Verbose, aggressive, specific plugins
websleuth -v -a 3 -p WordPress,Apache www.example.com

# Targets from a file, suppress errors
websleuth -i targets.txt --no-errors

# List / search plugins
websleuth --list-plugins
websleuth --info-plugins WordPress
websleuth --search-plugins joomla
websleuth --dorks WordPress

# Log to files
websleuth --log-brief=brief.txt --log-json=results.json example.com
```

### Options implemented

Target selection: positional targets, `-i/--input-file` (including `/dev/stdin`), `--url-prefix`, `--url-suffix`, `--url-pattern` (`%insert%`).

Aggression: `-a/--aggression` 1 (stealthy, one request per target, plus redirects), 3 (aggressive: if a level-1 plugin matched, fetch that plugin's `:url` pages), 4 (heavy: fetch `:url` pages from all plugins, capped at 50 unique URLs per target). Level 2 is unused upstream, as here.

HTTP: `-U/--user-agent` (default `WhatWeb/0.6.4`), `-H/--header` (repeatable; empty value removes the header), `--follow-redirect=never|http-only|meta-only|same-site|always` (default `always`), `--max-redirects` (default 10).

Authentication: `-u/--user` (basic auth), `-c/--cookie`, `--cookie-jar` (accepted, cookies are sent as a header), `--no-cookies`.

Proxy: `--proxy`, `--proxy-user`.

Plugins: `-l/--list-plugins`, `-I/--info-plugins[=SEARCH]`, `--search-plugins`, `-p/--plugins` (comma list; `+` adds, `-` removes, no modifier selects only those), `-g/--grep`, `--custom-plugin`, `--dorks`.

Output: `-v/--verbose` (repeat for more detail), `--colour/--color` (`never|always|auto`), `-q/--quiet`, `--no-errors`.

Logging: `--log-brief`, `--log-verbose`, `--log-errors`, `--log-xml`, `--log-json`, `--log-json-verbose`.

Performance: `-t/--max-threads` (default 25), `--open-timeout` (default 15s), `--read-timeout` (default 30s), `--wait`.

`--version` prints `0.6.4` (the upstream version this implementation targets); the implementation itself is 0.1.0.

### Output formats

Brief (default), one line per target, as upstream `lib/logging/brief.rb`:

```
http://example.com [200 OK] Apache[2.4.52], HTTPServer[Apache/2.4.52 (Ubuntu)], PHP[8.1.2], Title[My Site], WordPress[6.4.1]
```

Plugins are sorted alphabetically; version / OS / string / account / model / firmware / filepath / module are sorted, unique and comma-joined; certainty below 100 is shown as `maybe` (0-49) or `probably` (50-99), as in upstream `lib/helper.rb`.

Verbose (`-v`) prints the `WebSleuth report for ...` layout with status, title, IP, summary, per-plugin details and HTTP headers.

JSON (`--log-json`, `--log-json-verbose`) is one object per target:

```json
{"target": "http://example.com", "http_status": 200, "request_config": {}, "plugins": {"WordPress": {"version": ["6.4.1"]}, "nginx": {"version": ["1.18.0"]}}}
```

Certainty is only included when it is not 100, as upstream does. XML (`--log-xml`) is a simple document in the upstream shape; it is not byte-identical to upstream's XSL-styled XML.

## Plugins: 1831 of 1831 plugin names ported

Upstream 0.6.4 lists 1824 plugins. The reference copy in `original/plugins/` contains 1832 plugin files defining **1831 unique plugin names** (nopCommerce is defined twice, in `nop-commerce.rb` and `nopcommerce.rb`; the two definitions are merged into one entry). This implementation ports **all 1831 names** as data in `src/plugins.json`: **6714 declarative match rules**, 1052 dorks, plus aggressive MD5 version tables (below). 1724 plugins have at least one match rule.

| Plugin data | Count |
|---|---|
| Plugin names ported | 1,831 / 1,831 |
| Declarative match rules | 6,714 |
| Dorks | 1,052 |
| Plugins with at least one match rule | 1,724 |
| Plugins with no declarative rules | 107 (passive-only plugins — detection lives in upstream Ruby code) |
| Aggressive MD5 versions / file entries | 1,036 / 2,698 across 8 plugins |
| Single-file MD5 rules ported | 374 |

### How the plugins are ported

`tools/transpile.py` is a static transpiler (no upstream code is ever executed). It reads each `original/plugins/*.rb` file with a hand-written scanner and emits JSON. It ports, faithfully and in upstream order:

- `matches[]` rules: `text`, `regexp` (and the `:regex` alias), `version` / `string` / `module` / `os` / `account` / `filepath` / `model` / `firmware` as regexes, the same fields as literal values (emitted as `*_text`), `md5`, `tagpattern`, `search` (`headers[name]`, `headers`, `all`, `body`, `uri.path`, `uri.query`, `uri.extension`, or body by default), `name`, `certainty`, `offset`, `url`, `status`, and the `:path` alias for `:url`. `url` and `status` are AND-gates, as in upstream `make_matches`.
- Aggressive MD5 version tables (`Version.new` / `Hash[version => [[path, md5], ...]]`, 8 plugins: WordPress, Joomla, Drupal, DotNetNuke, Concrete5, MODX-CMS, SilverStripe, Centreon): **1036 versions, 2698 file entries**, stored as `aggressive_md5` on the plugin. Upstream fetches each distinct file once and reports the version(s) with the most matching files (`lib/version_class.rb`); this implementation does the same at aggression 3 (matched plugins) and 4 (all plugins), capped at 100 fetched files per target. See `aggressive_md5_versions()` in `src/lib.rs`.
- Aggressive single-file MD5 rules (`files=[{md5, version, path}]` and `m << {:url, :md5, :version}` forms, e.g. Contao, TYPO3, phpMyAdmin): **374 rules**, emitted as ordinary `:url` + `:md5` rules, so the existing aggressive fetch already handles them.
- Passive idioms that are mechanical regexes (41 rules): header/body `.scan(/.../)` captures (e.g. Apache `mod_*` module detection from the Server header) and guarded literals (`m << {:field=>"lit"} if @headers["h"] =~ /.../`).
- Ruby regexes are translated to the Rust `regex` crate: `/i` becomes `(?i:...)`, `/m` (dot matches newline) becomes `(?s:...)`, `\h` becomes `[0-9A-Fa-f]`, invalid-in-Rust escapes inside character classes (`\>`, `\"`, …) are unescaped, and a bare literal `{` becomes `\{`. A unit test (`all_plugin_regexes_compile`) asserts every emitted pattern compiles; the transpiler drops patterns with lookahead/lookbehind, backreferences, atomic groups or possessive quantifiers, which the Rust `regex` crate does not support. Full counts are in `tools/transpile_report.json`.

Re-running the transpiler: `python3 tools/transpile.py` (regenerates `src/plugins.json` and `tools/transpile_report.json` from `original/`). `tools/gen_country.py` regenerates the country data (see below).

Adding a plugin by hand is adding a JSON object to `src/plugins.json`: name, description, website, version, dorks, `matches[]` rules, and optionally `aggressive_md5`.

### Country lookup

The `Country` plugin is implemented as a built-in (upstream `plugins/country.rb` is passive Ruby code over the IpToCountry database). `tools/gen_country.py` merges the bundled `original/plugins/IpToCountry.csv` (211,762 rows) into 113,246 contiguous same-country ranges (10 bytes per record: start, end, 2-letter code), stored as hex in `src/country_ranges.hex` and regenerated into `country_ranges.bin` at build time by `build.rs` (the binary file itself is not stored in the repo), with names from `country-codes.txt` in `src/country_codes.json`. `lookup_country()` in `src/lib.rs` binary-searches the ranges; verbose output shows `Country : NAME, CC`, as upstream `logging/verbose.rb` does. IPv6 is not looked up (upstream only handles IPv4).

### CIDR / IP-range targets

Implemented in `expand_ip_range()` (`src/lib.rs`), following the upstream target-expansion logic (`scan.rb`): CIDR (`192.168.0.0/24`), last-octet range (`192.168.0.1-254`), and full range (`192.168.0.1-192.168.0.254`). Ranges over 4096 addresses are rejected with an error (upstream has no cap; the cap stops one argument expanding into tens of thousands of scan targets).

## Compatibility

Flag names and meanings match upstream. The default User-Agent matches upstream (see `--user-agent`). `--version` prints `0.6.4`, the upstream version this implementation targets. XML log output keeps the upstream document shape. Help and error text use the clap format rather than upstream's Ruby optparse text, and matching uses the Rust `regex` crate rather than Ruby Regexp — Ruby-only pattern syntax (lookahead, backreferences) is not supported. TLS uses rustls with certificates not verified, as upstream sets `VERIFY_NONE`. Verbose output follows the upstream layout, with the header reading `WebSleuth report for ...`.

## Files

- `Cargo.toml` — package `websleuth` 0.1.0
- `src/lib.rs` — fingerprint engine, plugin loading, brief / verbose / JSON formatting, target expansion, Country lookup, CIDR expansion, aggressive MD5 scoring
- `src/main.rs` — CLI, async HTTP fetching, redirects, aggression (including MD5 tables), logging
- `src/plugins.json` — 1831 plugins as data (6714 match rules, 1036 aggressive MD5 versions)
- `src/country_ranges.hex` + `src/country_codes.json` — IpToCountry data (hex ranges regenerated into a binary at build time by `build.rs`; see `tools/gen_country.py` for how the ranges are generated)
- `tools/transpile.py` — static transpiler that generates `src/plugins.json` from `original/plugins/`; `tools/transpile_report.json` — its counts and unported-plugin list
- `tools/gen_country.py` — generates the country data from `original/plugins/IpToCountry.csv`
- `tests/integration_tests.rs` — black-box tests against a local HTTP server
- `original/` — read-only reference copy of upstream source 0.6.4 (do not edit, do not build, do not run)

## Licence

Licensed under GPL-2.0-or-later. See LICENSE.

Using with an AI agent: see SKILL.md.
