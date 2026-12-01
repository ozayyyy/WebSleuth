#!/usr/bin/env python3
"""Static transpiler: upstream WhatWeb 0.6.4 Ruby plugins -> src/plugins.json data.
Reads original/plugins/*.rb with a hand-written scanner (no Ruby execution).
Run: python3 tools/transpile.py   (from the project root)
Emits src/plugins.json + tools/transpile_report.json.
"""
import json, re, os, sys, glob, collections

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLUGINS_DIR = os.path.join(ROOT, "original/plugins")
OUT = os.path.join(ROOT, "src/plugins.json")
REPORT = os.path.join(ROOT, "tools/transpile_report.json")

stats = collections.Counter()
unported_plugins = []
rule_drops = collections.Counter()

def parse_quoted(s, i):
    """Parse a Ruby quoted string starting at s[i] (' or "). Return (value, next_i) or None."""
    q = s[i]
    assert q in "'\""
    i += 1
    out = []
    while i < len(s):
        c = s[i]
        if c == "\\":
            if i + 1 >= len(s):
                out.append("\\"); i += 1; break
            n = s[i+1]
            if q == "'":
                if n in ("\\", "'"):
                    out.append(n); i += 2
                else:
                    out.append("\\"); out.append(n); i += 2
            else:
                esc = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", '"': '"', "\\": "\\", "'": "'", "$": "$", "#": "#"}
                if n in esc:
                    out.append(esc[n]); i += 2
                elif n == "x" and i+3 < len(s) and all(ch in "0123456789abcdefABCDEF" for ch in s[i+2:i+4]):
                    out.append(chr(int(s[i+2:i+4], 16))); i += 4
                else:
                    out.append("\\"); out.append(n); i += 2
            continue
        if c == q:
            return "".join(out), i+1
        # Ruby quoted strings may span lines (e.g. multi-line :text values)
        out.append(c); i += 1
    return None

def parse_regex(s, i):
    """Parse /.../flags or %r<delim>...<delim>flags starting at i. Return (pattern, flags, next_i) or None."""
    if s.startswith("%r", i):
        j = i + 2
        if j >= len(s): return None
        d = s[j]
        pairs = {"{": "}", "[": "]", "(": ")", "<": ">"}
        if d in pairs:
            close = pairs[d]; depth = 1; j += 1; out = []
            while j < len(s):
                c = s[j]
                if c == "\\":
                    out.append(c)
                    if j+1 < len(s): out.append(s[j+1]); j += 2; continue
                if c == d: depth += 1
                elif c == close:
                    depth -= 1
                    if depth == 0:
                        pat = "".join(out); j += 1; break
                out.append(c); j += 1
            else:
                return None
            flags = ""
            while j < len(s) and s[j].isalpha():
                flags += s[j]; j += 1
            return pat, flags, j
        else:
            if d.isalnum() or d.isspace(): return None
            j += 1; out = []
            while j < len(s):
                c = s[j]
                if c == "\\":
                    out.append(c)
                    if j+1 < len(s): out.append(s[j+1]); j += 2; continue
                if c == d:
                    pat = "".join(out); j += 1; break
                out.append(c); j += 1
            else:
                return None
            flags = ""
            while j < len(s) and s[j].isalpha():
                flags += s[j]; j += 1
            return pat, flags, j
    if s[i] == "/":
        j = i + 1; out = []; in_class = False
        while j < len(s):
            c = s[j]
            if c == "\\":
                out.append(c)
                if j+1 < len(s): out.append(s[j+1]); j += 2; continue
            if c == "[":
                in_class = True
            elif c == "]":
                in_class = False
            elif c == "/" and not in_class:
                pat = "".join(out); j += 1; break
            elif c == "\n":
                return None
            out.append(c); j += 1
        else:
            return None
        flags = ""
        while j < len(s) and s[j].isalpha():
            flags += s[j]; j += 1
        return pat, flags, j
    return None

def strip_begin_end(text):
    lines = text.split("\n")
    out = []; in_block = False
    for ln in lines:
        if ln.strip() == "=begin":
            in_block = True; continue
        if ln.strip() == "=end":
            in_block = False; continue
        if not in_block:
            out.append(ln)
    return "\n".join(out)

def find_balanced(text, start_idx, open_ch, close_ch):
    """From text[start_idx]==open_ch, scan to matching close, respecting strings/regex/comments.
    Return (inner_text, end_idx_after_close) or None."""
    i = start_idx; depth = 0
    while i < len(text):
        c = text[i]
        if c in "'\"":
            r = parse_quoted(text, i)
            if r is None: return None
            i = r[1]; continue
        if c == "#":
            nl = text.find("\n", i)
            i = len(text) if nl == -1 else nl
            continue
        if c == "%" and text.startswith("%r", i):
            r = parse_regex(text, i)
            if r is not None:
                i = r[2]; continue
        if c == "/":
            prev = text[:i].rstrip()
            if (not prev) or prev[-1] in ",[{:=~!?(>|":
                r = parse_regex(text, i)
                if r is not None:
                    i = r[2]; continue
        if c == open_ch:
            depth += 1
        elif c == close_ch:
            depth -= 1
            if depth == 0:
                return text[start_idx+1:i], i+1
        i += 1
    return None

def split_top_level_hashes(section):
    """Yield inner text of each top-level {...} in section."""
    i = 0
    while i < len(section):
        c = section[i]
        if c in "'\"":
            r = parse_quoted(section, i)
            if r is None: break
            i = r[1]; continue
        if c == "#":
            nl = section.find("\n", i); i = len(section) if nl == -1 else nl; continue
        if c == "%" and section.startswith("%r", i):
            r = parse_regex(section, i)
            if r is not None: i = r[2]; continue
        if c == "/":
            prev = section[:i].rstrip()
            if (not prev) or prev[-1] in ",[{:=~!?(>|":
                r = parse_regex(section, i)
                if r is not None: i = r[2]; continue
        if c == "{":
            r = find_balanced(section, i, "{", "}")
            if r is None: break
            yield r[0]
            i = r[1]; continue
        i += 1

def parse_value(text, i):
    """Parse a Ruby value at text[i]. Return (kind, value, next_i)."""
    n = len(text)
    while i < n and text[i] in " \t\r\n,": i += 1
    if i >= n: return None
    c = text[i]
    if c in "'\"":
        r = parse_quoted(text, i)
        if r is None: return None
        return ("str", r[0], r[1])
    if c == "/" or text.startswith("%r", i):
        r = parse_regex(text, i)
        if r is None: return None
        return ("regex", (r[0], r[1]), r[2])
    if c == "[":
        r = find_balanced(text, i, "[", "]")
        if r is None: return None
        return ("array", r[0], r[1])
    if c == "{":
        r = find_balanced(text, i, "{", "}")
        if r is None: return None
        return ("hash", r[0], r[1])
    m = re.match(r"-?\d+", text[i:])
    if m:
        return ("int", int(m.group(0)), i + len(m.group(0)))
    m = re.match(r"(true|false|nil)\b", text[i:])
    if m:
        return (m.group(1), None, i + len(m.group(1)))
    m = re.match(r":([A-Za-z_][A-Za-z0-9_]*)", text[i:])
    if m:
        return ("symbol", m.group(1), i + len(m.group(1)))
    m = re.match(r"[A-Za-z_][A-Za-z0-9_.]*", text[i:])
    if m:
        return ("bare", m.group(0), i + len(m.group(0)))
    return None

def parse_hash_pairs(inner):
    """Parse :key => value pairs from a hash body. Return dict key -> (kind, value)."""
    pairs = {}
    i = 0; n = len(inner)
    while i < n:
        while i < n and inner[i] in " \t\r\n,": i += 1
        if i >= n: break
        if inner[i] == "#":
            nl = inner.find("\n", i); i = n if nl == -1 else nl; continue
        m = re.match(r":([A-Za-z_][A-Za-z0-9_]*)\s*=>", inner[i:])
        if not m:
            i += 1; continue
        key = m.group(1); i += len(m.group(0))
        v = parse_value(inner, i)
        if v is None:
            break
        pairs[key] = (v[0], v[1]); i = v[2]
    return pairs

def translate_regex(pat, flags):
    """Return Rust regex string, or None if unsupported."""
    if re.search(r"\(\?=[^)]|\(\?!|\(\?<=|\(\?<!|\(\?>", pat):
        return None
    if re.search(r"\\[1-9]", pat):
        return None
    if "\\k<" in pat or "\\k'" in pat:
        return None
    if re.search(r"[*+?]\+", pat):
        return None
    if re.search(r"\}\+", pat):
        return None
    if "\\G" in pat:
        return None
    if "[:<:" in pat or "[:>:" in pat:
        return None
    pat = pat.replace("\\h", "[0-9A-Fa-f]").replace("\\H", "[^0-9A-Fa-f]")
    out = []
    i = 0
    in_class = False
    while i < len(pat):
        c = pat[i]
        if c == "\\" and i + 1 < len(pat):
            n = pat[i+1]
            if in_class and n in "><\"'":
                out.append(n); i += 2; continue
            out.append(c); out.append(n); i += 2; continue
        if c == "[":
            in_class = True
        elif c == "]":
            in_class = False
        elif c == "{" and not in_class:
            m = re.match(r"\{\d+(,\d*)?\}", pat[i:])
            if not m:
                out.append("\\{"); i += 1; continue
        out.append(c); i += 1
    pat = "".join(out)
    fl = ""
    for ch in flags:
        if ch == "i": fl += "i"
        elif ch == "m": fl += "s"
        elif ch == "x": fl += "x"
    if fl:
        return "(?%s:%s)" % (fl, pat)
    return pat

def parse_quoted_at(text, idx):
    i = idx
    while i < len(text) and text[i] in " \t": i += 1
    if i < len(text) and text[i] in "'\"":
        return parse_quoted(text, i)
    return None

def extract_meta(text, keyword):
    m = re.search(r"(?m)^\s*%s\s+" % re.escape(keyword), text)
    if not m: return None
    r = parse_quoted_at(text, m.end())
    return r[0] if r else None

def extract_dorks(text):
    m = re.search(r"(?m)^[ \t]*dorks\s*\[", text)
    if not m: return []
    r = find_balanced(text, m.end()-1, "[", "]")
    if not r: return []
    inner = r[0]
    out = []
    i = 0
    while i < len(inner):
        if inner[i] in "'\"":
            q = parse_quoted(inner, i)
            if q: out.append(q[0]); i = q[1]; continue
        i += 1
    return out

CAPTURE_FIELDS = {"version": "version", "string": "string", "module": "module",
                  "os": "os", "account": "account", "filepath": "filepath",
                  "model": "model", "firmware": "firmware"}
TEXT_FIELDS = {"version": "version_text", "string": "string_text", "module": "module_text", "os": "os_text"}

plugins = []
seen_names = {}
for path in sorted(glob.glob(os.path.join(PLUGINS_DIR, "*.rb"))):
    raw = open(path, errors="ignore").read()
    text = strip_begin_end(raw)
    name = extract_meta(text, "name")
    if not name:
        stats["no_name_file"] += 1
        unported_plugins.append((os.path.basename(path), "no Plugin.define name found"))
        continue
    description = extract_meta(text, "description")
    website = extract_meta(text, "website")
    version = extract_meta(text, "version")
    dorks = extract_dorks(text)
    has_passive = bool(re.search(r"(?m)^\s*passive\s+do\b", text))
    has_aggressive = bool(re.search(r"(?m)^\s*aggressive\s+do\b", text))
    if has_passive: stats["plugins_with_passive"] += 1
    if has_aggressive: stats["plugins_with_aggressive"] += 1

    rules = []
    dropped = 0
    # matches [] - line-anchored: the word also appears in author comments
    # ("moved patterns ... to matches[]"), which must not be matched.
    mm = re.search(r"(?m)^[ \t]*matches\s*\[", text)
    if mm:
        sec = find_balanced(text, mm.end()-1, "[", "]")
        if sec is None:
            stats["matches_parse_fail"] += 1
        else:
            for inner in split_top_level_hashes(sec[0]):
                pairs = parse_hash_pairs(inner)
                if not pairs:
                    dropped += 1; rule_drops["empty_or_unparsed_hash"] += 1; continue
                rule = {}
                usable = False
                skip = False
                for key, (kind, val) in pairs.items():
                    if key == "text":
                        if kind == "str": rule["text"] = val; usable = True
                    elif key == "path":
                        # :path is upstream's alias for :url (relative page to fetch)
                        if kind == "str": rule["url"] = val
                    elif key in ("regexp", "regex"):
                        if kind == "regex":
                            t = translate_regex(val[0], val[1])
                            if t is None:
                                rule_drops["unsupported_regexp"] += 1; skip = True; break
                            rule["regexp"] = t; usable = True
                    elif key in CAPTURE_FIELDS:
                        if kind == "regex":
                            t = translate_regex(val[0], val[1])
                            if t is None:
                                rule_drops["unsupported_regex_capture"] += 1; skip = True; break
                            rule[CAPTURE_FIELDS[key]] = t; usable = True
                        elif kind == "str":
                            rule[TEXT_FIELDS.get(key, key + "_text")] = val; usable = True
                        elif kind == "int":
                            rule[TEXT_FIELDS.get(key, key + "_text")] = str(val); usable = True
                    elif key == "md5":
                        if kind == "str" and re.fullmatch(r"[0-9a-fA-F]{32}", val or ""):
                            rule["md5"] = val.lower(); usable = True
                        elif kind == "str":
                            rule_drops["bad_md5"] += 1
                    elif key == "tagpattern":
                        if kind == "str": rule["tagpattern"] = val; usable = True
                    elif key == "search":
                        if kind == "str": rule["search"] = val; usable = True
                    elif key == "name":
                        if kind == "str": rule["name"] = val
                    elif key == "certainty":
                        if kind == "int": rule["certainty"] = val
                    elif key == "offset":
                        if kind == "int": rule["offset"] = val
                    elif key == "url":
                        if kind == "str": rule["url"] = val
                    elif key == "status":
                        if kind == "int": rule["status"] = val
                    elif key == "ghdb":
                        rule_drops["ghdb_only_or_ignored"] += 1
                    elif key == "full":
                        pass
                    else:
                        rule_drops["unknown_key_" + key] += 1
                if skip:
                    dropped += 1; continue
                if not usable:
                    dropped += 1; rule_drops["no_usable_pattern"] += 1; continue
                if rule not in rules:
                    rules.append(rule)
    else:
        stats["no_matches_section"] += 1

    # aggressive section
    aggressive_md5 = []
    agg_simple_rules = []
    agg_unported_code = False
    am = re.search(r"(?m)^\s*aggressive\s+do\b", text)
    if am:
        sec = text[am.end():]
        table_found = False
        for tm in re.finditer(r"""["']([^"']+)["']\s*=>\s*\[((?:\s*\[[^\]]*\],?\s*)+)\]""", sec):
            ver = tm.group(1)
            body = tm.group(2)
            files = re.findall(r"""["']([^"']+)["']\s*,\s*["']([0-9a-f]{32})["']""", body)
            if files and all(len(f[0]) < 200 for f in files):
                if re.search(r"versions\s*=\s*Hash", sec) or "Version.new" in sec:
                    table_found = True
                    aggressive_md5.append({"version": ver, "files": [{"url": p, "md5": m} for p, m in files]})
        if table_found:
            stats["aggressive_hash_tables"] += 1
        for inner in split_top_level_hashes(sec):
            pairs = parse_hash_pairs(inner)
            if "md5" in pairs and ("path" in pairs or "url" in pairs):
                md5k, md5v = pairs["md5"]
                if md5k != "str" or not re.fullmatch(r"[0-9a-fA-F]{32}", md5v or ""):
                    continue
                path = pairs.get("path") or pairs.get("url")
                if not path or path[0] != "str": continue
                rule = {"url": path[1], "md5": md5v.lower()}
                if "version" in pairs and pairs["version"][0] == "str":
                    rule["version_text"] = pairs["version"][1]
                if "name" in pairs and pairs["name"][0] == "str":
                    rule["name"] = pairs["name"][1]
                if rule not in rules and rule not in agg_simple_rules:
                    agg_simple_rules.append(rule)
        if agg_simple_rules:
            stats["aggressive_simple_md5_rules"] += len(agg_simple_rules)
            rules.extend(agg_simple_rules)
        if not table_found and not agg_simple_rules:
            agg_unported_code = True
            stats["aggressive_code_only"] += 1

    # ---- passive section: translatable idioms only ----
    pm = re.search(r"(?m)^\s*passive\s+do\b", text)
    passive_rules = 0
    if pm:
        psec = text[pm.end():]
        pend = re.search(r"(?m)^\s*end\s*$", psec)
        if pend:
            psec = psec[:pend.start()]
        for cm in re.finditer(
            r"m\s*<<\s*\{\s*:(\w+)\s*=>\s*@(?:headers\[([\"'])([^\"']+)\2\]|body)\.scan\(\s*(/[^/\n]+/[a-z]*|%r\{[^}\n]*\}[a-z]*)",
            psec):
            field, _q, header, rex = cm.group(1), cm.group(2), cm.group(3), cm.group(4)
            if field not in CAPTURE_FIELDS:
                continue
            rv = parse_regex(rex, 0)
            if rv is None:
                continue
            t = translate_regex(rv[0], rv[1])
            if t is None:
                continue
            rule = {CAPTURE_FIELDS[field]: t}
            if header:
                rule["search"] = "headers[%s]" % header
            if rule not in rules:
                rules.append(rule); passive_rules += 1
        for cm in re.finditer(
            r"m\s*<<\s*\{\s*:(\w+)\s*=>\s*[\"']([^\"']+)[\"']\s*\}\s*if\s+@headers\[([\"'])([^\"']+)\3\]\s*=~\s*(/[^/\n]+/[a-z]*|%r\{[^}\n]*\}[a-z]*)",
            psec):
            field, lit, _q, header, rex = cm.group(1), cm.group(2), cm.group(3), cm.group(4), cm.group(5)
            if field not in TEXT_FIELDS:
                continue
            rv = parse_regex(rex, 0)
            if rv is None:
                continue
            t = translate_regex(rv[0], rv[1])
            if t is None:
                continue
            rule = {"regexp": t, "search": "headers[%s]" % header,
                    TEXT_FIELDS[field]: lit}
            if rule not in rules:
                rules.append(rule); passive_rules += 1
        if passive_rules:
            stats["passive_rules_ported"] += passive_rules

    plugin = {
        "name": name,
        "description": description,
        "website": website,
        "version": version,
        "dorks": dorks,
        "matches": rules,
        "source": "upstream",
    }
    if aggressive_md5:
        plugin["aggressive_md5"] = aggressive_md5
    if name in seen_names:
        existing = seen_names[name]
        for r in rules:
            if r not in existing["matches"]:
                existing["matches"].append(r)
        if aggressive_md5:
            existing.setdefault("aggressive_md5", []).extend(aggressive_md5)
        stats["duplicate_name_merged"] += 1
        continue
    seen_names[name] = plugin
    plugins.append(plugin)
    if not rules and not aggressive_md5:
        if has_passive:
            unported_plugins.append((name, "passive-only plugin: no declarative matches[] rules; detection lives in Ruby passive code"))
        else:
            unported_plugins.append((name, "no declarative matches[] rules ported"))
    if agg_unported_code:
        unported_plugins.append((name, "aggressive block is Ruby code (regex/fetch logic), not a declarative MD5 table; not ported"))

plugins.sort(key=lambda p: p["name"].lower())
total_rules = sum(len(p["matches"]) for p in plugins)
total_agg_versions = sum(len(p.get("aggressive_md5", [])) for p in plugins)
total_agg_files = sum(len(v["files"]) for p in plugins for v in p.get("aggressive_md5", []))

with open(OUT, "w") as f:
    json.dump(plugins, f, indent=1, ensure_ascii=False)
    f.write("\n")

report = {
    "plugins": len(plugins),
    "total_match_rules": total_rules,
    "aggressive_md5_versions": total_agg_versions,
    "aggressive_md5_file_entries": total_agg_files,
    "stats": dict(stats),
    "rule_drops": dict(rule_drops),
    "unported_plugins": unported_plugins,
    "plugins_with_no_rules": [p["name"] for p in plugins if not p["matches"] and not p.get("aggressive_md5")],
}
with open(REPORT, "w") as f:
    json.dump(report, f, indent=2)
print(json.dumps({k: report[k] for k in ("plugins", "total_match_rules", "aggressive_md5_versions", "aggressive_md5_file_entries")}, indent=2))
print("stats", dict(stats))
print("rule_drops", dict(rule_drops))
print("no-rule plugins", len(report["plugins_with_no_rules"]))
