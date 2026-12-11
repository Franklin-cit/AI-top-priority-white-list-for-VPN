#!/usr/bin/env python3
"""Zero-dependency YAML block/flow parsing and rewriting helpers shared across scripts."""

from __future__ import annotations

import re

AUTO_TEST_GROUP_TYPES = {"url-test", "fallback", "load-balance"}
_YAML_UNICODE_RE = re.compile(r"\\U([0-9a-fA-F]{8})|\\u([0-9a-fA-F]{4})")
_FLOW_GROUP_RE = re.compile(r"^-\s*(?:&[A-Za-z0-9_.-]+\s+)?\{(?P<body>.*)\}\s*$")


def _unescape_yaml_double_quoted(text: str) -> str:
    return _YAML_UNICODE_RE.sub(
        lambda m: chr(int(m.group(1) or m.group(2), 16)),
        text,
    )


def strip_yaml_quotes(text: str) -> str:
    """Strip matching outer single/double YAML quotes and decode \\u/\\U escapes."""
    s = text.strip()
    if len(s) >= 2:
        if s[0] == '"' and s[-1] == '"':
            return _unescape_yaml_double_quoted(s[1:-1])
        if s[0] == "'" and s[-1] == "'":
            return s[1:-1].replace("''", "'")
    return s


def split_inline_comment(text: str) -> tuple[str, str]:
    """Split a YAML line into (code_without_trailing_ws, comment_suffix) respecting quotes and escapes."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if in_double and ch == "\\":
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double and (idx == 0 or text[idx - 1].isspace()):
            code = text[:idx].rstrip()
            return code, text[len(code) :]
    return text.rstrip(), ""


def strip_inline_comment(text: str) -> str:
    """Return the code portion of a YAML line without any trailing inline comment."""
    return split_inline_comment(text)[0]


def strip_comments_and_quotes(val: str) -> str:
    """Strip inline YAML comment and outer quotes from a scalar value."""
    return strip_yaml_quotes(strip_inline_comment(val).strip())


def iter_flow_kvs(body: str) -> list[tuple[str, str]]:
    """Parse top-level `key: value` pairs inside a YAML flow mapping `{...}` respecting quotes and brackets."""
    pairs: list[tuple[str, str]] = []
    n = len(body)
    i = 0
    while i < n:
        while i < n and body[i] in " \t,":
            i += 1
        if i >= n:
            break
        k_start = i
        if body[i] in "'\"":
            q = body[i]
            i += 1
            esc = False
            while i < n:
                ch = body[i]
                i += 1
                if esc:
                    esc = False
                elif q == '"' and ch == "\\":
                    esc = True
                elif ch == q:
                    break
            key = strip_yaml_quotes(body[k_start:i])
            while i < n and body[i] in " \t":
                i += 1
            if i >= n or body[i] != ":":
                while i < n and body[i] != ",":
                    i += 1
                continue
        else:
            colon = body.find(":", i)
            if colon == -1:
                break
            key = body[i:colon].strip()
            i = colon
        i += 1  # skip ':'
        while i < n and body[i] in " \t":
            i += 1
        v_start = i
        in_single = False
        in_double = False
        esc = False
        bracket_depth = 0
        brace_depth = 0
        while i < n:
            ch = body[i]
            if esc:
                esc = False
                i += 1
                continue
            if in_double and ch == "\\":
                esc = True
                i += 1
                continue
            if ch == "'" and not in_double:
                in_single = not in_single
            elif ch == '"' and not in_single:
                in_double = not in_double
            elif not in_single and not in_double:
                if ch == "[":
                    bracket_depth += 1
                elif ch == "]" and bracket_depth > 0:
                    bracket_depth -= 1
                elif ch == "{":
                    brace_depth += 1
                elif ch == "}" and brace_depth > 0:
                    brace_depth -= 1
                elif ch == "," and bracket_depth == 0 and brace_depth == 0:
                    break
            i += 1
        val = body[v_start:i].strip()
        if key:
            pairs.append((key, val))
        if i < n and body[i] == ",":
            i += 1
    return pairs


def find_bracket_span(text: str, start_pos: int) -> tuple[int, int] | None:
    """Find matching `[...]` span starting at or after start_pos, respecting quotes and escapes."""
    open_idx = text.find("[", start_pos)
    if open_idx == -1:
        return None
    in_single = False
    in_double = False
    esc = False
    depth = 0
    for idx in range(open_idx, len(text)):
        ch = text[idx]
        if esc:
            esc = False
            continue
        if in_double and ch == "\\":
            esc = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch == "[":
                depth += 1
            elif ch == "]":
                depth -= 1
                if depth == 0:
                    return open_idx, idx + 1
    return None


def replace_flow_bracket_list(text: str, key: str | None, new_list_literal: str) -> str:
    """Replace the `[...]` list literal (for `key:` if given) without re.sub escape bugs or quote truncation."""
    code, comment = split_inline_comment(text)
    search_from = 0
    if key is not None:
        m = re.search(rf"(?:^|[\s,{{]){re.escape(key)}\s*:\s*", code)
        if not m:
            return text
        search_from = m.end()
    span = find_bracket_span(code, search_from)
    if span is None:
        return text
    s, e = span
    return f"{code[:s]}{new_list_literal}{code[e:]}{comment}"


def extract_yaml_top_blocks(lines: list[str]) -> dict[str, list[tuple[int, str]]]:
    """Group top-level YAML sections without external dependencies."""
    blocks: dict[str, list[tuple[int, str]]] = {}
    current_key = ""
    for idx, line in enumerate(lines, 1):
        if idx == 1 and line.startswith("\ufeff"):
            line = line.lstrip("\ufeff")
        stripped = line.strip()
        if not stripped or line.lstrip().startswith("#"):
            if current_key:
                blocks[current_key].append((idx, line))
            continue
        if not line[0].isspace() and stripped in {"---", "..."}:
            current_key = ""
            continue
        if not line[0].isspace() and ":" in line:
            key = strip_yaml_quotes(line.split(":", 1)[0].strip())
            current_key = key
            blocks.setdefault(key, []).append((idx, line))
        elif current_key:
            blocks[current_key].append((idx, line))
    return blocks


def split_inline_group_raw_items(tail: str) -> list[str]:
    """Split a YAML flow sequence '[a, b, ...]' into raw scalar tokens respecting quotes."""
    inner = tail.strip()
    if inner.startswith("[") and inner.endswith("]"):
        inner = inner[1:-1]
    tokens: list[str] = []
    cur: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    for ch in inner:
        if escaped:
            cur.append(ch)
            escaped = False
            continue
        if in_double and ch == "\\":
            cur.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "," and not in_single and not in_double:
            tok = "".join(cur).strip()
            if tok:
                tokens.append(tok)
            cur = []
            continue
        cur.append(ch)
    tok = "".join(cur).strip()
    if tok:
        tokens.append(tok)
    return tokens


def split_inline_group_list(tail: str) -> list[str]:
    """Split a YAML flow sequence '[a, b, ...]' into unquoted scalar strings."""
    return [strip_yaml_quotes(tok) for tok in split_inline_group_raw_items(tail)]


def parse_proxy_group_entries(group_lines: list[tuple[int, str]]) -> list[dict]:
    """Parse YAML proxy-groups entries (both block and flow style) with structural metadata."""
    entries: list[dict] = []
    cur: dict | None = None
    group_item_indent: int | None = None
    proxies_indent: int | None = None
    use_indent: int | None = None
    multiline_flow_field: str | None = None
    multiline_flow_buf: list[str] = []

    def _finish_multiline_flow() -> None:
        nonlocal multiline_flow_field, multiline_flow_buf
        if cur is not None and multiline_flow_field is not None:
            joined = " ".join(multiline_flow_buf)
            raw_items = split_inline_group_raw_items(joined)
            if multiline_flow_field == "proxies":
                cur["proxy_raws"] = raw_items
                cur["proxies"] = [strip_yaml_quotes(t) for t in raw_items]
            elif multiline_flow_field == "use":
                cur["use_providers"] = [strip_yaml_quotes(t) for t in raw_items]
        multiline_flow_field = None
        multiline_flow_buf = []

    def _apply_kv(entry: dict, key: str, val: str) -> None:
        k = key.lower()
        if k == "name":
            entry["name"] = strip_yaml_quotes(val)
        elif k == "type":
            entry["type"] = strip_yaml_quotes(val).lower()
        elif k == "url":
            entry["url"] = strip_yaml_quotes(val)
        elif k == "interval":
            m_int = re.match(r"^\d+", strip_yaml_quotes(val))
            if m_int:
                entry["interval"] = int(m_int.group(0))
        elif k == "lazy":
            vlow = strip_yaml_quotes(val).lower()
            if vlow in {"true", "false"}:
                entry["lazy"] = vlow == "true"
        elif k in {"include-all", "include-all-proxies", "include-all-providers"}:
            if strip_yaml_quotes(val).lower() == "true":
                entry["has_include_all"] = True
        elif k == "use":
            entry["has_use"] = True
            if val.startswith("[") and find_bracket_span(val, 0) is not None:
                entry["use_providers"] = split_inline_group_list(val)
            elif val and not val.startswith("["):
                entry["use_providers"] = [strip_yaml_quotes(val)]

    for ln, raw in group_lines[1:]:
        clean = strip_inline_comment(raw)
        s = clean.strip()
        if not s:
            if cur is not None:
                cur["lines"].append(raw)
            continue
        indent = len(clean) - len(clean.lstrip())

        if multiline_flow_field is not None and cur is not None:
            cur["lines"].append(raw)
            multiline_flow_buf.append(s)
            if find_bracket_span(" ".join(multiline_flow_buf), 0) is not None:
                _finish_multiline_flow()
            continue

        m_flow = _FLOW_GROUP_RE.match(s)
        if m_flow and (group_item_indent is None or indent <= group_item_indent):
            _finish_multiline_flow()
            if group_item_indent is None:
                group_item_indent = indent
            entry: dict = {
                "name": None,
                "type": None,
                "proxies": None,
                "proxy_raws": None,
                "url": None,
                "interval": None,
                "lazy": None,
                "has_use": False,
                "has_include_all": False,
                "use_providers": [],
                "is_flow": True,
                "line": ln,
                "lines": [raw],
            }
            for key, val in iter_flow_kvs(m_flow.group("body")):
                if key.lower() == "proxies" and val.startswith("["):
                    raw_items = split_inline_group_raw_items(val)
                    entry["proxy_raws"] = raw_items
                    entry["proxies"] = [strip_yaml_quotes(t) for t in raw_items]
                else:
                    _apply_kv(entry, key, val)
            if entry["name"]:
                entries.append(entry)
            cur, proxies_indent, use_indent = None, None, None
            continue

        m_bare_dash = re.match(r"^-(?:\s+&[A-Za-z0-9_.-]+)?\s*$", s)
        m_new = re.match(r"^-\s+(?:&[A-Za-z0-9_.-]+\s+)?([A-Za-z0-9_.-]+)\s*:\s*(.*)$", s)
        if (m_bare_dash or m_new) and (group_item_indent is None or indent <= group_item_indent):
            _finish_multiline_flow()
            if group_item_indent is None:
                group_item_indent = indent
            cur = {
                "name": None,
                "type": None,
                "proxies": None,
                "proxy_raws": None,
                "url": None,
                "interval": None,
                "lazy": None,
                "has_use": False,
                "has_include_all": False,
                "use_providers": [],
                "is_flow": False,
                "line": ln,
                "lines": [raw],
            }
            entries.append(cur)
            proxies_indent = None
            use_indent = None
            if m_new:
                k0, v0 = m_new.group(1), m_new.group(2).strip()
                if k0.lower() == "proxies":
                    if v0.startswith("["):
                        if find_bracket_span(v0, 0) is not None:
                            raw_items = split_inline_group_raw_items(v0)
                            cur["proxy_raws"] = raw_items
                            cur["proxies"] = [strip_yaml_quotes(t) for t in raw_items]
                        else:
                            multiline_flow_field = "proxies"
                            multiline_flow_buf = [v0]
                    else:
                        cur["proxy_raws"] = []
                        cur["proxies"] = []
                        proxies_indent = indent
                elif k0.lower() == "use":
                    cur["has_use"] = True
                    if v0.startswith("["):
                        if find_bracket_span(v0, 0) is not None:
                            cur["use_providers"] = split_inline_group_list(v0)
                        else:
                            multiline_flow_field = "use"
                            multiline_flow_buf = [v0]
                    elif v0:
                        cur["use_providers"] = [strip_yaml_quotes(v0)]
                    else:
                        use_indent = indent
                else:
                    _apply_kv(cur, k0, v0)
            continue

        if cur is None:
            continue
        cur["lines"].append(raw)

        if proxies_indent is not None and indent >= proxies_indent and s.startswith("-"):
            raw_tok = s[1:].strip()
            cur["proxy_raws"].append(raw_tok)
            cur["proxies"].append(strip_yaml_quotes(raw_tok))
            continue

        if use_indent is not None and indent >= use_indent and s.startswith("-"):
            tok = strip_yaml_quotes(s[1:].strip())
            if tok:
                cur["use_providers"].append(tok)
            continue

        m_kv = re.match(r"^([A-Za-z0-9_.-]+)\s*:\s*(.*)$", s)
        if m_kv:
            key = m_kv.group(1).strip()
            val = m_kv.group(2).strip()
            proxies_indent = None
            use_indent = None
            if key.lower() == "proxies":
                if val.startswith("["):
                    if find_bracket_span(val, 0) is not None:
                        raw_items = split_inline_group_raw_items(val)
                        cur["proxy_raws"] = raw_items
                        cur["proxies"] = [strip_yaml_quotes(t) for t in raw_items]
                    else:
                        multiline_flow_field = "proxies"
                        multiline_flow_buf = [val]
                else:
                    cur["proxy_raws"] = []
                    cur["proxies"] = []
                    proxies_indent = indent
            elif key.lower() == "use":
                cur["has_use"] = True
                if val.startswith("["):
                    if find_bracket_span(val, 0) is not None:
                        cur["use_providers"] = split_inline_group_list(val)
                    else:
                        multiline_flow_field = "use"
                        multiline_flow_buf = [val]
                elif val:
                    cur["use_providers"] = [strip_yaml_quotes(val)]
                else:
                    use_indent = indent
            else:
                _apply_kv(cur, key, val)

    _finish_multiline_flow()
    return [e for e in entries if e["name"]]


def parse_proxy_provider_entries(provider_lines: list[tuple[int, str]]) -> dict[str, dict]:
    """Parse declared entries inside a YAML `proxy-providers:` block including health-check metadata."""
    providers_map: dict[str, dict] = {}
    prov_indent = -1
    cur_name = ""
    in_hc = False
    hc_indent = -1
    for ln, raw in provider_lines[1:]:
        clean = strip_inline_comment(raw)
        s = clean.strip()
        if not s:
            continue
        indent = len(clean) - len(clean.lstrip())
        if prov_indent == -1:
            prov_indent = indent
        if indent <= prov_indent:
            in_hc = False
            cur_name = ""
            m_flow = re.match(r"""^(['"]?)([^:'"]+)\1\s*:\s*(?:&[A-Za-z0-9_.-]+\s+)?\{(.*)\}\s*$""", s)
            if m_flow:
                pname = m_flow.group(2).strip()
                info = {
                    "name": pname,
                    "line": ln,
                    "proxy": None,
                    "hc_enable": None,
                    "hc_url": None,
                    "hc_interval": None,
                    "hc_lazy": None,
                }
                for k, v in iter_flow_kvs(m_flow.group(3)):
                    kl = k.lower()
                    if kl == "proxy":
                        info["proxy"] = strip_yaml_quotes(v)
                    elif kl == "health-check" and v.startswith("{") and v.endswith("}"):
                        for hk, hv in iter_flow_kvs(v[1:-1]):
                            hkl = hk.lower()
                            hvv = strip_yaml_quotes(hv)
                            if hkl == "enable":
                                info["hc_enable"] = hvv.lower() == "true"
                            elif hkl == "url":
                                info["hc_url"] = hvv
                            elif hkl == "interval":
                                m_i = re.match(r"^\d+", hvv)
                                if m_i:
                                    info["hc_interval"] = int(m_i.group(0))
                            elif hkl == "lazy":
                                info["hc_lazy"] = hvv.lower() == "true"
                providers_map[pname] = info
                continue
            m_head = re.match(r"""^(['"]?)([^:'"]+)\1\s*:\s*(?:&[A-Za-z0-9_.-]+)?\s*$""", s)
            if m_head:
                pname = m_head.group(2).strip()
                cur_name = pname
                providers_map[pname] = {
                    "name": pname,
                    "line": ln,
                    "proxy": None,
                    "hc_enable": None,
                    "hc_url": None,
                    "hc_interval": None,
                    "hc_lazy": None,
                }
            continue
        if not cur_name:
            continue
        info = providers_map[cur_name]
        if in_hc and indent <= hc_indent:
            in_hc = False
        m_kv = re.match(r"^([A-Za-z0-9_.-]+)\s*:\s*(.*)$", s)
        if not m_kv:
            continue
        k = m_kv.group(1).lower()
        v = m_kv.group(2).strip()
        if not in_hc:
            if k == "proxy" and v:
                info["proxy"] = strip_yaml_quotes(v)
            elif k == "health-check":
                if v.startswith("{") and v.endswith("}"):
                    for hk, hv in iter_flow_kvs(v[1:-1]):
                        hkl = hk.lower()
                        hvv = strip_yaml_quotes(hv)
                        if hkl == "enable":
                            info["hc_enable"] = hvv.lower() == "true"
                        elif hkl == "url":
                            info["hc_url"] = hvv
                        elif hkl == "interval":
                            m_i = re.match(r"^\d+", hvv)
                            if m_i:
                                info["hc_interval"] = int(m_i.group(0))
                        elif hkl == "lazy":
                            info["hc_lazy"] = hvv.lower() == "true"
                else:
                    in_hc = True
                    hc_indent = indent
        else:
            vv = strip_yaml_quotes(v)
            if k == "enable":
                info["hc_enable"] = vv.lower() == "true"
            elif k == "url":
                info["hc_url"] = vv
            elif k == "interval":
                m_i = re.match(r"^\d+", vv)
                if m_i:
                    info["hc_interval"] = int(m_i.group(0))
            elif k == "lazy":
                info["hc_lazy"] = vv.lower() == "true"
    return providers_map


def extract_proxy_provider_names(provider_lines: list[tuple[int, str]]) -> set[str]:
    """Extract declared top-level provider names inside a YAML `proxy-providers:` block."""
    return set(parse_proxy_provider_entries(provider_lines).keys())


def extract_proxy_entries(proxy_lines: list[tuple[int, str]]) -> list[dict]:
    """Parse YAML proxies entries (both block and flow style) with metadata for audit and hardening."""
    entries: list[dict] = []
    cur: dict | None = None
    item_indent: int | None = None

    for ln, raw in proxy_lines[1:]:
        clean = strip_inline_comment(raw)
        s = clean.strip()
        if not s:
            if cur is not None:
                cur["lines"].append(raw)
            continue
        indent = len(clean) - len(clean.lstrip())

        m_flow = _FLOW_GROUP_RE.match(s)
        if m_flow and (item_indent is None or indent <= item_indent):
            if item_indent is None:
                item_indent = indent
            entry: dict = {
                "name": None,
                "type": None,
                "server": None,
                "packet_encoding": None,
                "dialer_proxy": None,
                "is_flow": True,
                "line": ln,
                "item_indent": indent,
                "key_indent": indent + 2,
                "type_line_idx": None,
                "packet_encoding_line_idx": None,
                "lines": [raw],
            }
            for k_raw, v_raw in iter_flow_kvs(m_flow.group("body")):
                k = k_raw.strip().lower()
                v = strip_yaml_quotes(v_raw.strip())
                if k == "name":
                    entry["name"] = v
                elif k == "type":
                    entry["type"] = v.lower()
                elif k == "server":
                    entry["server"] = v
                elif k == "packet-encoding":
                    entry["packet_encoding"] = v.lower()
                elif k == "dialer-proxy":
                    entry["dialer_proxy"] = v
            entries.append(entry)
            cur = None
            continue

        m_bare_dash = re.match(r"^-(?:\s+&[A-Za-z0-9_.-]+)?\s*$", s)
        m_new = re.match(r"^-\s+(?:&[A-Za-z0-9_.-]+\s+)?([A-Za-z0-9_.-]+)\s*:\s*(.*)$", s)
        if (m_bare_dash or m_new) and (item_indent is None or indent <= item_indent):
            if item_indent is None:
                item_indent = indent
            cur = {
                "name": None,
                "type": None,
                "server": None,
                "packet_encoding": None,
                "dialer_proxy": None,
                "is_flow": False,
                "line": ln,
                "item_indent": indent,
                "key_indent": None,
                "type_line_idx": None,
                "packet_encoding_line_idx": None,
                "lines": [raw],
            }
            entries.append(cur)
            if m_new:
                k0, v0 = m_new.group(1).lower(), strip_yaml_quotes(m_new.group(2).strip())
                if k0 == "name":
                    cur["name"] = v0
                elif k0 == "type":
                    cur["type"] = v0.lower()
                    cur["type_line_idx"] = 0
                elif k0 == "server":
                    cur["server"] = v0
                elif k0 == "packet-encoding":
                    cur["packet_encoding"] = v0.lower()
                    cur["packet_encoding_line_idx"] = 0
                elif k0 == "dialer-proxy":
                    cur["dialer_proxy"] = v0
            continue

        if cur is None:
            continue
        cur["lines"].append(raw)
        if indent > cur["item_indent"]:
            if cur["key_indent"] is None or indent < cur["key_indent"]:
                if re.match(r"^[A-Za-z0-9_.-]+\s*:", s):
                    cur["key_indent"] = indent
            if indent == cur["key_indent"]:
                m_kv = re.match(r"^([A-Za-z0-9_.-]+)\s*:\s*(.*)$", s)
                if m_kv:
                    k, v = m_kv.group(1).lower(), strip_yaml_quotes(m_kv.group(2).strip())
                    if k == "name":
                        cur["name"] = v
                    elif k == "type":
                        cur["type"] = v.lower()
                        cur["type_line_idx"] = len(cur["lines"]) - 1
                    elif k == "server":
                        cur["server"] = v
                    elif k == "packet-encoding":
                        cur["packet_encoding"] = v.lower()
                        cur["packet_encoding_line_idx"] = len(cur["lines"]) - 1
                    elif k == "dialer-proxy":
                        cur["dialer_proxy"] = v

    for e in entries:
        if e["key_indent"] is None:
            e["key_indent"] = e["item_indent"] + 2
    return entries


def extract_proxy_group_names(group_lines: list[tuple[int, str]]) -> set[str]:
    """Extract declared proxy-group names from YAML block (supporting quotes and Unicode escapes)."""
    return {e["name"] for e in parse_proxy_group_entries(group_lines) if e["name"]}


def yaml_section_has_enable_true(yaml_text: str, section: str) -> bool:
    """Return True if the specified top-level YAML block contains `enable: true`."""
    in_section = False
    for raw in yaml_text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if not raw[0].isspace() and ":" in raw:
            in_section = raw.split(":", 1)[0].strip() == section
            continue
        if in_section and re.match(r"^\s+enable\s*:\s*true\b", raw):
            return True
    return False
