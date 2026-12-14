#!/usr/bin/env bash
# =============================================================================
# AUDIT CIS 6.1.2.9 - rsyslog phai gui log ve may chu log tap trung (qua TLS)
# Script phan tich TINH file cau hinh rsyslog (/etc/rsyslog.conf + tat ca file
# include nhu /etc/rsyslog.d/*.conf) bang mot bo parser Python nhung ben trong.
# Dieu kien PASS: co it nhat 1 action omfwd DANG HOAT DONG thoa man:
#   protocol=tcp, StreamDriver=gtls (TLS), StreamDriverMode=1 (bat buoc ma hoa),
#   StreamDriverAuthMode=x509/name (xac thuc ten may chu trong chung chi),
#   StreamDriverPermittedPeers khong rong, khong wildcard,
#   khop target/port/peer mong doi (CIS_TLS_TARGET/PORT/PEER) va gui MOI log
#   (khong nam trong if, khong loc theo selector hep).
# Cau hinh forward kieu cu (@@host) ma khong co TLS -> FAIL.
# RuntimeDelivery luon UNVERIFIED: audit chi doc cau hinh; viec log toi noi duoc
# kiem chung rieng bang verify_application.
# Output 'Config=PASS|FAIL|ERROR, RuntimeDelivery=UNVERIFIED, ...'
# exit 0 = PASS, 1 = FAIL, 2 = ERROR
# =============================================================================

# Khong dung -e: ma thoat cua Python duoc tra thang ra ngoai
set -uo pipefail
export LC_ALL=C

# File cau hinh goc (test co the doi qua CIS_RSYSLOG_CONF); khong doc duoc -> ERROR
CONF_PATH="${CIS_RSYSLOG_CONF:-/etc/rsyslog.conf}"

if [[ ! -e "$CONF_PATH" || ! -r "$CONF_PATH" ]]; then
    echo "Config=ERROR, RuntimeDelivery=UNVERIFIED, Reason=rsyslog configuration unavailable: $CONF_PATH"
    exit 2
fi

# Can python3 de chay parser
if ! command -v python3 >/dev/null 2>&1; then
    echo "Config=ERROR, RuntimeDelivery=UNVERIFIED, Reason=python3 unavailable for rsyslog configuration analysis"
    exit 2
fi

# Chay chuong trinh Python ben duoi (truyen qua stdin), tham so la duong dan file cau hinh.
# Ma thoat cua python3 la ma thoat cua script.
python3 - "$CONF_PATH" <<'PYEOF'
import glob
import os
import re
import sys

# Cac tu khoa doi tuong RainerScript (dang ten(...)); gioi han do sau include de tranh vong lap vo han
OBJECT_KEYWORDS = {"global", "action", "include", "input", "ruleset", "module"}
BOOL_LITERALS = {"on": "on", "off": "off", "true": "true", "false": "false"}
MAX_INCLUDE_DEPTH = 32


# Loi cau hinh khong phan tich duoc -> ket qua ERROR (exit 2)
class ConfigParseError(Exception):
    pass


# Token: 1 don vi tu vung (tu, chuoi, dau ngoac...) kem vi tri dong/cot
class Token:
    __slots__ = ("kind", "value", "line", "start", "end")

    def __init__(self, kind, value, line, start, end):
        self.kind = kind
        self.value = value
        self.line = line
        self.start = start
        self.end = end


# ActionEntry: 1 action(...) tim duoc: tham so, file, dong, ruleset chua no, bo loc
class ActionEntry:
    __slots__ = ("params", "file", "line", "ruleset", "filter")

    def __init__(self, params, file_path, line, ruleset, filter_desc=""):
        self.params = params
        self.file = file_path
        self.line = line
        self.ruleset = ruleset
        self.filter = filter_desc


# action_filter: xac dinh action co bi gioi han log khong (nam trong if/else,
# hoac co selector khac '*.*' nhu 'auth.*') -> rong nghia la nhan MOI log
def action_filter(tokens, idx, brace_stack, norm_text):
    """Describe what limits which messages reach the action at tokens[idx].

    An empty string means every message reaches it: no enclosing if/else
    block and either no selector or the "*.*" selector.
    """
    if any(kind_tag == "block" for kind_tag, _, _ in brace_stack):
        return "inside a conditional block"
    j = idx - 1
    while j >= 0 and tokens[j].kind not in ("NEWLINE", "LBRACE", "RBRACE", "SEMI"):
        j -= 1
    if j + 1 >= idx:
        return ""
    prefix = norm_text[tokens[j + 1].start : tokens[idx].start].strip()
    if prefix in ("", "*.*"):
        return ""
    return f"selector {prefix!r}"


# ParseState: trang thai gom trong qua trinh phan tich nhieu file:
#   global_params / legacy_global: tham so global() va $Directive kieu cu
#   actions: danh sach action; bound_rulesets: ruleset thuc su duoc gan vao input
#   legacy_forwards: dong forward kieu cu (@host / @@host); parsed_files: file da doc
class ParseState:
    def __init__(self):
        self.global_params = {}
        self.legacy_global = {}
        self.actions = []
        self.bound_rulesets = set()
        self.legacy_forwards = []
        self.parsed_files = []


# validate_env: doc va kiem tra gia tri mong doi tu bien moi truong (target, port, peer)
def validate_env():
    target = os.environ.get("CIS_TLS_TARGET", "").strip()
    port_raw = os.environ.get("CIS_TLS_PORT", "").strip()
    peer = os.environ.get("CIS_TLS_PEER", "").strip()

    if target and not re.match(r"^[A-Za-z0-9][A-Za-z0-9.:-]*$", target):
        raise ConfigParseError(f"Invalid CIS_TLS_TARGET parameter: {target}")

    port = None
    if port_raw:
        if not re.match(r"^[0-9]{1,5}$", port_raw):
            raise ConfigParseError(f"Invalid CIS_TLS_PORT parameter: {port_raw}")
        port = int(port_raw, 10)
        if port < 1 or port > 65535:
            raise ConfigParseError(f"CIS_TLS_PORT out of range: {port_raw}")

    if peer and not re.match(r"^[A-Za-z0-9][A-Za-z0-9.-]*$", peer):
        raise ConfigParseError(f"Invalid CIS_TLS_PEER parameter: {peer}")

    return target or None, port, peer or None


# tokenize: chuyen van ban cau hinh thanh danh sach token, xu ly chuoi co nhay,
# comment #, comment /* */, dau ngoac va xuong dong
def tokenize(raw_text, filepath):
    text = raw_text.replace("\r\n", "\n").replace("\r", "\n")
    tokens = []
    n = len(text)
    i = 0
    line = 1

    single_char = {
        "(": "LPAREN",
        ")": "RPAREN",
        "{": "LBRACE",
        "}": "RBRACE",
        "[": "LBRACKET",
        "]": "RBRACKET",
        "=": "EQUALS",
        ",": "COMMA",
        ";": "SEMI",
    }

    while i < n:
        ch = text[i]

        if ch in " \t":
            i += 1
            continue

        if ch == "\n":
            tokens.append(Token("NEWLINE", "\n", line, i, i + 1))
            i += 1
            line += 1
            continue

        if ch == "\\" and i + 1 < n and text[i + 1] == "\n":
            i += 2
            line += 1
            continue

        if ch == "#":
            while i < n and text[i] != "\n":
                i += 1
            continue

        # Legacy $IncludeConfig accepts unquoted paths such as /etc/rsyslog.d/*.conf.
        if (text.startswith("/*", i)
                and not re.match(r"(?i)^\s*\$includeconfig\s+\S*$",
                                 text[text.rfind("\n", 0, i) + 1:i])):
            start_line = line
            i += 2
            closed = False
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    i += 2
                    closed = True
                    break
                if text[i] == "\n":
                    line += 1
                i += 1
            if not closed:
                raise ConfigParseError(
                    f"Unterminated block comment at {filepath}:{start_line}"
                )
            continue

        if ch in ('"', "'"):
            quote = ch
            start_pos = i
            start_line = line
            i += 1
            buf = []
            closed = False
            while i < n:
                c = text[i]
                if c == "\\":
                    if i + 1 >= n:
                        raise ConfigParseError(
                            f"Unterminated string escape at {filepath}:{start_line}"
                        )
                    nxt = text[i + 1]
                    if nxt == "\n":
                        line += 1
                    elif nxt == "n":
                        buf.append("\n")
                    elif nxt == "t":
                        buf.append("\t")
                    elif nxt == "r":
                        buf.append("\r")
                    else:
                        buf.append(nxt)
                    i += 2
                    continue
                if c == quote:
                    i += 1
                    closed = True
                    break
                if c == "\n":
                    line += 1
                buf.append(c)
                i += 1
            if not closed:
                raise ConfigParseError(
                    f"Unterminated string literal at {filepath}:{start_line}"
                )
            tokens.append(Token("STRING", "".join(buf), start_line, start_pos, i))
            continue

        if ch in single_char:
            tokens.append(Token(single_char[ch], ch, line, i, i + 1))
            i += 1
            continue

        if (
            ch == "-"
            and i + 1 < n
            and text[i + 1].isdigit()
            and (i == 0 or text[i - 1] in " \t\n=([,")
        ):
            j = i + 1
            while j < n and text[j].isdigit():
                j += 1
            if j == n or not (text[j].isalpha() or text[j] in "_.-"):
                tokens.append(Token("NUMBER", text[i:j], line, i, j))
                i = j
                continue

        if ch.isdigit() and (i == 0 or not (text[i - 1].isalpha() or text[i - 1] in "_.-")):
            j = i
            while j < n and text[j].isdigit():
                j += 1
            if j == n or not (text[j].isalpha() or text[j] in "_.-"):
                tokens.append(Token("NUMBER", text[i:j], line, i, j))
                i = j
                continue

        if ch.isalpha() or ch in "_$":
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] in "_.-"):
                j += 1
            tokens.append(Token("IDENT", text[i:j], line, i, j))
            i = j
            continue

        tokens.append(Token("OTHER", ch, line, i, i + 1))
        i += 1

    return text, tokens


# next_sig_index: bo qua token xuong dong de tim token co nghia tiep theo
def next_sig_index(tokens, idx):
    n = len(tokens)
    while idx < n and tokens[idx].kind == "NEWLINE":
        idx += 1
    return idx


# parse_array: phan tich mang ["a", "b"] trong tham so
def parse_array(tokens, idx, filepath):
    open_tok = tokens[idx]
    idx = next_sig_index(tokens, idx + 1)
    items = []
    n = len(tokens)

    if idx < n and tokens[idx].kind == "RBRACKET":
        return items, idx + 1

    while idx < n:
        tok = tokens[idx]
        if tok.kind in ("STRING", "NUMBER"):
            items.append(tok.value)
            idx = next_sig_index(tokens, idx + 1)
        else:
            raise ConfigParseError(
                f"Unexpected token {tok.value!r} inside array at {filepath}:{tok.line}"
            )

        if idx >= n:
            break
        if tokens[idx].kind == "COMMA":
            idx = next_sig_index(tokens, idx + 1)
            continue
        if tokens[idx].kind == "RBRACKET":
            return items, idx + 1
        raise ConfigParseError(
            f"Expected ',' or ']' inside array at {filepath}:{tokens[idx].line}"
        )

    raise ConfigParseError(
        f"Unterminated array '[' at {filepath}:{open_tok.line}"
    )


# parse_object_call: phan tich ten(key="value" ...) -> dict tham so (ten khoa viet thuong)
def parse_object_call(tokens, idx, filepath):
    keyword_tok = tokens[idx]
    idx = next_sig_index(tokens, idx + 1)
    n = len(tokens)
    if idx >= n or tokens[idx].kind != "LPAREN":
        raise ConfigParseError(
            f"Expected '(' after {keyword_tok.value} at {filepath}:{keyword_tok.line}"
        )
    lparen_tok = tokens[idx]
    idx = next_sig_index(tokens, idx + 1)
    params = {}

    while idx < n:
        tok = tokens[idx]
        if tok.kind == "RPAREN":
            return params, idx + 1

        if tok.kind != "IDENT":
            raise ConfigParseError(
                f"Expected parameter name in {keyword_tok.value}() at {filepath}:{tok.line}, got {tok.value!r}"
            )

        key = tok.value.lower()
        if key in params:
            raise ConfigParseError(
                f"Duplicate parameter {tok.value!r} in {keyword_tok.value}() at {filepath}:{tok.line}"
            )

        idx = next_sig_index(tokens, idx + 1)
        if idx >= n or tokens[idx].kind != "EQUALS":
            err_line = tokens[idx].line if idx < n else tok.line
            raise ConfigParseError(
                f"Expected '=' after parameter {tok.value!r} in {keyword_tok.value}() at {filepath}:{err_line}"
            )

        idx = next_sig_index(tokens, idx + 1)
        if idx >= n:
            raise ConfigParseError(
                f"Missing value for parameter {tok.value!r} in {keyword_tok.value}() at {filepath}:{tok.line}"
            )

        val_tok = tokens[idx]
        if val_tok.kind in ("STRING", "NUMBER"):
            params[key] = val_tok.value
            idx += 1
        elif val_tok.kind == "IDENT" and val_tok.value.lower() in BOOL_LITERALS:
            params[key] = BOOL_LITERALS[val_tok.value.lower()]
            idx += 1
        elif val_tok.kind == "LBRACKET":
            arr, idx = parse_array(tokens, idx, filepath)
            params[key] = arr
        else:
            raise ConfigParseError(
                f"Invalid value {val_tok.value!r} for {tok.value!r} in {keyword_tok.value}() at {filepath}:{val_tok.line}"
            )

        idx = next_sig_index(tokens, idx)

    raise ConfigParseError(
        f"Unterminated {keyword_tok.value}() starting at {filepath}:{lparen_tok.line}"
    )


# resolve_include_targets: mo rong mau include (glob) thanh danh sach file, sap xep
def resolve_include_targets(pattern, base_dir):
    if not pattern:
        return []
    resolved = pattern if os.path.isabs(pattern) else os.path.join(base_dir, pattern)
    has_magic = any(ch in resolved for ch in "*?[")
    if not has_magic and os.path.isdir(resolved):
        candidates = sorted(glob.glob(os.path.join(resolved, "*")))
    else:
        candidates = sorted(glob.glob(resolved))
    return [p for p in candidates if os.path.isfile(p)]


# parse_text: duyet token cua 1 file: nhan dien global(), action(), include(),
# ruleset(), input(), khoi if/else { }, dong $Directive kieu cu va dong forward kieu cu;
# goi de quy cho file duoc include
def parse_text(raw_text, filepath, state, include_stack):
    norm_text, tokens = tokenize(raw_text, filepath)
    base_dir = os.path.dirname(os.path.abspath(filepath))
    brace_stack = []
    paren_stack = []
    pending_ruleset = None
    legacy_forward_lines = set()

    n = len(tokens)
    i = 0
    prev_sig = None

    while i < n:
        tok = tokens[i]

        if tok.kind == "NEWLINE":
            i += 1
            continue

        if pending_ruleset is not None:
            if tok.kind != "LBRACE":
                rs_name, rs_line = pending_ruleset
                raise ConfigParseError(
                    f"Expected '{{' after ruleset({rs_name}) at {filepath}:{rs_line}"
                )
            brace_stack.append(("ruleset", pending_ruleset[0], tok.line))
            pending_ruleset = None
            prev_sig = tok
            i += 1
            continue

        # Legacy $ directives at start of line
        if (
            not paren_stack
            and tok.kind == "IDENT"
            and tok.value.startswith("$")
            and (prev_sig is None or prev_sig.kind == "NEWLINE" or tokens[i - 1].kind == "NEWLINE")
        ):
            directive = tok.value.lower()
            line_tokens = []
            j = i + 1
            while j < n and tokens[j].kind != "NEWLINE":
                line_tokens.append(tokens[j])
                j += 1

            if directive == "$includeconfig":
                if not line_tokens:
                    raise ConfigParseError(
                        f"Missing pattern for $IncludeConfig at {filepath}:{tok.line}"
                    )
                if len(line_tokens) == 1 and line_tokens[0].kind == "STRING":
                    pattern = line_tokens[0].value.strip()
                else:
                    pattern = norm_text[
                        line_tokens[0].start : line_tokens[-1].end
                    ].strip()
                    if (
                        len(pattern) >= 2
                        and pattern[0] == pattern[-1]
                        and pattern[0] in ('"', "'")
                    ):
                        pattern = pattern[1:-1].strip()
                for inc_file in resolve_include_targets(pattern, base_dir):
                    parse_file(inc_file, state, include_stack)
            elif directive == "$defaultnetstreamdriver":
                if line_tokens:
                    state.legacy_global["defaultnetstreamdriver"] = line_tokens[0].value
            elif directive == "$defaultnetstreamdrivercafile":
                if line_tokens:
                    state.legacy_global["defaultnetstreamdrivercafile"] = line_tokens[0].value

            prev_sig = line_tokens[-1] if line_tokens else tok
            i = j
            continue

        # RainerScript object calls
        if (
            tok.kind == "IDENT"
            and tok.value.lower() in OBJECT_KEYWORDS
            and (prev_sig is None or prev_sig.kind != "EQUALS")
        ):
            nxt_idx = next_sig_index(tokens, i + 1)
            if nxt_idx < n and tokens[nxt_idx].kind == "LPAREN":
                kw = tok.value.lower()
                params, next_i = parse_object_call(tokens, i, filepath)

                if kw == "global":
                    state.global_params.update(params)
                elif kw == "action":
                    if "type" not in params or not str(params["type"]).strip():
                        raise ConfigParseError(
                            f"action() missing required 'type' parameter at {filepath}:{tok.line}"
                        )
                    active_ruleset = None
                    for kind_tag, rs_name, _ in reversed(brace_stack):
                        if kind_tag == "ruleset":
                            active_ruleset = rs_name
                            break
                    state.actions.append(
                        ActionEntry(
                            params,
                            filepath,
                            tok.line,
                            active_ruleset,
                            action_filter(tokens, i, brace_stack, norm_text),
                        )
                    )
                elif kw == "ruleset":
                    rs_name = params.get("name")
                    if not isinstance(rs_name, str) or not rs_name.strip():
                        raise ConfigParseError(
                            f"ruleset() missing 'name' at {filepath}:{tok.line}"
                        )
                    pending_ruleset = (rs_name.strip(), tok.line)
                elif kw == "input":
                    rs_ref = params.get("ruleset")
                    if isinstance(rs_ref, str) and rs_ref.strip():
                        state.bound_rulesets.add(rs_ref.strip())
                elif kw == "include":
                    enabled_val = str(params.get("config.enabled", "on")).strip().lower()
                    if enabled_val in ("off", "false", "0"):
                        prev_sig = tokens[next_i - 1]
                        i = next_i
                        continue
                    if enabled_val not in ("on", "true", "1"):
                        raise ConfigParseError(
                            f"Invalid include config.enabled={enabled_val!r} at {filepath}:{tok.line}"
                        )
                    mode = str(params.get("mode", "optional")).strip().lower()
                    if mode not in ("optional", "required"):
                        raise ConfigParseError(
                            f"Invalid include mode={mode!r} at {filepath}:{tok.line}"
                        )
                    inc_text = params.get("text")
                    inc_file_pattern = params.get("file")
                    if isinstance(inc_text, str):
                        if len(include_stack) >= MAX_INCLUDE_DEPTH:
                            raise ConfigParseError(
                                f"Include depth exceeded at {filepath}:{tok.line}"
                            )
                        parse_text(
                            inc_text,
                            f"{filepath}:include-text:{tok.line}",
                            state,
                            include_stack,
                        )
                    elif isinstance(inc_file_pattern, str) and inc_file_pattern.strip():
                        targets = resolve_include_targets(
                            inc_file_pattern.strip(), base_dir
                        )
                        if mode == "required" and not targets:
                            raise ConfigParseError(
                                f"Required include matched no files: {inc_file_pattern!r} at {filepath}:{tok.line}"
                            )
                        for inc_file in targets:
                            parse_file(inc_file, state, include_stack)
                    else:
                        raise ConfigParseError(
                            f"include() missing 'file' or 'text' parameter at {filepath}:{tok.line}"
                        )

                prev_sig = tokens[next_i - 1]
                i = next_i
                continue

        # RainerScript 'call <ruleset>'
        if (
            tok.kind == "IDENT"
            and tok.value.lower() == "call"
            and (
                prev_sig is None
                or prev_sig.kind in ("SEMI", "LBRACE", "RBRACE")
                or (prev_sig.kind == "IDENT" and prev_sig.value.lower() == "then")
                or tokens[i - 1].kind == "NEWLINE"
            )
        ):
            nxt_idx = next_sig_index(tokens, i + 1)
            if nxt_idx < n and tokens[nxt_idx].kind in ("IDENT", "STRING"):
                state.bound_rulesets.add(tokens[nxt_idx].value.strip())

        if tok.kind == "LBRACE":
            brace_stack.append(("block", None, tok.line))
        elif tok.kind == "RBRACE":
            if not brace_stack:
                raise ConfigParseError(
                    f"Unmatched '}}' at {filepath}:{tok.line}"
                )
            brace_stack.pop()
        elif tok.kind == "LPAREN":
            paren_stack.append(tok.line)
        elif tok.kind == "RPAREN":
            if not paren_stack:
                raise ConfigParseError(
                    f"Unmatched ')' at {filepath}:{tok.line}"
                )
            paren_stack.pop()
        elif tok.kind == "OTHER" and tok.value == "@":
            prev_tok = tokens[i - 1] if i > 0 else None
            if (
                prev_tok is not None
                and prev_tok.kind != "NEWLINE"
                and (tok.start > prev_tok.end or prev_tok.value == "-")
                and tok.line not in legacy_forward_lines
            ):
                legacy_forward_lines.add(tok.line)
                state.legacy_forwards.append((filepath, tok.line))

        prev_sig = tok
        i += 1

    if pending_ruleset is not None:
        rs_name, rs_line = pending_ruleset
        raise ConfigParseError(
            f"Expected '{{' after ruleset({rs_name}) at {filepath}:{rs_line}"
        )

    if paren_stack:
        raise ConfigParseError(
            f"Unclosed '(' opened at {filepath}:{paren_stack[-1]}"
        )

    if brace_stack:
        raise ConfigParseError(
            f"Unclosed '{{' opened at {filepath}:{brace_stack[-1][2]}"
        )


# parse_file: doc 1 file (chong include vong lap / qua sau) roi goi parse_text
def parse_file(filepath, state, include_stack):
    real_path = os.path.realpath(filepath)
    if real_path in include_stack:
        raise ConfigParseError(f"Include cycle detected involving {filepath}")
    if len(include_stack) >= MAX_INCLUDE_DEPTH:
        raise ConfigParseError(f"Maximum include depth exceeded at {filepath}")

    try:
        with open(filepath, "r", encoding="utf-8") as fh:
            content = fh.read()
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigParseError(f"Cannot read {filepath}: {exc}") from exc

    include_stack.add(real_path)
    state.parsed_files.append(filepath)
    try:
        parse_text(content, filepath, state, include_stack)
    finally:
        include_stack.remove(real_path)


# normalize_peers: chuan hoa PermittedPeers thanh list (chap nhan mang hoac chuoi phay)
def normalize_peers(raw_peers):
    if raw_peers is None:
        return []
    if isinstance(raw_peers, list):
        items = [str(item).strip() for item in raw_peers]
    else:
        items = [part.strip() for part in str(raw_peers).split(",")]
    if not items or any(not item for item in items):
        return []
    return items


# evaluate_omfwd_action: cham 1 action omfwd, tra ve 2 nhom loi:
#   base_issues    : loi bao mat co ban (khong tcp, khong gtls, mode != 1, auth sai,
#                    peers rong/wildcard, file CA rong)
#   endpoint_issues: khong khop target/port/peer mong doi hoac chi gui log da loc
def evaluate_omfwd_action(action, state, expected_target, expected_port, expected_peer):
    params = action.params
    loc = f"{action.file}:{action.line}"
    base_issues = []

    target = str(params.get("target", "")).strip()
    if not target:
        base_issues.append("missing target")

    raw_port = params.get("port", "514")
    raw_port_str = str(raw_port).strip()
    if not re.match(r"^[0-9]{1,5}$", raw_port_str):
        raise ConfigParseError(
            f"Invalid port {raw_port!r} in omfwd action at {loc}"
        )
    port_num = int(raw_port_str, 10)
    if port_num < 1 or port_num > 65535:
        raise ConfigParseError(
            f"Out-of-range port {raw_port!r} in omfwd action at {loc}"
        )

    protocol = str(params.get("protocol", "udp")).strip().lower()
    if protocol != "tcp":
        base_issues.append(f"protocol={protocol or 'unset'} (expected tcp)")

    stream_driver = params.get("streamdriver")
    if stream_driver is None:
        stream_driver = state.global_params.get(
            "defaultnetstreamdriver",
            state.legacy_global.get("defaultnetstreamdriver", "ptcp"),
        )
    stream_driver_val = str(stream_driver).strip().lower()
    if stream_driver_val != "gtls":
        base_issues.append(f"StreamDriver={stream_driver_val or 'unset'} (expected gtls)")

    mode_val = str(params.get("streamdrivermode", "")).strip()
    if mode_val != "1":
        base_issues.append(
            f"StreamDriverMode={mode_val or 'unset'} (expected 1)"
        )

    auth_mode_val = str(params.get("streamdriverauthmode", "")).strip().lower()
    if auth_mode_val != "x509/name":
        base_issues.append(
            f"StreamDriverAuthMode={auth_mode_val or 'unset'} (expected x509/name)"
        )

    peers = normalize_peers(params.get("streamdriverpermittedpeers"))
    if not peers:
        base_issues.append("StreamDriverPermittedPeers missing or empty")
    elif any("*" in p for p in peers):
        base_issues.append(
            f"wildcard StreamDriverPermittedPeers={','.join(peers)} not allowed"
        )

    if "streamdriver.cafile" in params and not str(params["streamdriver.cafile"]).strip():
        base_issues.append("empty StreamDriver.CAFile")
    if (
        "defaultnetstreamdrivercafile" in state.global_params
        and not str(state.global_params["defaultnetstreamdrivercafile"]).strip()
    ):
        base_issues.append("empty global DefaultNetstreamDriverCAFile")
    if (
        "defaultnetstreamdrivercafile" in state.legacy_global
        and not str(state.legacy_global["defaultnetstreamdrivercafile"]).strip()
    ):
        base_issues.append("empty $DefaultNetstreamDriverCAFile")

    endpoint_issues = []
    if expected_target and target != expected_target:
        endpoint_issues.append(
            f"target={target or 'unset'} (expected {expected_target})"
        )
    if expected_port is not None and port_num != expected_port:
        endpoint_issues.append(f"port={port_num} (expected {expected_port})")
    if expected_peer and peers != [expected_peer]:
        endpoint_issues.append(
            f"StreamDriverPermittedPeers={','.join(peers) if peers else 'unset'} (expected {expected_peer})"
        )
    # CIS requires system logs to reach the remote host, so an action that
    # only receives one program's messages cannot be the compliant forwarder.
    if action.filter:
        endpoint_issues.append(f"forwards only filtered messages ({action.filter})")

    return {
        "loc": loc,
        "target": target,
        "port": port_num,
        "protocol": protocol,
        "peers": peers,
        "base_issues": base_issues,
        "endpoint_issues": endpoint_issues,
    }


# main: luong chinh
#   1. doc tham so mong doi, phan tich toan bo cau hinh
#   2. loc action omfwd; chi tinh action o ruleset mac dinh hoac ruleset da duoc gan
#   3. co forward kieu cu khong TLS -> FAIL
#   4. khong co omfwd hoat dong -> FAIL
#   5. co loi bao mat co ban -> FAIL; khong action nao khop dich -> FAIL
#   6. con lai -> PASS, in thong tin action dat yeu cau
def main():
    if len(sys.argv) != 2:
        print("Config=ERROR, RuntimeDelivery=UNVERIFIED, Reason=Missing configuration path argument")
        return 2

    conf_path = sys.argv[1]

    try:
        expected_target, expected_port, expected_peer = validate_env()
        state = ParseState()
        parse_file(conf_path, state, set())

        omfwd_actions = [
            act
            for act in state.actions
            if str(act.params.get("type", "")).strip().lower() == "omfwd"
        ]
        active_omfwd = [
            act
            for act in omfwd_actions
            if act.ruleset is None or act.ruleset in state.bound_rulesets
        ]
        unbound_omfwd = [
            act
            for act in omfwd_actions
            if act.ruleset is not None and act.ruleset not in state.bound_rulesets
        ]

        if state.legacy_forwards:
            legacy_locs = "; ".join(f"{f}:{ln}" for f, ln in state.legacy_forwards)
            print(
                f"Config=FAIL, RuntimeDelivery=UNVERIFIED, "
                f"Reason=Legacy remote forwarding without compliant omfwd TLS action ({legacy_locs})"
            )
            return 1

        if not active_omfwd:
            if unbound_omfwd:
                unbound_desc = "; ".join(
                    f"{a.file}:{a.line} (unbound ruleset {a.ruleset})"
                    for a in unbound_omfwd
                )
                print(
                    f"Config=FAIL, RuntimeDelivery=UNVERIFIED, "
                    f"Reason=No active omfwd action ({unbound_desc})"
                )
            else:
                print(
                    "Config=FAIL, RuntimeDelivery=UNVERIFIED, "
                    "Reason=No active omfwd TLS forwarding action configured"
                )
            return 1

        evaluations = [
            evaluate_omfwd_action(
                act, state, expected_target, expected_port, expected_peer
            )
            for act in active_omfwd
        ]

        base_failures = [ev for ev in evaluations if ev["base_issues"]]
        if base_failures:
            detail = "; ".join(
                f"{ev['loc']}: {', '.join(ev['base_issues'])}"
                for ev in base_failures
            )
            print(f"Config=FAIL, RuntimeDelivery=UNVERIFIED, Reason={detail}")
            return 1

        matching = [ev for ev in evaluations if not ev["endpoint_issues"]]
        if not matching:
            detail = "; ".join(
                f"{ev['loc']}: {', '.join(ev['endpoint_issues'])}"
                for ev in evaluations
            )
            print(f"Config=FAIL, RuntimeDelivery=UNVERIFIED, Reason={detail}")
            return 1

        chosen = matching[0]
        peers_str = ",".join(chosen["peers"])
        print(
            f"Config=PASS, RuntimeDelivery=UNVERIFIED, "
            f"Target={chosen['target']}:{chosen['port']}, Protocol=tcp, "
            f"StreamDriver=gtls, StreamDriverMode=1, "
            f"StreamDriverAuthMode=x509/name, "
            f"PermittedPeers={peers_str}, Source={chosen['loc']}"
        )
        return 0

    except ConfigParseError as exc:
        print(f"Config=ERROR, RuntimeDelivery=UNVERIFIED, Reason={exc}")
        return 2
    except Exception as exc:
        print(f"Config=ERROR, RuntimeDelivery=UNVERIFIED, Reason=Unexpected parser error: {exc}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
PYEOF
