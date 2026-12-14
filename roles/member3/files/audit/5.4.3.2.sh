#!/usr/bin/env bash
# CIS 5.4.3.2 - Ensure default user shell timeout is configured (audit)

set -uo pipefail
export LC_ALL=C
shopt -s nullglob

TMOUT_MAX=900
root="${CIS_TMOUT_ROOT:-}"
root="${root%/}"

IFS= read -r -d '' TMOUT_AWK <<'AWK_EOF' || true
BEGIN {
    in_heredoc = 0
    heredoc_strip = 0
    heredoc_delim = ""
    next_heredoc = 0
    next_heredoc_strip = 0
    next_heredoc_delim = ""
    buf = ""
    start_lineno = 0
    was_multiline = 0
    in_sq = 0
    in_dq = 0
    if_depth = 0
    loop_depth = 0
    case_depth = 0
    brace_depth = 0
    subshell_depth = 0
    in_profiled_block = 0
    profiled_enter_depth = 0
    after_profiled = 0
    file_has_non_tmout = 0
}

function parse_heredoc_delim(s, pos,    len, ch, strip, delim, q, started) {
    len = length(s)
    strip = 0
    if (pos <= len && substr(s, pos, 1) == "-") {
        strip = 1
        pos++
    }
    while (pos <= len && (substr(s, pos, 1) == " " || substr(s, pos, 1) == "\t")) {
        pos++
    }
    delim = ""
    q = ""
    started = 0
    while (pos <= len) {
        ch = substr(s, pos, 1)
        if (q != "") {
            if (ch == q) {
                q = ""
            } else if (q == "\"" && ch == "\\" && pos < len) {
                pos++
                delim = delim substr(s, pos, 1)
            } else {
                delim = delim ch
            }
        } else {
            if (ch ~ /[ \t;&|()<>]/) break
            started = 1
            if (ch == "'" || ch == "\"") {
                q = ch
            } else if (ch == "\\" && pos < len) {
                pos++
                delim = delim substr(s, pos, 1)
            } else {
                delim = delim ch
            }
        }
        pos++
    }
    if (started && delim != "") {
        next_heredoc = 1
        next_heredoc_strip = strip
        next_heredoc_delim = delim
    }
    return pos - 1
}

function split_segments(line, segs, op_flags,    i, n, ch, ch2, ch3, sq, dq, paren_d, bt, cur, n_segs) {
    split("", segs)
    split("", op_flags)
    op_flags["chain"] = 0
    n = length(line)
    sq = 0; dq = 0; paren_d = 0; bt = 0
    cur = ""
    n_segs = 0

    for (i = 1; i <= n; i++) {
        ch = substr(line, i, 1)
        if (sq) {
            if (ch == "'") sq = 0
            cur = cur ch
        } else if (dq) {
            if (ch == "\\" && i < n) {
                cur = cur ch substr(line, i + 1, 1)
                i++
            } else {
                if (ch == "\"") dq = 0
                cur = cur ch
            }
        } else {
            if (ch == "\\" && i < n) {
                cur = cur ch substr(line, i + 1, 1)
                i++
            } else if (ch == "'") {
                sq = 1
                cur = cur ch
            } else if (ch == "\"") {
                dq = 1
                cur = cur ch
            } else if (ch == "`") {
                bt = 1 - bt
                cur = cur ch
            } else if (bt == 1) {
                cur = cur ch
            } else if (ch == "$" && substr(line, i, 2) == "$(") {
                paren_d++
                cur = cur "$("
                i++
            } else if (paren_d > 0) {
                if (ch == "(") paren_d++
                else if (ch == ")") paren_d--
                cur = cur ch
            } else {
                ch2 = substr(line, i, 2)
                ch3 = substr(line, i, 3)
                if (ch3 == ";;&") {
                    n_segs++; segs[n_segs] = cur; cur = ""; i += 2
                } else if (ch2 == ";;" || ch2 == ";&") {
                    n_segs++; segs[n_segs] = cur; cur = ""; i++
                } else if (ch2 == "&&" || ch2 == "||") {
                    op_flags["chain"] = 1
                    n_segs++; segs[n_segs] = cur; cur = ""; i++
                } else if (ch == ";") {
                    n_segs++; segs[n_segs] = cur; cur = ""
                } else if (ch == "|") {
                    op_flags["chain"] = 1
                    n_segs++; segs[n_segs] = cur; cur = ""
                } else if (ch == "&") {
                    if (substr(cur, length(cur), 1) ~ /[<>]/ || substr(line, i + 1, 1) ~ /[<>]/) {
                        cur = cur ch
                    } else {
                        op_flags["chain"] = 1
                        n_segs++; segs[n_segs] = cur; cur = ""
                    }
                } else if (ch == "(") {
                    if (substr(line, i + 1, 1) == ")") {
                        cur = cur "()"
                        i++
                    } else {
                        n_segs++; segs[n_segs] = cur; cur = ""
                        n_segs++; segs[n_segs] = "__SUBSHELL_OPEN__"
                    }
                } else if (ch == ")") {
                    n_segs++; segs[n_segs] = cur; cur = ""
                    n_segs++; segs[n_segs] = "__SUBSHELL_CLOSE__"
                } else {
                    cur = cur ch
                }
            }
        }
    }
    if (cur != "") {
        n_segs++
        segs[n_segs] = cur
    }
    return n_segs
}

function tokenize_seg(seg, tok, tok_dyn, tok_quoted,    i, n, ch, sq, dq, cur, dyn, qflag, in_tok, nw) {
    split("", tok)
    split("", tok_dyn)
    split("", tok_quoted)
    n = length(seg)
    sq = 0; dq = 0
    cur = ""; dyn = 0; qflag = 0; in_tok = 0
    nw = 0

    for (i = 1; i <= n; i++) {
        ch = substr(seg, i, 1)
        if (sq) {
            if (ch == "'") {
                sq = 0
            } else {
                cur = cur ch
            }
        } else if (dq) {
            if (ch == "\\" && i < n) {
                cur = cur substr(seg, i + 1, 1)
                i++
            } else if (ch == "\"") {
                dq = 0
            } else {
                if (ch == "$" || ch == "`") dyn = 1
                cur = cur ch
            }
        } else {
            if (ch == " " || ch == "\t") {
                if (in_tok) {
                    nw++
                    tok[nw] = cur
                    tok_dyn[nw] = dyn
                    tok_quoted[nw] = qflag
                    cur = ""; dyn = 0; qflag = 0; in_tok = 0
                }
            } else if (ch == "\\" && i < n) {
                in_tok = 1
                cur = cur substr(seg, i + 1, 1)
                i++
            } else if (ch == "'") {
                in_tok = 1; if (index(cur, "=") == 0) qflag = 1; sq = 1
            } else if (ch == "\"") {
                in_tok = 1; if (index(cur, "=") == 0) qflag = 1; dq = 1
            } else {
                in_tok = 1
                if (ch == "$" || ch == "`") dyn = 1
                cur = cur ch
            }
        }
    }
    if (in_tok) {
        nw++
        tok[nw] = cur
        tok_dyn[nw] = dyn
        tok_quoted[nw] = qflag
    }
    return nw
}

function add_ev(phase, lineno, kind, val, syntax, cond) {
    ev_cnt++
    ev_phase[ev_cnt] = phase
    ev_lineno[ev_cnt] = lineno
    ev_kind[ev_cnt] = kind
    ev_val[ev_cnt] = val
    ev_syntax[ev_cnt] = syntax
    ev_cond[ev_cnt] = cond
}

function emit_assign(phase, lineno, rhs, dyn, syntax, cond) {
    if (dyn) {
        add_ev(phase, lineno, "ASSIGN_DYNAMIC", "DYNAMIC", syntax, cond)
    } else if (rhs == "") {
        add_ev(phase, lineno, "ASSIGN_INVALID", "EMPTY", syntax, cond)
    } else if (rhs ~ /^[0-9]+$/) {
        add_ev(phase, lineno, "ASSIGN", rhs, syntax, cond)
    } else {
        add_ev(phase, lineno, "ASSIGN_INVALID", "LITERAL:" rhs, syntax, cond)
    }
}

function analyze_segment(seg, lineno, has_chain,    nw, tok, tok_dyn, tok_quoted, idx, t, cur_depth, cond, phase, eq_pos, lhs, rhs, j, k, f_ch, syntax, fl_p, fl_n, fl_f, fl_r, fl_x, fl_pr, fl_px, has_cmd, rest, w, var_name, is_assign_word) {
    sub(/^[ \t]+/, "", seg)
    sub(/[ \t]+$/, "", seg)
    if (seg == "") return

    if (seg == "__SUBSHELL_OPEN__") {
        subshell_depth++
        return
    }
    if (seg == "__SUBSHELL_CLOSE__") {
        if (subshell_depth > 0) subshell_depth--
        cur_depth = if_depth + loop_depth + case_depth + brace_depth + subshell_depth
        if (is_profile == 1 && in_profiled_block == 1 && cur_depth <= profiled_enter_depth) {
            in_profiled_block = 0
            after_profiled = 1
        }
        return
    }

    nw = tokenize_seg(seg, tok, tok_dyn, tok_quoted)
    if (nw == 0) return

    idx = 1
    while (idx <= nw) {
        t = tok[idx]
        if (tok_quoted[idx] == 0 && t == "if") {
            if_depth++
            if (is_profile == 1 && in_profiled_block == 0 && seg ~ /profile\.d/) {
                in_profiled_block = 1
                profiled_enter_depth = if_depth + loop_depth + case_depth + brace_depth + subshell_depth - 1
                if (profiled_enter_depth < 0) profiled_enter_depth = 0
            }
            idx++
            continue
        }
        if (tok_quoted[idx] == 0 && (t == "then" || t == "do" || t == "else" || t == "elif" || t == "!" || t == "builtin" || t == "command")) {
            idx++
            continue
        }
        if (tok_quoted[idx] == 0 && (t == "for" || t == "while" || t == "until" || t == "select")) {
            loop_depth++
            line_has_non_tmout = 1
            if (is_profile == 1 && in_profiled_block == 0 && seg ~ /profile\.d/) {
                in_profiled_block = 1
                profiled_enter_depth = if_depth + loop_depth + case_depth + brace_depth + subshell_depth - 1
                if (profiled_enter_depth < 0) profiled_enter_depth = 0
            }
            return
        }
        if (tok_quoted[idx] == 0 && t == "case") {
            case_depth++
            line_has_non_tmout = 1
            return
        }
        if (tok_quoted[idx] == 0 && t == "{") {
            brace_depth++
            idx++
            continue
        }
        if (tok_quoted[idx] == 0 && t == "fi") {
            if (if_depth > 0) if_depth--
            idx++
            continue
        }
        if (tok_quoted[idx] == 0 && t == "done") {
            if (loop_depth > 0) loop_depth--
            idx++
            continue
        }
        if (tok_quoted[idx] == 0 && t == "esac") {
            if (case_depth > 0) case_depth--
            idx++
            continue
        }
        if (tok_quoted[idx] == 0 && t == "}") {
            if (brace_depth > 0) brace_depth--
            idx++
            continue
        }
        break
    }

    cur_depth = if_depth + loop_depth + case_depth + brace_depth + subshell_depth
    if (is_profile == 1 && in_profiled_block == 1 && cur_depth <= profiled_enter_depth) {
        in_profiled_block = 0
        after_profiled = 1
    }

    if (idx > nw) return

    if (cur_depth > max_depth_in_line) max_depth_in_line = cur_depth
    cond = (cur_depth > 0 || has_chain > 0) ? 1 : 0
    phase = (is_profile == 1 && after_profiled == 1) ? "AFTER_PROFILED" : "MAIN"

    t = tok[idx]

    # Function definition: name() ...
    if (tok_quoted[idx] == 0 && (t ~ /^[A-Za-z_][A-Za-z0-9_]*\(\)$/ || t == "function")) {
        line_has_non_tmout = 1
        return
    }

    # Leading variable assignments: VAR=VAL ...
    if (tok_quoted[idx] == 0 && t ~ /^[A-Za-z_][A-Za-z0-9_]*=/) {
        has_cmd = 0
        for (j = idx; j <= nw; j++) {
            if (!(tok_quoted[j] == 0 && tok[j] ~ /^[A-Za-z_][A-Za-z0-9_]*=/)) {
                has_cmd = 1
                break
            }
        }
        if (has_cmd) {
            line_has_non_tmout = 1
            for (k = idx; k < j; k++) {
                eq_pos = index(tok[k], "=")
                lhs = substr(tok[k], 1, eq_pos - 1)
                if (lhs == "TMOUT") {
                    add_ev(phase, lineno, "AMBIGUOUS", "PREFIX_ASSIGN", "posix", cond)
                }
            }
        } else {
            for (k = idx; k <= nw; k++) {
                eq_pos = index(tok[k], "=")
                lhs = substr(tok[k], 1, eq_pos - 1)
                rhs = substr(tok[k], eq_pos + 1)
                if (lhs == "TMOUT") {
                    emit_assign(phase, lineno, rhs, tok_dyn[k], "posix", cond)
                } else {
                    line_has_non_tmout = 1
                }
            }
        }
        return
    }

    if (tok_quoted[idx] == 0 && t == "export") {
        syntax = "posix"; fl_p = 0; fl_n = 0; fl_f = 0
        j = idx + 1
        while (j <= nw && tok_quoted[j] == 0 && tok[j] ~ /^-/) {
            if (tok[j] == "--") { j++; break }
            for (k = 2; k <= length(tok[j]); k++) {
                f_ch = substr(tok[j], k, 1)
                if (f_ch == "p") fl_p = 1
                else if (f_ch == "n") { fl_n = 1; syntax = "bash_only" }
                else if (f_ch == "f") { fl_f = 1; syntax = "bash_only" }
                else syntax = "bash_only"
            }
            j++
        }
        if (fl_f || j > nw) {
            line_has_non_tmout = 1
            return
        }
        for (; j <= nw; j++) {
            w = tok[j]
            eq_pos = index(w, "=")
            if (eq_pos > 0) {
                lhs = substr(w, 1, eq_pos - 1)
                rhs = substr(w, eq_pos + 1)
                if (lhs == "TMOUT") {
                    emit_assign(phase, lineno, rhs, tok_dyn[j], syntax, cond)
                    add_ev(phase, lineno, (fl_n ? "UNEXPORT" : "EXPORT"), "1", syntax, cond)
                } else {
                    line_has_non_tmout = 1
                }
            } else if (w == "TMOUT") {
                add_ev(phase, lineno, (fl_n ? "UNEXPORT" : "EXPORT"), "1", syntax, cond)
            } else {
                line_has_non_tmout = 1
            }
        }
        return
    }

    if (tok_quoted[idx] == 0 && t == "readonly") {
        syntax = "posix"; fl_p = 0; fl_f = 0
        j = idx + 1
        while (j <= nw && tok_quoted[j] == 0 && tok[j] ~ /^-/) {
            if (tok[j] == "--") { j++; break }
            for (k = 2; k <= length(tok[j]); k++) {
                f_ch = substr(tok[j], k, 1)
                if (f_ch == "p") fl_p = 1
                else if (f_ch == "f") { fl_f = 1; syntax = "bash_only" }
                else syntax = "bash_only"
            }
            j++
        }
        if (fl_f || j > nw) {
            line_has_non_tmout = 1
            return
        }
        for (; j <= nw; j++) {
            w = tok[j]
            eq_pos = index(w, "=")
            if (eq_pos > 0) {
                lhs = substr(w, 1, eq_pos - 1)
                rhs = substr(w, eq_pos + 1)
                if (lhs == "TMOUT") {
                    emit_assign(phase, lineno, rhs, tok_dyn[j], syntax, cond)
                    add_ev(phase, lineno, "READONLY", "1", syntax, cond)
                } else {
                    line_has_non_tmout = 1
                }
            } else if (w == "TMOUT") {
                add_ev(phase, lineno, "READONLY", "1", syntax, cond)
            } else {
                line_has_non_tmout = 1
            }
        }
        return
    }

    if (tok_quoted[idx] == 0 && (t == "declare" || t == "typeset")) {
        syntax = "bash_only"
        fl_r = 0; fl_x = 0; fl_pr = 0; fl_px = 0; fl_f = 0; fl_p = 0
        j = idx + 1
        while (j <= nw && tok_quoted[j] == 0 && tok[j] ~ /^[-+][A-Za-z]+$/) {
            if (tok[j] == "--") { j++; break }
            if (substr(tok[j], 1, 1) == "-") {
                for (k = 2; k <= length(tok[j]); k++) {
                    f_ch = substr(tok[j], k, 1)
                    if (f_ch == "r") fl_r = 1
                    else if (f_ch == "x") fl_x = 1
                    else if (f_ch == "f" || f_ch == "F") fl_f = 1
                    else if (f_ch == "p") fl_p = 1
                }
            } else {
                for (k = 2; k <= length(tok[j]); k++) {
                    f_ch = substr(tok[j], k, 1)
                    if (f_ch == "r") fl_pr = 1
                    else if (f_ch == "x") fl_px = 1
                }
            }
            j++
        }
        if (fl_f || j > nw) {
            line_has_non_tmout = 1
            return
        }
        for (; j <= nw; j++) {
            w = tok[j]
            eq_pos = index(w, "=")
            var_name = (eq_pos > 0) ? substr(w, 1, eq_pos - 1) : w
            if (var_name == "TMOUT") {
                if (eq_pos > 0) {
                    rhs = substr(w, eq_pos + 1)
                    emit_assign(phase, lineno, rhs, tok_dyn[j], syntax, cond)
                }
                if (fl_r) add_ev(phase, lineno, "READONLY", "1", syntax, cond)
                if (fl_x) add_ev(phase, lineno, "EXPORT", "1", syntax, cond)
                if (fl_px) add_ev(phase, lineno, "UNEXPORT", "1", syntax, cond)
                if (fl_pr) add_ev(phase, lineno, "AMBIGUOUS", "PLUS_R", syntax, cond)
                if (eq_pos == 0 && !fl_r && !fl_x && !fl_px && !fl_pr) {
                    add_ev(phase, lineno, "DECLARE_ONLY", "1", syntax, cond)
                }
            } else {
                line_has_non_tmout = 1
            }
        }
        return
    }

    if (tok_quoted[idx] == 0 && t == "unset") {
        fl_f = 0
        j = idx + 1
        while (j <= nw && tok_quoted[j] == 0 && tok[j] ~ /^-/) {
            if (tok[j] == "--") { j++; break }
            if (index(tok[j], "f") > 0) fl_f = 1
            j++
        }
        if (fl_f || j > nw) {
            line_has_non_tmout = 1
            return
        }
        for (; j <= nw; j++) {
            if (tok[j] == "TMOUT") {
                add_ev(phase, lineno, "UNSET", "1", "posix", cond)
            } else {
                line_has_non_tmout = 1
            }
        }
        return
    }

    if (tok_quoted[idx] == 0 && t == "eval") {
        line_has_non_tmout = 1
        rest = ""
        for (j = idx + 1; j <= nw; j++) rest = rest " " tok[j]
        if (rest ~ /(^|[^A-Za-z0-9_])TMOUT([^A-Za-z0-9_]|$)/) {
            add_ev(phase, lineno, "AMBIGUOUS", "EVAL", "posix", cond)
        }
        return
    }

    # Any other command (including echo "$TMOUT", [ -n "$TMOUT" ], etc.)
    line_has_non_tmout = 1
}

function analyze_logical_line(line_buf, lineno, multiline,    segs, op_flags, n_segs, s, line_safe, i) {
    ev_cnt = 0
    line_has_non_tmout = 0
    max_depth_in_line = if_depth + loop_depth + case_depth + brace_depth + subshell_depth
    n_segs = split_segments(line_buf, segs, op_flags)
    for (s = 1; s <= n_segs; s++) {
        analyze_segment(segs[s], lineno, op_flags["chain"])
    }
    if (line_has_non_tmout) file_has_non_tmout = 1
    line_safe = (multiline == 0 && max_depth_in_line == 0 && op_flags["chain"] == 0 && line_has_non_tmout == 0) ? 1 : 0
    for (i = 1; i <= ev_cnt; i++) {
        printf "EVENT\t%s\t%s\t%d\t%s\t%s\t%s\t%d\t%d\n", \
            fname, ev_phase[i], ev_lineno[i], ev_kind[i], ev_val[i], ev_syntax[i], ev_cond[i], line_safe
    }
}

{
    line = $0
    sub(/\r$/, "", line)

    if (in_heredoc) {
        chk = line
        if (heredoc_strip) sub(/^\t+/, "", chk)
        if (chk == heredoc_delim) {
            in_heredoc = 0
            heredoc_delim = ""
            heredoc_strip = 0
        }
        next
    }

    if (buf == "") {
        start_lineno = NR
        was_multiline = 0
        in_sq = 0
        in_dq = 0
    } else {
        was_multiline = 1
    }

    len = length(line)
    out = ""
    continued = 0
    prev_ch = ""

    for (i = 1; i <= len; i++) {
        ch = substr(line, i, 1)
        if (in_sq) {
            if (ch == "'") in_sq = 0
            out = out ch
            prev_ch = ch
        } else if (in_dq) {
            if (ch == "\\") {
                if (i == len) {
                    continued = 1
                    break
                }
                out = out ch substr(line, i + 1, 1)
                i++
                prev_ch = substr(line, i, 1)
            } else {
                if (ch == "\"") in_dq = 0
                out = out ch
                prev_ch = ch
            }
        } else {
            if (ch == "\\") {
                if (i == len) {
                    continued = 1
                    break
                }
                out = out ch substr(line, i + 1, 1)
                i++
                prev_ch = substr(line, i, 1)
            } else if (ch == "'") {
                in_sq = 1
                out = out ch
                prev_ch = ch
            } else if (ch == "\"") {
                in_dq = 1
                out = out ch
                prev_ch = ch
            } else if (ch == "#") {
                if (i == 1 || prev_ch ~ /[ \t;&|()<>]/) {
                    break
                }
                out = out ch
                prev_ch = ch
            } else if (ch == "<" && substr(line, i, 2) == "<<" && substr(line, i, 3) != "<<<") {
                out = out "<<"
                new_i = parse_heredoc_delim(line, i + 2)
                if (new_i >= i + 2) {
                    out = out substr(line, i + 2, new_i - (i + 1))
                    i = new_i
                } else {
                    i++
                }
                prev_ch = substr(line, i, 1)
            } else {
                out = out ch
                prev_ch = ch
            }
        }
    }

    if (continued || in_sq || in_dq) {
        was_multiline = 1
        if (continued) {
            buf = buf out
        } else {
            buf = buf out "\n"
        }
        next
    }

    buf = buf out
    analyze_logical_line(buf, start_lineno, was_multiline)
    buf = ""
    was_multiline = 0

    if (next_heredoc) {
        in_heredoc = 1
        heredoc_delim = next_heredoc_delim
        heredoc_strip = next_heredoc_strip
        next_heredoc = 0
        next_heredoc_delim = ""
        next_heredoc_strip = 0
    }
}

END {
    if (buf != "") {
        analyze_logical_line(buf, start_lineno, was_multiline)
    }
    printf "FILE_META\t%s\t%d\n", fname, file_has_non_tmout
}
AWK_EOF

profile_d_dir="${root}/etc/profile.d"
if [[ -d "$profile_d_dir" && ( ! -r "$profile_d_dir" || ! -x "$profile_d_dir" ) ]]; then
    echo "Unable to read $profile_d_dir"
    exit 2
fi

candidate_files=()
sorted_profile_d=()
for f in "${root}/etc/profile" "${root}/etc/bash.bashrc" "${root}/etc/bashrc"; do
    if [[ -L "$f" && ! -e "$f" ]]; then
        continue
    fi
    if [[ -e "$f" ]]; then
        if [[ ! -r "$f" ]]; then
            echo "Unable to read $f"
            exit 2
        fi
        candidate_files+=("$f")
    fi
done

if [[ -d "$profile_d_dir" ]]; then
    profile_d_files=("${profile_d_dir}"/*.sh)
    if (( ${#profile_d_files[@]} > 0 )); then
        mapfile -t sorted_profile_d < <(printf '%s\n' "${profile_d_files[@]}" | LC_ALL=C sort)
        for f in "${sorted_profile_d[@]}"; do
            if [[ -L "$f" && ! -e "$f" ]]; then
                continue
            fi
            if [[ -e "$f" ]]; then
                if [[ ! -r "$f" ]]; then
                    echo "Unable to read $f"
                    exit 2
                fi
                candidate_files+=("$f")
            fi
        done
    fi
fi

all_events=()
for f in "${candidate_files[@]}"; do
    is_profile=0
    [[ "$f" == "${root}/etc/profile" ]] && is_profile=1
    parse_out=$(awk -v fname="$f" -v is_profile="$is_profile" "$TMOUT_AWK" "$f") || {
        echo "Unable to parse $f"
        exit 2
    }
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        if [[ "$line" == EVENT$'\t'* ]]; then
            all_events+=("$line")
        fi
    done <<< "$parse_out"
done

if (( ${#all_events[@]} == 0 )); then
    echo "TMOUT=not configured"
    exit 1
fi

eval_tmout_chain() {
    local mode="$1"
    local -n out_issues="$2"
    local -n out_val="$3"
    local -n out_ro="$4"
    local -n out_exp="$5"
    local -n out_file="$6"

    out_issues=()
    out_val=""
    out_ro=0
    out_exp=0
    out_file=""

    local set_flag=0
    local steps=()
    local f

    steps+=("${root}/etc/profile|MAIN")
    if [[ "$mode" == "bash" ]]; then
        steps+=("${root}/etc/bash.bashrc|MAIN")
        steps+=("${root}/etc/bashrc|MAIN")
    fi
    if (( ${#sorted_profile_d[@]} > 0 )); then
        for f in "${sorted_profile_d[@]}"; do
            steps+=("${f}|MAIN")
        done
    fi
    steps+=("${root}/etc/profile|AFTER_PROFILED")

    local step step_file step_phase ev ev_type ev_file ev_phase ev_lineno ev_kind ev_val ev_syntax ev_cond ev_safe num
    for step in "${steps[@]}"; do
        step_file="${step%|*}"
        step_phase="${step#*|}"
        for ev in "${all_events[@]}"; do
            IFS=$'\t' read -r ev_type ev_file ev_phase ev_lineno ev_kind ev_val ev_syntax ev_cond ev_safe <<< "$ev"
            [[ "$ev_file" == "$step_file" && "$ev_phase" == "$step_phase" ]] || continue

            if [[ "$mode" == "posix" && "$ev_syntax" == "bash_only" ]]; then
                out_issues+=("bash-only syntax in shared POSIX profile ${ev_file}:${ev_lineno}")
                continue
            fi

            if [[ "$ev_cond" == "1" ]]; then
                out_issues+=("conditional/chained TMOUT in ${ev_file}:${ev_lineno}")
                continue
            fi

            case "$ev_kind" in
                ASSIGN)
                    num=$((10#$ev_val))
                    if (( out_ro == 1 )); then
                        out_issues+=("readonly reassignment conflict in ${ev_file}:${ev_lineno}")
                    elif (( num < 1 || num > TMOUT_MAX )); then
                        out_issues+=("out-of-range TMOUT=${ev_val} in ${ev_file}:${ev_lineno}")
                        set_flag=1
                        out_val="$num"
                        out_file="$ev_file"
                    else
                        set_flag=1
                        out_val="$num"
                        out_file="$ev_file"
                    fi
                    ;;
                ASSIGN_INVALID)
                    if (( out_ro == 1 )); then
                        out_issues+=("readonly reassignment conflict in ${ev_file}:${ev_lineno}")
                    fi
                    out_issues+=("invalid TMOUT (${ev_val}) in ${ev_file}:${ev_lineno}")
                    ;;
                ASSIGN_DYNAMIC)
                    if (( out_ro == 1 )); then
                        out_issues+=("readonly reassignment conflict in ${ev_file}:${ev_lineno}")
                    fi
                    out_issues+=("dynamic TMOUT assignment in ${ev_file}:${ev_lineno}")
                    ;;
                READONLY)
                    out_ro=1
                    out_file="${out_file:-$ev_file}"
                    ;;
                EXPORT)
                    out_exp=1
                    out_file="${out_file:-$ev_file}"
                    ;;
                UNEXPORT)
                    out_exp=0
                    out_issues+=("TMOUT unexported in ${ev_file}:${ev_lineno}")
                    ;;
                UNSET)
                    if (( out_ro == 1 )); then
                        out_issues+=("unset readonly TMOUT conflict in ${ev_file}:${ev_lineno}")
                    else
                        set_flag=0
                        out_val=""
                        out_exp=0
                        out_issues+=("TMOUT unset in ${ev_file}:${ev_lineno}")
                    fi
                    ;;
                DECLARE_ONLY)
                    out_issues+=("declare TMOUT without value/attributes in ${ev_file}:${ev_lineno}")
                    ;;
                AMBIGUOUS)
                    out_issues+=("ambiguous TMOUT (${ev_val}) in ${ev_file}:${ev_lineno}")
                    ;;
            esac
        done
    done

    if (( set_flag == 0 )); then
        out_issues+=("TMOUT not assigned in ${mode} startup chain")
    elif (( out_val < 1 || out_val > TMOUT_MAX )); then
        out_issues+=("effective TMOUT=${out_val} out of range 1..${TMOUT_MAX} in ${mode}")
    fi
    if (( out_ro != 1 )); then
        out_issues+=("TMOUT not readonly in ${mode}")
    fi
    if (( out_exp != 1 )); then
        out_issues+=("TMOUT not exported in ${mode}")
    fi
}

posix_issues=(); posix_val=""; posix_ro=0; posix_exp=0; posix_file=""
bash_issues=(); bash_val=""; bash_ro=0; bash_exp=0; bash_file=""

eval_tmout_chain "posix" posix_issues posix_val posix_ro posix_exp posix_file
eval_tmout_chain "bash" bash_issues bash_val bash_ro bash_exp bash_file

if (( ${#posix_issues[@]} == 0 && ${#bash_issues[@]} == 0 )); then
    echo "File=${posix_file}, TMOUT=${posix_val}, Readonly=true, Export=true"
    exit 0
fi

combined_issues=()
for iss in "${posix_issues[@]+"${posix_issues[@]}"}" "${bash_issues[@]+"${bash_issues[@]}"}"; do
    dup=0
    if (( ${#combined_issues[@]} > 0 )); then
        for seen_iss in "${combined_issues[@]}"; do
            if [[ "$seen_iss" == "$iss" ]]; then
                dup=1
                break
            fi
        done
    fi
    (( dup == 0 )) && combined_issues+=("$iss")
done

ro_str="false"; (( posix_ro == 1 && bash_ro == 1 )) && ro_str="true"
exp_str="false"; (( posix_exp == 1 && bash_exp == 1 )) && exp_str="true"
disp_file="${posix_file:-${bash_file:-N/A}}"
disp_val="${posix_val:-${bash_val:-N/A}}"
issues_joined=$(IFS='; '; printf '%s' "${combined_issues[*]}")

echo "File=${disp_file}, TMOUT=${disp_val}, Readonly=${ro_str}, Export=${exp_str}, Issues=${issues_joined}"
exit 1
