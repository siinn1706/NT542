#!/usr/bin/env bash
# =============================================================================
# REMEDIATION CIS 5.4.3.2 - Cau hinh TMOUT cho shell dang nhap
# Ket qua mong muon: file /etc/profile.d/50-tmout.sh chua (cu phap POSIX, chay duoc
# ca sh va bash):
#     TMOUT=900 ; readonly TMOUT ; export TMOUT
# Cac buoc:
#   1. Dung lai dung bo phan tich AWK + mo phong giong audit; neu da dat -> thoat
#   2. CONG AN TOAN: neu co dong TMOUT phuc tap (trong if, chuoi lenh, gia tri dong,
#      eval...) -> dung lai exit 2, de nguoi quan tri xu ly tay (khong sua bua)
#   3. Neu dang co gia tri hop le CHAT HON (vd 300) -> giu gia tri do
#   4. Comment cac dong TMOUT o file khac (tranh xung dot/ghi de), co backup
#   5. Ghi file dich qua file tam + kiem tra cu phap bang dash va bash -n roi moi mv
# Tuy chon: --dry-run / DRY_RUN=1; TMOUT_VALUE de doi gia tri (1..900)
# exit 0 = thanh cong/da dat, 2 = loi hoac can xu ly tay
# =============================================================================
# CIS 5.4.3.2 - Ensure default user shell timeout is configured (remediation)

# Che do an toan cua bash; nullglob cho glob profile.d
set -euo pipefail
export LC_ALL=C
shopt -s nullglob

# Doc tham so dong lenh: chi chap nhan --dry-run
DRY_RUN="${DRY_RUN:-0}"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        *)
            echo "Usage: $0 [--dry-run]" >&2
            exit 2
            ;;
    esac
done

# Cau hinh: file dich, gia tri yeu cau (mac dinh 900), thu muc backup va run_id
# (moi lan chay 1 thu muc backup rieng theo thoi gian UTC + PID)
TMOUT_MAX=900
root="${CIS_TMOUT_ROOT:-}"
root="${root%/}"
target="${TMOUT_TARGET_FILE:-${root}/etc/profile.d/50-tmout.sh}"
requested_value="${TMOUT_VALUE:-$TMOUT_MAX}"
backup_root="${CIS_BACKUP_DIR:-/var/backups/cis-member3}"
run_id="${CIS_RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)-$$}"

# Kiem tra TMOUT_VALUE la so nguyen trong 1..900, sai -> exit 2
if ! [[ "$requested_value" =~ ^[0-9]+$ ]]; then
    echo "TMOUT_VALUE must be an integer between 1 and $TMOUT_MAX (got: $requested_value)" >&2
    exit 2
fi
desired_val=$((10#$requested_value))
if (( desired_val < 1 || desired_val > TMOUT_MAX )); then
    echo "TMOUT_VALUE must be between 1 and $TMOUT_MAX (got: $desired_val)" >&2
    exit 2
fi

# Chuong trinh AWK phan tich TMOUT (giong het ban trong script audit)
IFS= read -r -d '' TMOUT_AWK <<'AWK_EOF' || true
# ===================== CHUONG TRINH AWK (TMOUT_AWK) =====================
# Day la mot bo phan tich cu phap shell thu nho viet bang awk.
# Muc dich: doc tung file khoi dong shell va tim MOI cau lenh lien quan TMOUT
# (gan gia tri, readonly, export, unset, declare/typeset...) mot cach CHINH XAC:
#   - bo qua noi dung trong chuoi '...' / "...", comment #, here-doc
#   - ghep dong noi tiep bang dau \
#   - tach cau lenh theo ; && || |
#   - theo doi do sau if/for/while/case/{ }/( ) de biet lenh co nam trong dieu kien khong
# Ket qua in ra dang dong 'EVENT<TAB>file<TAB>phase<TAB>dong<TAB>loai<TAB>gia_tri<TAB>cu_phap<TAB>co_dieu_kien<TAB>an_toan'
# va cuoi file 1 dong 'FILE_META<TAB>file<TAB>co_lenh_khac_TMOUT'.
# Ly do khong dung grep don gian: grep se nham comment, chuoi, lenh trong if...
# =========================================================================
# BEGIN: khoi tao cac bien trang thai cua bo phan tich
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

# parse_heredoc_delim: doc ky hieu ket thuc here-doc sau '<<' (ho tro '<<-' va
# ky hieu co nhay) de cac dong ben trong here-doc duoc bo qua, khong bi hieu nham la lenh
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

# split_segments: cat 1 dong lenh logic thanh cac doan theo ; & && || |
# (ton trong nhay don/kep, backtick, $( ) ). op_flags["chain"]=1 neu co && || |
# -> TMOUT nam trong chuoi lenh co dieu kien thi khong chac chan duoc ap dung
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

# tokenize_seg: tach 1 doan lenh thanh cac tu (token), danh dau tu nao co
# phan dong ($var, $(...)) va tu nao nam trong dau nhay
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

# add_ev: luu 1 su kien TMOUT vao mang tam (in ra sau khi phan tich xong dong)
function add_ev(phase, lineno, kind, val, syntax, cond) {
    ev_cnt++
    ev_phase[ev_cnt] = phase
    ev_lineno[ev_cnt] = lineno
    ev_kind[ev_cnt] = kind
    ev_val[ev_cnt] = val
    ev_syntax[ev_cnt] = syntax
    ev_cond[ev_cnt] = cond
}

# emit_assign: phan loai phep gan TMOUT=<gia tri>:
#   ASSIGN          : so nguyen hop le
#   ASSIGN_DYNAMIC  : gia tri tinh luc chay ($x, $(...)) -> khong kiem chung duoc
#   ASSIGN_INVALID  : rong hoac chu (vd TMOUT=abc)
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

# analyze_segment: phan tich 1 doan lenh:
#   - cap nhat do sau if/for/while/case/{ }/( ) (lenh trong khoi -> co dieu kien)
#   - nhan dien khoi 'for i in /etc/profile.d/*.sh' trong /etc/profile de biet lenh TMOUT
#     nam TRUOC hay SAU khi profile.d duoc nap (phase MAIN / AFTER_PROFILED)
#   - nhan dien: TMOUT=..., readonly/export/declare/typeset/local [-r -x +x] TMOUT,
#     unset TMOUT, eval ... -> sinh su kien READONLY / EXPORT / UNEXPORT / UNSET /
#     DECLARE_ONLY / AMBIGUOUS ...
#   - danh dau cu phap 'bash_only' (vd declare/typeset) vi /etc/profile dung chung
#     cho ca sh (dash) -> cu phap rieng bash se loi o dash
function analyze_segment(seg, lineno, has_chain,    nw, tok, tok_dyn, tok_quoted, idx, t, cur_depth, cond, phase, eq_pos, lhs, rhs, j, k, f_ch, syntax, fl_p, fl_n, fl_f, fl_r, fl_x, fl_pr, fl_px, has_cmd, rest, w, var_name) {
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

    if (tok_quoted[idx] == 0 && (t ~ /^[A-Za-z_][A-Za-z0-9_]*\(\)$/ || t == "function")) {
        line_has_non_tmout = 1
        return
    }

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

    line_has_non_tmout = 1
}

# analyze_logical_line: xu ly 1 dong logic (da ghep dong noi tiep):
# tach doan -> phan tich tung doan -> in cac EVENT.
# line_safe=1 khi dong don gian (1 dong, khong long trong khoi, khong chuoi lenh,
# khong co lenh khac) -> remediation chi duoc phep tu dong comment nhung dong an toan nay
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
    # Khoi chinh: chay cho MOI dong cua file dau vao
    #   - dang trong here-doc -> bo qua toi khi gap ky hieu ket thuc
    #   - duyet tung ky tu: theo doi nhay don/kep, cat bo comment #, nhan dien '<<'
    #   - dong ket thuc bang \ hoac chuoi chua dong -> ghep voi dong sau (buf)
    #   - du 1 dong logic -> analyze_logical_line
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

# END: xu ly phan con lai trong buf va in FILE_META (file co lenh nao khac TMOUT khong)
END {
    if (buf != "") {
        analyze_logical_line(buf, start_lineno, was_multiline)
    }
    printf "FILE_META\t%s\t%d\n", fname, file_has_non_tmout
}
AWK_EOF

# ===================== PHAN BASH: THU THAP FILE =====================
# Thu muc /etc/profile.d ton tai ma khong doc duoc -> ERROR
profile_d_dir="${root}/etc/profile.d"
if [[ -d "$profile_d_dir" && ( ! -r "$profile_d_dir" || ! -x "$profile_d_dir" ) ]]; then
    echo "Unable to read $profile_d_dir" >&2
    exit 2
fi

# Danh sach file khoi dong shell can kiem tra:
#   /etc/profile, /etc/bash.bashrc, /etc/bashrc (neu co) + /etc/profile.d/*.sh (sap xep A-Z
#   dung thu tu shell nap). Bo qua symlink hong; file khong doc duoc -> ERROR.
candidate_files=()
sorted_profile_d=()
for f in "${root}/etc/profile" "${root}/etc/bash.bashrc" "${root}/etc/bashrc"; do
    if [[ -L "$f" && ! -e "$f" ]]; then
        continue
    fi
    if [[ -e "$f" ]]; then
        if [[ ! -r "$f" ]]; then
            echo "Unable to read $f" >&2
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
                    echo "Unable to read $f" >&2
                    exit 2
                fi
                candidate_files+=("$f")
            fi
        done
    fi
fi

# Chay AWK tren tung file va ghi nho:
#   all_events        : tat ca su kien TMOUT
#   file_tmout_lines  : so dong co TMOUT trong tung file (de comment sau nay)
#   file_has_non_tmout: file co lenh khac ngoai TMOUT khong (quyet dinh ghi de hay noi them)
all_events=()
declare -A file_has_non_tmout=()
declare -A file_tmout_lines=()

for f in "${candidate_files[@]}"; do
    is_profile=0
    [[ "$f" == "${root}/etc/profile" ]] && is_profile=1
    parse_out=$(awk -v fname="$f" -v is_profile="$is_profile" "$TMOUT_AWK" "$f") || {
        echo "Unable to parse $f" >&2
        exit 2
    }
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        if [[ "$line" == EVENT$'\t'* ]]; then
            all_events+=("$line")
            IFS=$'\t' read -r _ ev_f _ ev_ln _ <<< "$line"
            file_tmout_lines["$ev_f"]="${file_tmout_lines[$ev_f]:-} ${ev_ln}"
        elif [[ "$line" == FILE_META$'\t'* ]]; then
            IFS=$'\t' read -r _ meta_f meta_non <<< "$line"
            file_has_non_tmout["$meta_f"]="$meta_non"
        fi
    done <<< "$parse_out"
done

# eval_tmout_chain: MO PHONG thu tu shell nap file khi dang nhap de tinh gia tri
# TMOUT cuoi cung, voi 2 che do:
#   posix: sh/dash dang nhap -> /etc/profile -> profile.d/*.sh -> phan sau cua /etc/profile
#   bash : them /etc/bash.bashrc va /etc/bashrc
# Duyet cac EVENT theo dung thu tu do va ap dung:
#   ASSIGN -> gan gia tri (ngoai 1..900 thi ghi loi); READONLY/EXPORT -> bat co;
#   UNSET/UNEXPORT -> loi; gan lai sau readonly -> xung dot; co dieu kien/dong -> loi
# Ket thuc: yeu cau TMOUT da gan, 1..900, readonly va export trong ca 2 che do.
# Dung 'local -n' (nameref) de tra nhieu ket qua ra bien cua noi goi.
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
                ASSIGN_INVALID|ASSIGN_DYNAMIC|UNEXPORT|DECLARE_ONLY|AMBIGUOUS)
                    out_issues+=("${ev_kind} in ${ev_file}:${ev_lineno}")
                    ;;
                READONLY)
                    out_ro=1
                    out_file="${out_file:-$ev_file}"
                    ;;
                EXPORT)
                    out_exp=1
                    out_file="${out_file:-$ev_file}"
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
            esac
        done
    done

    if (( set_flag == 0 || out_ro != 1 || out_exp != 1 )); then
        out_issues+=("incomplete TMOUT configuration in ${mode}")
    elif (( out_val < 1 || out_val > TMOUT_MAX )); then
        out_issues+=("out-of-range effective TMOUT in ${mode}")
    fi
}

posix_issues=(); posix_val=""; posix_ro=0; posix_exp=0; posix_file=""
bash_issues=(); bash_val=""; bash_ro=0; bash_exp=0; bash_file=""

# Buoc 1: neu da dat ca posix va bash -> khong lam gi (idempotent)
if (( ${#all_events[@]} > 0 )); then
    eval_tmout_chain "posix" posix_issues posix_val posix_ro posix_exp posix_file
    eval_tmout_chain "bash" bash_issues bash_val bash_ro bash_exp bash_file
    if (( ${#posix_issues[@]} == 0 && ${#bash_issues[@]} == 0 )); then
        echo "TMOUT already compliant (File=${posix_file}, TMOUT=${posix_val}); no changes needed"
        exit 0
    fi
fi

# Safety gate: stop without modifying anything if any TMOUT reference is unsafe/ambiguous
if (( ${#all_events[@]} > 0 )); then
    for ev in "${all_events[@]}"; do
        IFS=$'\t' read -r _ ev_file _ ev_lineno ev_kind ev_val _ ev_cond ev_safe <<< "$ev"
        if [[ "$ev_safe" != "1" || "$ev_cond" == "1" || "$ev_kind" == "ASSIGN_DYNAMIC" || "$ev_kind" == "AMBIGUOUS" ]]; then
            echo "Unsafe or ambiguous TMOUT configuration in ${ev_file}:${ev_lineno} (kind=${ev_kind}, cond=${ev_cond}, safe=${ev_safe}); manual review required" >&2
            exit 2
        fi
    done

    # Buoc 3: giu gia tri nho hon (chat hon) neu he thong da co, vi CIS chi yeu cau <= 900
    # Preserve a stricter valid TMOUT value (1..900) if already configured
    for ev in "${all_events[@]}"; do
        IFS=$'\t' read -r _ _ _ _ ev_kind ev_val _ _ _ <<< "$ev"
        if [[ "$ev_kind" == "ASSIGN" ]]; then
            num=$((10#$ev_val))
            if (( num >= 1 && num <= TMOUT_MAX && num < desired_val )); then
                desired_val="$num"
            fi
        fi
    done
fi

# Buoc 4a: cac file khac (khong phai file dich) co dong TMOUT -> se bi comment
# Identify conflicting files (every file with TMOUT events other than target)
conflict_files=()
for f in "${candidate_files[@]}"; do
    [[ "$f" == "$target" ]] && continue
    [[ -n "${file_tmout_lines[$f]:-}" ]] && conflict_files+=("$f")
done

# plan_backup_path: tinh ten file backup (duong dan doi '/' -> '_'), trung ten thi them .2 .3
backup_dir="${backup_root}/${run_id}"
declare -A used_backup_names=()

plan_backup_path() {
    local real_src="$1"
    local flat_name="${real_src#/}"
    flat_name="${flat_name//\//_}"
    [[ -n "$flat_name" ]] || flat_name="file"
    local candidate="${backup_dir}/${flat_name}"
    if [[ -n "${used_backup_names[$candidate]:-}" || -e "$candidate" ]]; then
        local idx=2
        while [[ -n "${used_backup_names[${candidate}.${idx}]:-}" || -e "${candidate}.${idx}" ]]; do
            ((idx++))
        done
        candidate="${candidate}.${idx}"
    fi
    used_backup_names["$candidate"]=1
    printf '%s\n' "$candidate"
}

# Che do chay thu: in ra se backup/comment/ghi file nao roi thoat
if [[ "$DRY_RUN" == "1" ]]; then
    for f in "${conflict_files[@]}"; do
        real_f=$(readlink -f -- "$f")
        bpath=$(plan_backup_path "$real_f")
        echo "[dry-run] backup $real_f -> $bpath"
        echo "[dry-run] comment out TMOUT lines (${file_tmout_lines[$f]# }) in $real_f"
    done
    if [[ -e "$target" ]]; then
        real_t=$(readlink -f -- "$target")
        bpath=$(plan_backup_path "$real_t")
        echo "[dry-run] backup $real_t -> $bpath"
    fi
    echo "[dry-run] write POSIX TMOUT=$desired_val (readonly, export) to $target"
    exit 0
fi

# Sua file he thong that bat buoc root
if [[ -z "$root" && $EUID -ne 0 ]]; then
    echo "Must run as root to modify system shell profiles" >&2
    exit 2
fi

# Dung dash (sh mac dinh cua Ubuntu) de kiem tra cu phap POSIX; khong co thi dung sh
check_posix_cmd=""
if command -v dash >/dev/null 2>&1; then
    check_posix_cmd="dash"
else
    check_posix_cmd="sh"
fi

# ensure_backup_dir: tao thu muc backup quyen 0700, chu root
ensure_backup_dir() {
    if [[ ! -d "$backup_root" ]]; then
        mkdir -p -- "$backup_root"
        chmod 0700 -- "$backup_root"
        if [[ $EUID -eq 0 ]]; then chown 0:0 -- "$backup_root"; fi
    fi
    if [[ ! -d "$backup_dir" ]]; then
        mkdir -p -- "$backup_dir"
        chmod 0700 -- "$backup_dir"
        if [[ $EUID -eq 0 ]]; then chown 0:0 -- "$backup_dir"; fi
    fi
}

# backup_file: sao luu file (cp -a giu quyen) + ghi metadata.log (quyen/uid/gid goc)
backup_file() {
    local real_src="$1"
    local bpath
    ensure_backup_dir
    bpath=$(plan_backup_path "$real_src")
    cp -a -- "$real_src" "$bpath"
    local stat_meta orig_mode orig_uid orig_gid meta_file
    stat_meta=$(stat -c '%a %u %g' -- "$real_src")
    read -r orig_mode orig_uid orig_gid <<< "$stat_meta"
    meta_file="${backup_dir}/metadata.log"
    printf 'timestamp=%s rule=5.4.3.2 source=%s backup=%s mode=%s uid=%s gid=%s\n' \
        "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$real_src" "$bpath" \
        "$orig_mode" "$orig_uid" "$orig_gid" >> "$meta_file"
    chmod 0600 -- "$meta_file"
    if [[ $EUID -eq 0 ]]; then chown 0:0 -- "$meta_file"; fi
}

# cleanup + trap EXIT: xoa file tam neu script dung giua chung
tmp=""
cleanup() {
    if [[ -n "${tmp:-}" && -e "$tmp" ]]; then rm -f -- "$tmp"; fi
}
trap cleanup EXIT

# comment_tmout_lines: chep file src sang dst, cac dong co so thu tu trong lines_csv
# duoc doi thanh '# disabled by CIS 5.4.3.2: <noi dung cu>' (khong xoa, de con truy vet)
comment_tmout_lines() {
    local src="$1"
    local dst="$2"
    local lines_csv="$3"
    awk -v lines_csv="$lines_csv" '
        BEGIN {
            n = split(lines_csv, arr, " ")
            for (i = 1; i <= n; i++) {
                if (arr[i] != "") target_ln[arr[i] + 0] = 1
            }
        }
        {
            if (NR in target_ln) {
                printf "# disabled by CIS 5.4.3.2: %s\n", $0
            } else {
                print $0
            }
        }
    ' "$src" > "$dst"
}

# Buoc 4b: voi moi file xung dot: backup -> comment dong TMOUT vao file tam ->
# kiem tra cu phap (bash -n, va dash -n neu file goc von hop le POSIX) ->
# giu nguyen quyen/owner -> mv thay the file goc (thay the nguyen tu)
for f in "${conflict_files[@]}"; do
    real_f=$(readlink -f -- "$f") || {
        echo "Unable to resolve $f" >&2
        exit 2
    }
    if [[ ! -f "$real_f" || ! -r "$real_f" ]]; then
        echo "Unable to read $real_f" >&2
        exit 2
    fi

    orig_posix_ok=0
    if [[ "$f" != */bash.bashrc && "$f" != */bashrc ]]; then
        if "$check_posix_cmd" -n "$real_f" >/dev/null 2>&1; then
            orig_posix_ok=1
        fi
    fi

    backup_file "$real_f"
    tmp=$(mktemp "$(dirname -- "$real_f")/.tmout.cis.XXXXXX")
    comment_tmout_lines "$real_f" "$tmp" "${file_tmout_lines[$f]}"

    if ! bash -n "$tmp"; then
        echo "Syntax check failed (bash) after editing $real_f; aborting without modifying $real_f" >&2
        exit 2
    fi
    if (( orig_posix_ok == 1 )); then
        if ! "$check_posix_cmd" -n "$tmp"; then
            echo "Syntax check failed ($check_posix_cmd) after editing $real_f; aborting without modifying $real_f" >&2
            exit 2
        fi
    fi

    chmod --reference="$real_f" -- "$tmp"
    if [[ $EUID -eq 0 ]]; then
        chown --reference="$real_f" -- "$tmp"
    fi
    mv -f -- "$tmp" "$real_f"
    tmp=""
done

# Buoc 5: chuan bi file dich /etc/profile.d/50-tmout.sh (backup neu da ton tai)
target_dir=$(dirname -- "$target")
mkdir -p -- "$target_dir"

real_target="$target"
if [[ -e "$target" ]]; then
    real_target=$(readlink -f -- "$target") || {
        echo "Unable to resolve $target" >&2
        exit 2
    }
    backup_file "$real_target"
fi

# Tao noi dung file dich:
#   - neu file dich da co lenh khac: giu noi dung, comment dong TMOUT cu, noi them 4 dong moi
#   - nguoc lai: ghi moi hoan toan 4 dong (comment + TMOUT= + readonly + export)
tmp=$(mktemp "$(dirname -- "$real_target")/.tmout-target.cis.XXXXXX")
if [[ -e "$real_target" && "${file_has_non_tmout[$target]:-0}" == "1" ]]; then
    if [[ -n "${file_tmout_lines[$target]:-}" ]]; then
        comment_tmout_lines "$real_target" "$tmp" "${file_tmout_lines[$target]}"
    else
        cat -- "$real_target" > "$tmp"
    fi
    printf '\n# CIS 5.4.3.2 - Ensure default user shell timeout is configured\nTMOUT=%d\nreadonly TMOUT\nexport TMOUT\n' \
        "$desired_val" >> "$tmp"
else
    printf '# CIS 5.4.3.2 - Ensure default user shell timeout is configured\nTMOUT=%d\nreadonly TMOUT\nexport TMOUT\n' \
        "$desired_val" > "$tmp"
fi

# Kiem tra cu phap file moi bang ca dash va bash truoc khi ap dung
if ! "$check_posix_cmd" -n "$tmp"; then
    echo "Syntax check failed ($check_posix_cmd) for generated $target" >&2
    exit 2
fi
if ! bash -n "$tmp"; then
    echo "Syntax check failed (bash) for generated $target" >&2
    exit 2
fi

# Quyen 0644, chu root:root -> mv vao vi tri that (nguyen tu, khong co luc file do dang)
chmod 0644 -- "$tmp"
if [[ $EUID -eq 0 ]]; then
    chown 0:0 -- "$tmp"
fi
mv -f -- "$tmp" "$real_target"
tmp=""

echo "Configured $target with POSIX TMOUT=$desired_val (backup: $backup_dir)"
exit 0
