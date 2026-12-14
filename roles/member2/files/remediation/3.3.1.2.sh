#!/usr/bin/env bash
# =============================================================================
# REMEDIATION CIS 3.3.1.2 - Dat net.ipv4.conf.all.forwarding = 0
# Co che an toan: moi file truoc khi sua deu duoc backup; neu bat ky buoc nao
# loi thi trap EXIT tu dong ROLLBACK ve trang thai cu.
# Tham so lien ket: kernel dong bo net.ipv4.ip_forward <-> conf.all.forwarding,
# nen dong dat 1 cho tham so lien ket cung bi comment (neu khong reload se bat lai).
# =============================================================================

# Che do an toan cua bash: loi la dung (ket hop trap rollback ben duoi)
set -euo pipefail

export LC_ALL=C

# Tham so can sua, gia tri dich (0) va ma rule (dung dat ten thu muc backup)
l_option="net.ipv4.conf.all.forwarding"
l_value="0"
l_rule_id="3.3.1.2"
# The kernel keeps net.ipv4.ip_forward and net.ipv4.conf.all.forwarding in sync,
# so a persistent =1 for the linked key also reverts this option at reload.
l_linked_option="net.ipv4.ip_forward"
l_root="${CIS_TEST_ROOT:-}"

# Chay that bat buoc la root; CIS_TEST_ROOT chi dung khi test
if [[ -n "$l_root" ]]; then
    l_root="${l_root%/}"
    if [[ -z "$l_root" || ! -d "$l_root" ]]; then
        echo "ERROR: Invalid CIS_TEST_ROOT" >&2
        exit 2
    fi
elif [[ "$EUID" -ne 0 ]]; then
    echo "ERROR: Root privileges required" >&2
    exit 2
fi

# Kiem tra du cac lenh can dung truoc khi thay doi bat cu gi
for cmd in awk cmp cp mktemp readlink install; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "ERROR: Required command not found: $cmd" >&2
        exit 2
    fi
done

# Tim lenh sysctl va systemd-sysctl (test co the thay bang ban gia lap)
l_sysctl_bin="${CIS_SYSCTL_BIN:-}"
if [[ -z "$l_sysctl_bin" ]]; then
    l_sysctl_bin="$(command -v sysctl 2>/dev/null || true)"
    [[ -z "$l_sysctl_bin" && -x /usr/sbin/sysctl ]] && l_sysctl_bin="/usr/sbin/sysctl"
    [[ -z "$l_sysctl_bin" && -x /sbin/sysctl ]] && l_sysctl_bin="/sbin/sysctl"
fi
if [[ -z "$l_sysctl_bin" || ! -x "$l_sysctl_bin" ]]; then
    echo "ERROR: sysctl command not found" >&2
    exit 2
fi

l_systemdsysctl="${CIS_SYSTEMD_SYSCTL_BIN:-}"
if [[ -z "$l_systemdsysctl" ]]; then
    l_systemdsysctl="$(
        readlink -e /lib/systemd/systemd-sysctl 2>/dev/null \
        || readlink -e /usr/lib/systemd/systemd-sysctl 2>/dev/null \
        || command -v systemd-sysctl 2>/dev/null \
        || true
    )"
fi
if [[ -z "$l_systemdsysctl" || ! -x "$l_systemdsysctl" ]]; then
    echo "ERROR: systemd-sysctl not found" >&2
    exit 2
fi

# File cau hinh dich cua nhom rule forwarding: /etc/sysctl.d/60-ipv4_sysctl.conf
# (dung chung cho 3.3.1.1-3.3.1.3; moi rule chi sua dong cua minh)
CONFIG_DIR="${l_root}/etc/sysctl.d"
CONFIG_FILE="${CONFIG_DIR}/60-ipv4_sysctl.conf"

mkdir -p "$CONFIG_DIR" "${l_root}/var/backups"

# Chong symlink / file khong hop le
if [[ -L "$CONFIG_FILE" ]]; then
    echo "ERROR: Configuration file is a symbolic link: $CONFIG_FILE" >&2
    exit 2
fi

if [[ -e "$CONFIG_FILE" && ! -f "$CONFIG_FILE" ]]; then
    echo "ERROR: Invalid configuration file: $CONFIG_FILE" >&2
    exit 2
fi

# Luu gia tri runtime ban dau (de rollback neu that bai)
l_initial_runtime_raw="$("$l_sysctl_bin" -n "$l_option" 2>/dev/null)" || {
    echo "ERROR: Cannot read initial runtime sysctl $l_option" >&2
    exit 2
}
l_initial_runtime="$(awk '{$1=$1; print}' <<< "$l_initial_runtime_raw")"

resolve_in_root() {
    local path="$1"
    if [[ -n "$l_root" && "$path" != "$l_root/"* && "$path" != "$l_root" ]]; then
        printf '%s%s\n' "$l_root" "$path"
    else
        printf '%s\n' "$path"
    fi
}

# Bo tien to CIS_TEST_ROOT khoi duong dan (de so sanh duong dan logic)
strip_root_prefix() {
    local path="$1"
    if [[ -n "$l_root" && "$path" == "$l_root/"* ]]; then
        printf '%s\n' "${path#"$l_root"}"
    else
        printf '%s\n' "$path"
    fi
}

# Thu thap danh sach file sysctl theo thu tu nap (giong script audit):
# --cat-config -> /etc/sysctl.conf -> file IPT_SYSCTL cua UFW (cuoi cung).
# Dung 'local -n' (nameref) de tra ket qua vao 2 mang truyen vao.
collect_sysctl_files() {
    local -n out_files=$1
    local -n out_resolved=$2
    local l_config l_fname l_ufw_file

    out_files=()
    out_resolved=()

    add_file() {
        local file="$1" resolved existing
        [[ -f "$file" ]] || return 0
        resolved="$(readlink -e "$file" 2>/dev/null)" || return 2
        for existing in "${out_resolved[@]}"; do
            [[ "$existing" == "$resolved" ]] && return 0
        done
        out_files+=("$file")
        out_resolved+=("$resolved")
    }

    move_file_to_end() {
        local file="$1" resolved i
        local -a new_files=() new_resolved=()
        [[ -f "$file" ]] || return 0
        resolved="$(readlink -e "$file" 2>/dev/null)" || return 2
        for i in "${!out_resolved[@]}"; do
            if [[ "${out_resolved[$i]}" != "$resolved" ]]; then
                new_files+=("${out_files[$i]}")
                new_resolved+=("${out_resolved[$i]}")
            fi
        done
        out_files=("${new_files[@]}" "$file")
        out_resolved=("${new_resolved[@]}" "$resolved")
    }

    l_config="$("$l_systemdsysctl" --cat-config 2>/dev/null)" || {
        echo "ERROR: Cannot read sysctl configuration via systemd-sysctl" >&2
        return 2
    }

    while IFS= read -r l_fname; do
        [[ -n "$l_fname" ]] || continue
        l_fname="$(resolve_in_root "$l_fname")"
        add_file "$l_fname" || return 2
    done < <(
        awk '
            NR == 1 || prev_blank == 1 {
                if ($0 ~ /^#[[:space:]]+(\/.*\.conf)[[:space:]]*$/) {
                    line = $0
                    sub(/^#[[:space:]]+/, "", line)
                    sub(/[[:space:]]+$/, "", line)
                    print line
                }
            }
            { prev_blank = ($0 ~ /^[[:space:]]*$/ ? 1 : 0) }
        ' <<< "$l_config"
    )

    add_file "${l_root}/etc/sysctl.conf" || return 2

    if [[ -f "${l_root}/etc/default/ufw" ]]; then
        l_ufw_file="$(
            awk '
                /^[[:space:]]*IPT_SYSCTL=/ {
                    val = $0
                    sub(/^[[:space:]]*IPT_SYSCTL=[[:space:]]*/, "", val)
                    sub(/[[:space:]]*#.*$/, "", val)
                    gsub(/^["'\'']|["'\'']$/, "", val)
                    gsub(/^[[:space:]]+|[[:space:]]+$/, "", val)
                    if (val != "") last = val
                }
                END { if (last != "") print last }
            ' "${l_root}/etc/default/ufw"
        )"
        if [[ -n "$l_ufw_file" ]]; then
            l_ufw_file="$(resolve_in_root "$l_ufw_file")"
            move_file_to_end "$l_ufw_file" || return 2
        fi
    fi
}

# Tao ban sao file vao tmp, trong do dong dat tham so (hoac tham so lien ket)
# voi gia tri SAI se bi comment bang tien to '# CIS: ' (khong xoa -> truy vet duoc)
comment_conflicts_to_tmp() {
    local src_file="$1" dst_tmp="$2"
    awk -v target="$l_option" -v linked="$l_linked_option" -v expected="$l_value" '
        {
            orig = $0
            line = $0
            sub(/\r$/, "", line)
            if (line ~ /^[[:space:]]*([#;].*)?$/) {
                print orig
                next
            }
            eq = index(line, "=")
            if (eq == 0) {
                print orig
                next
            }
            key = substr(line, 1, eq - 1)
            val = substr(line, eq + 1)
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", key)
            sub(/^-/, "", key)
            gsub(/\//, ".", key)
            if (key != target && (linked == "" || key != linked)) {
                print orig
                next
            }
            sub(/[[:space:]]*[#;].*$/, "", val)
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", val)
            if (val != expected) {
                print "# CIS: " line
            } else {
                print orig
            }
        }
    ' "$src_file" > "$dst_tmp"
}

# Tao thu muc backup rieng tu (700) trong /var/backups va luu runtime cu
BACKUP_DIR="$(mktemp -d "${l_root}/var/backups/cis-${l_rule_id}.XXXXXXXX")"
chmod 700 "$BACKUP_DIR"
mkdir -p "$BACKUP_DIR/files"
printf '%s\n' "$l_initial_runtime" > "$BACKUP_DIR/runtime-before.txt"

tmp_file="$(mktemp)"
# Bien dieu khien rollback + danh sach file da backup / da tao moi
ROLLBACK_ARMED=0
declare -a a_backed_up_src=()
declare -a a_backed_up_dst=()
declare -a a_created_files=()

# Backup 1 file (giu cay thu muc, quyen) truoc khi sua; moi file 1 lan
backup_once() {
    local file="$1" existing rel dst
    for existing in "${a_backed_up_src[@]}"; do
        [[ "$existing" == "$file" ]] && return 0
    done
    rel="$(strip_root_prefix "$file")"
    rel="${rel#/}"
    dst="$BACKUP_DIR/files/$rel"
    mkdir -p "$(dirname "$dst")"
    cp -a "$file" "$dst"
    a_backed_up_src+=("$file")
    a_backed_up_dst+=("$dst")
}

# Ham ROLLBACK (gan vao trap EXIT): neu script thoat giua chung khi da 'armed'
# thi chep lai file backup, xoa file moi tao, tra runtime ve gia tri cu.
# => he thong khong bao gio bi bo lai o trang thai sua nua chung
rollback() {
    local rc=$?
    local i
    rm -f "$tmp_file"
    if [[ "$ROLLBACK_ARMED" -eq 1 ]]; then
        echo "ROLLBACK: Reverting changes for $l_option from $BACKUP_DIR" >&2
        for i in "${!a_backed_up_src[@]}"; do
            cp -a "${a_backed_up_dst[$i]}" "${a_backed_up_src[$i]}" 2>/dev/null || true
        done
        for i in "${!a_created_files[@]}"; do
            rm -f "${a_created_files[$i]}" 2>/dev/null || true
        done
        "$l_sysctl_bin" -w "${l_option}=${l_initial_runtime}" >/dev/null 2>&1 || true
    fi
    return "$rc"
}

# Moi lan script thoat (ke ca do loi set -e) deu goi rollback
trap rollback EXIT

a_files=()
a_resolved=()
collect_sysctl_files a_files a_resolved

# Tu day tro di neu loi se tu dong rollback
ROLLBACK_ARMED=1

# BUOC 1: xu ly dong xung dot trong moi file:
# - File cua vendor (/usr/lib/sysctl.d, /lib/sysctl.d): KHONG sua truc tiep
#   (bi ghi de khi cap nhat goi) -> tao file 'shadow' CUNG TEN trong /etc/sysctl.d,
#   systemd uu tien file /etc cung ten nen file vendor bi thay the
# - File khac (/etc/...): backup roi comment dong sai
# Comment out conflicting definitions (shadow vendor paths under /usr/lib|/lib instead of mutating them)
for l_file in "${a_files[@]}"; do
    [[ -r "$l_file" ]] || {
        echo "ERROR: Cannot read $l_file" >&2
        exit 2
    }

    comment_conflicts_to_tmp "$l_file" "$tmp_file"
    if cmp -s "$l_file" "$tmp_file"; then
        continue
    fi

    l_logical_path="$(strip_root_prefix "$l_file")"
    if [[ "$l_logical_path" == /usr/lib/sysctl.d/* ||
          "$l_logical_path" == /lib/sysctl.d/* ||
          "$l_logical_path" == /usr/local/lib/sysctl.d/* ]]; then
        l_shadow="${CONFIG_DIR}/$(basename "$l_file")"
        if [[ -L "$l_shadow" ]]; then
            echo "ERROR: Shadow sysctl file is a symbolic link: $l_shadow" >&2
            exit 2
        fi
        if [[ -e "$l_shadow" ]]; then
            [[ -f "$l_shadow" ]] || {
                echo "ERROR: Invalid shadow sysctl file: $l_shadow" >&2
                exit 2
            }
            backup_once "$l_shadow"
            comment_conflicts_to_tmp "$l_shadow" "$tmp_file"
            if ! cmp -s "$l_shadow" "$tmp_file"; then
                cat "$tmp_file" > "$l_shadow"
                echo "Removed conflicting settings in shadow file $l_shadow"
            fi
        else
            install -m 0644 /dev/null "$l_shadow"
            a_created_files+=("$l_shadow")
            cat "$tmp_file" > "$l_shadow"
            echo "Shadowed conflicting vendor settings from $l_file into $l_shadow"
        fi
    else
        backup_once "$l_file"
        cat "$tmp_file" > "$l_file"
        echo "Removed conflicting settings in $l_file"
    fi
done

# BUOC 2: ghi file 60-ipv4_sysctl.conf: xoa moi dong cu cua tham so va them
# 1 dong '<tham so> = 0' o cuoi (tao moi voi quyen 0644 neu chua co)
# Ensure target persistent configuration file contains exact setting without sibling .bak files
if [[ ! -e "$CONFIG_FILE" ]]; then
    install -m 0644 /dev/null "$CONFIG_FILE"
    a_created_files+=("$CONFIG_FILE")
else
    backup_once "$CONFIG_FILE"
fi

awk -v target="$l_option" -v expected="$l_value" '
    {
        orig = $0
        line = $0
        sub(/\r$/, "", line)
        if (line ~ /^[[:space:]]*([#;].*)?$/) {
            print orig
            next
        }
        eq = index(line, "=")
        if (eq == 0) {
            print orig
            next
        }
        key = substr(line, 1, eq - 1)
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", key)
        sub(/^-/, "", key)
        gsub(/\//, ".", key)
        if (key == target) {
            next
        }
        print orig
    }
    END {
        printf "%s = %s\n", target, expected
    }
' "$CONFIG_FILE" > "$tmp_file"

if ! cmp -s "$CONFIG_FILE" "$tmp_file"; then
    cat "$tmp_file" > "$CONFIG_FILE"
fi

# BUOC 3: nap lai cau hinh giong luc boot (systemd-sysctl + sysctl -p
# /etc/sysctl.conf) de runtime nhan gia tri moi; flush route cache
# Reload persistent sysctl configuration as systemd and sysctl --system do
if ! "$l_systemdsysctl"; then
    echo "ERROR: systemd-sysctl reload failed" >&2
    exit 2
fi

if [[ -f "${l_root}/etc/sysctl.conf" ]]; then
    "$l_sysctl_bin" -e -p "${l_root}/etc/sysctl.conf" >/dev/null || {
        echo "ERROR: sysctl -p ${l_root}/etc/sysctl.conf failed" >&2
        exit 2
    }
fi

"$l_sysctl_bin" -w net.ipv4.route.flush=1 >/dev/null 2>&1 || true

# BUOC 4: kiem tra runtime = gia tri mong doi
# Verify runtime configuration
l_runtime_after_raw="$("$l_sysctl_bin" -n "$l_option" 2>/dev/null)" || {
    echo "ERROR: Runtime verification read failed" >&2
    exit 2
}
l_runtime_after="$(awk '{$1=$1; print}' <<< "$l_runtime_after_raw")"
if [[ "$l_runtime_after" != "$l_value" ]]; then
    echo "ERROR: Runtime verification failed ($l_option=$l_runtime_after, expected $l_value)" >&2
    exit 2
fi

# BUOC 5: thu thap lai file va kiem tra gia tri hieu luc sau cung = mong doi,
# khong con xung dot nao
# Verify persistent configuration in load order has no conflicts and effective value == expected
a_files_after=()
a_resolved_after=()
collect_sysctl_files a_files_after a_resolved_after

l_effective_after=""
l_conflict_after=""
for l_file in "${a_files_after[@]}"; do
    [[ -r "$l_file" ]] || {
        echo "ERROR: Cannot read $l_file during post-remediation check" >&2
        exit 2
    }
    l_matches="$(
        awk -v target="$l_option" '
            {
                line = $0
                sub(/\r$/, "", line)
                if (line ~ /^[[:space:]]*([#;].*)?$/) next
                eq = index(line, "=")
                if (eq == 0) next
                key = substr(line, 1, eq - 1)
                val = substr(line, eq + 1)
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", key)
                sub(/^-/, "", key)
                gsub(/\//, ".", key)
                if (key != target) next
                sub(/[[:space:]]*[#;].*$/, "", val)
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", val)
                printf "%d\t%s\n", NR, val
            }
        ' "$l_file"
    )"
    [[ -n "$l_matches" ]] || continue
    while IFS=$'\t' read -r l_lineno l_val; do
        [[ -n "$l_lineno" ]] || continue
        l_effective_after="${l_val:-<empty>}"
        if [[ "$l_val" != "$l_value" ]]; then
            l_conflict_after="${l_file}:${l_lineno}=${l_effective_after}"
        fi
    done <<< "$l_matches"
done

if [[ "$l_effective_after" != "$l_value" || -n "$l_conflict_after" ]]; then
    echo "ERROR: Persistent verification failed (effective=${l_effective_after:-N/A}, conflict=${l_conflict_after:-none})" >&2
    exit 2
fi

# Thanh cong -> tat rollback, go trap, xoa file tam
ROLLBACK_ARMED=0
trap - EXIT
rm -f "$tmp_file"

echo "Backup directory: $BACKUP_DIR"
echo "Configured $l_option = $l_value"
