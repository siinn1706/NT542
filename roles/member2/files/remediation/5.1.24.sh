#!/usr/bin/env bash
# =============================================================================
# REMEDIATION CIS 5.1.24 - Cau hinh sshd ListenAddress = <IP private>:<port> (CO ROLLBACK)
# Thay doi NGUY HIEM (sai la mat SSH), nen:
#   1. Kiem tra ky IP (giong audit): hop le, khop inventory, khop IP quan ly,
#      nam tren NIC vat ly dang UP
#   2. Phai co phe duyet rieng CIS_SSHD_LISTEN_APPROVED=true
#   3. Tu choi neu file khac dang khai bao ListenAddress/ListenStream xung dot
#   4. Backup cau hinh ssh + trang thai; thu cu phap ban xem truoc
#   5. Hen gio ROLLBACK (systemd-run, mac dinh 5 phut) TRUOC khi sua
#   6. Ghi /etc/ssh/sshd_config.d/00-cis-5.1.24.conf (ghi nguyen tu), sshd -t,
#      restart ssh.socket / ssh.service, kiem tra socket that; loi -> rollback ngay
#   7. Timer van chay cho Ansible xac nhan bang phien SSH moi roi moi huy
# =============================================================================

set -euo pipefail

export LC_ALL=C
export PATH="$PATH:/usr/sbin:/sbin"

# Dau vao tu Ansible qua bien moi truong (xem 5.1.24_remediation.yml)
l_address="${CIS_SSHD_LISTEN_ADDRESS:-}"
l_port="${CIS_SSHD_LISTEN_PORT:-22}"
l_inv_private_ip="${CIS_INVENTORY_PRIVATE_IP:-}"
l_inv_ansible_host="${CIS_INVENTORY_ANSIBLE_HOST:-}"
l_mgmt_ip="${CIS_MGMT_LOCAL_IP:-}"
l_rollback_timeout="${CIS_ROLLBACK_TIMEOUT:-5min}"
l_root="${CIS_TEST_ROOT:-}"

# Ten unit hen gio rollback; file cau hinh dich ten 00-... de duoc doc DAU TIEN
# (voi sshd, gia tri khai bao dau tien thang)
ROLLBACK_UNIT="${CIS_ROLLBACK_UNIT:-cis-5-1-24-rollback}"
CONFIG_FILE="${l_root}/etc/ssh/sshd_config.d/00-cis-5.1.24.conf"

# Bao loi, exit 2
die() {
    echo "ERROR: $*" >&2
    exit 2
}

if [[ -n "$l_root" ]]; then
    l_root="${l_root%/}"
    [[ -n "$l_root" && -d "$l_root" ]] || die "Invalid CIS_TEST_ROOT"
    CONFIG_FILE="${l_root}/etc/ssh/sshd_config.d/00-cis-5.1.24.conf"
elif [[ "$EUID" -ne 0 ]]; then
    die "Root privileges required"
fi

# IPv4 hop le va dung duoc (loai loopback, link-local, multicast...)
is_valid_usable_ipv4() {
    local ip="$1" o1 o2 o3 o4 oct
    [[ "$ip" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
    o1="${BASH_REMATCH[1]}"
    o2="${BASH_REMATCH[2]}"
    o3="${BASH_REMATCH[3]}"
    o4="${BASH_REMATCH[4]}"
    for oct in "$o1" "$o2" "$o3" "$o4"; do
        [[ "$oct" =~ ^(0|[1-9][0-9]*)$ ]] || return 1
        (( 10#$oct <= 255 )) || return 1
    done
    (( 10#$o1 == 0 )) && return 1
    (( 10#$o1 == 127 )) && return 1
    (( 10#$o1 == 169 && 10#$o2 == 254 )) && return 1
    (( 10#$o1 >= 224 )) && return 1
    return 0
}

[[ -n "$l_address" ]] || die "Expected ListenAddress is missing"
is_valid_usable_ipv4 "$l_address" || die "Invalid or disallowed ListenAddress IPv4: $l_address"

[[ "$l_port" =~ ^[0-9]{1,5}$ ]] || die "Invalid SSH port"
(( 10#$l_port >= 1 && 10#$l_port <= 65535 )) || die "SSH port is out of range"

l_expected="${l_address}:${l_port}"

# Kiem tra du lenh
for cmd in sshd ip ss systemctl systemd-run awk sort cp mktemp chmod; do
    command -v "$cmd" >/dev/null 2>&1 || die "Required command not found: $cmd"
done

# Doi chieu IP voi inventory
# Cross-check inventory private_ip if provided
if [[ -n "$l_inv_private_ip" && "$l_inv_private_ip" != "$l_address" ]]; then
    die "Expected ListenAddress ($l_address) does not match inventory private_ip ($l_inv_private_ip)"
fi

# Doi chieu IP voi IP ma phien SSH quan ly dang dung -> khong tu khoa minh
# Cross-check active SSH management server IP
if [[ -z "$l_mgmt_ip" && -n "${SSH_CONNECTION:-}" ]]; then
    l_mgmt_ip="$(awk '{print $3}' <<< "$SSH_CONNECTION")"
fi

if [[ -z "$l_mgmt_ip" && -z "$l_root" ]]; then
    pid="$$"
    depth=0
    while [[ "$pid" -gt 1 && "$depth" -lt 16 ]]; do
        if [[ -r "/proc/${pid}/environ" ]]; then
            l_ssh_conn="$(tr '\0' '\n' < "/proc/${pid}/environ" 2>/dev/null | awk -F= '!found && $1 == "SSH_CONNECTION" {print substr($0, index($0, "=") + 1); found=1}' || true)"
            if [[ -n "$l_ssh_conn" ]]; then
                l_mgmt_ip="$(awk '{print $3}' <<< "$l_ssh_conn")"
                break
            fi
        fi
        pid="$(awk '/^PPid:[[:space:]]+/ {print $2; exit}' "/proc/${pid}/status" 2>/dev/null || echo 0)"
        [[ "$pid" =~ ^[0-9]+$ ]] || pid=0
        depth=$((depth + 1))
    done
fi

if [[ -n "$l_mgmt_ip" && "$l_mgmt_ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ && "$l_mgmt_ip" != "$l_address" ]]; then
    die "Expected ListenAddress ($l_address) does not match active SSH management IP ($l_mgmt_ip)"
fi

# IP phai gan tren dung 1 NIC vat ly, scope global, dang UP (giong audit)
# Inspect local IPv4 addresses and verify NIC suitability
l_local_addr_lines="$(ip -o -4 addr show)" || die "Cannot read local addresses"

l_all_local_ips="$(
    awk '{split($4, a, "/"); print a[1]}' <<< "$l_local_addr_lines" | sort -u
)"

if [[ -n "$l_inv_ansible_host" ]] && grep -Fxq "$l_inv_ansible_host" <<< "$l_all_local_ips"; then
    if [[ "$l_inv_ansible_host" != "$l_address" ]]; then
        die "Expected ListenAddress ($l_address) does not match local inventory ansible_host ($l_inv_ansible_host)"
    fi
fi

l_matching_ifaces="$(
    awk -v target="$l_address" '
        {
            iface = $2
            split($4, ip_parts, "/")
            ip = ip_parts[1]
            scope = ""
            for (i = 5; i <= NF; i++) {
                if ($i == "scope" && (i + 1) <= NF) {
                    scope = $(i + 1)
                    break
                }
            }
            if (ip == target) {
                printf "%s\t%s\n", iface, scope
            }
        }
    ' <<< "$l_local_addr_lines"
)"

[[ -n "$l_matching_ifaces" ]] || die "Expected IP $l_address is not assigned locally"

l_match_count="$(wc -l <<< "$l_matching_ifaces" | awk '{$1=$1; print}')"
(( l_match_count == 1 )) || die "Expected IP $l_address is assigned to multiple interfaces"

IFS=$'\t' read -r l_iface l_scope <<< "$l_matching_ifaces"

[[ "$l_scope" == "global" ]] || die "Expected IP $l_address has scope '$l_scope' on $l_iface (must be global)"

case "$l_iface" in
    lo|docker*|br-*|virbr*|veth*|cni*|flannel*|cali*|kube*|podman*|tun*|tap*|wg*|dummy*)
        die "Expected IP $l_address is assigned to virtual or bridge interface: $l_iface"
        ;;
esac

if [[ -d "${l_root}/sys/class/net/${l_iface}/bridge" ]]; then
    die "Expected IP $l_address is assigned to bridge interface: $l_iface"
fi

l_link_info="$(ip -o -d link show dev "$l_iface" 2>/dev/null)" || die "Cannot inspect NIC $l_iface"

if grep -Eq '(^|[[:space:]])(bridge|veth|dummy|tun|tap|wireguard|loopback)([[:space:]]|$)|link/loopback' <<< "$l_link_info"; then
    die "Expected IP $l_address is assigned to unsupported link type on $l_iface"
fi

if grep -Eq 'state DOWN|<[^>]*NO-CARRIER' <<< "$l_link_info"; then
    die "Interface $l_iface for $l_address is DOWN or has NO-CARRIER"
fi

# Doc cau hinh hien tai va socket dang nghe
# Validate current SSH configuration and runtime state
sshd -t || die "Current SSH configuration is invalid"

l_config="$(sshd -T)" || die "Cannot read effective SSH configuration"
l_configured="$(awk '$1 == "listenaddress" {print $2}' <<< "$l_config" | sort -u)"

l_sockets="$(ss -H -lnt "sport = :$l_port")" || die "Cannot read listening sockets"
l_runtime="$(awk '{print $4}' <<< "$l_sockets" | sort -u)"

# Tim ListenAddress xung dot trong file KHAC file cua rule
# Detect conflicting ListenAddress directives in files other than CONFIG_FILE
a_other_sshd_files=()
if [[ -f "${l_root}/etc/ssh/sshd_config" ]]; then
    a_other_sshd_files+=("${l_root}/etc/ssh/sshd_config")
fi
if [[ -d "${l_root}/etc/ssh/sshd_config.d" ]]; then
    while IFS= read -r l_f; do
        [[ "$l_f" == "$CONFIG_FILE" ]] && continue
        a_other_sshd_files+=("$l_f")
    done < <(find "${l_root}/etc/ssh/sshd_config.d" -maxdepth 1 -type f -name '*.conf' | sort)
fi

a_other_conflicts=()
for l_f in "${a_other_sshd_files[@]}"; do
    [[ -r "$l_f" ]] || continue
    while IFS=$'\t' read -r l_lineno l_val; do
        [[ -n "$l_lineno" ]] || continue
        l_norm="$l_val"
        if [[ "$l_val" == "$l_address" && "$l_port" == "22" ]]; then
            l_norm="$l_expected"
        fi
        if [[ "$l_norm" != "$l_expected" ]]; then
            a_other_conflicts+=("${l_f}:${l_lineno}=${l_val}")
        fi
    done < <(
        awk '
            {
                line = $0
                sub(/\r$/, "", line)
                if (line ~ /^[[:space:]]*(#.*)?$/) next
                sub(/[[:space:]]*#.*$/, "", line)
                if (tolower(line) ~ /^[[:space:]]*listenaddress([[:space:]]+|=)/) {
                    val = line
                    sub(/^[[:space:]]*[Ll][Ii][Ss][Tt][Ee][Nn][Aa][Dd][Dd][Rr][Ee][Ss][Ss]([[:space:]]+|=)[[:space:]]*/, "", val)
                    gsub(/^[[:space:]]+|[[:space:]]+$/, "", val)
                    printf "%d\t%s\n", NR, val
                }
            }
        ' "$l_f"
    )
done

# Xac dinh SSH chay theo che do socket (ssh.socket) hay service (ssh.service).
# Che do socket: Ubuntu dung sshd-socket-generator sinh ListenStream tu
# ListenAddress cua sshd -> can generator ton tai; kiem tra them drop-in xung dot
# Determine SSH activation mode (socket vs service)
l_ssh_socket_active=0
l_ssh_service_active=0
systemctl is-active --quiet ssh.socket 2>/dev/null && l_ssh_socket_active=1 || true
systemctl is-active --quiet ssh.service 2>/dev/null && l_ssh_service_active=1 || true

if [[ "$l_ssh_socket_active" -eq 1 ]]; then
    MODE="socket"
    l_gen="${CIS_SSHD_SOCKET_GENERATOR:-}"
    if [[ -z "$l_gen" ]]; then
        for candidate in /usr/lib/systemd/system-generators/sshd-socket-generator /lib/systemd/system-generators/sshd-socket-generator; do
            if [[ -x "$candidate" ]]; then
                l_gen="$candidate"
                break
            fi
        done
    fi
    [[ -n "$l_gen" && -x "$l_gen" ]] || die "SSH socket generator is unavailable"

    for l_sock_dir in "${l_root}/etc/systemd/system/ssh.socket.d" "${l_root}/run/systemd/system/ssh.socket.d"; do
        [[ -d "$l_sock_dir" ]] || continue
        while IFS= read -r l_f; do
            [[ -r "$l_f" ]] || continue
            while IFS=$'\t' read -r l_lineno l_val; do
                [[ -n "$l_lineno" ]] || continue
                if [[ -n "$l_val" && "$l_val" != "$l_expected" ]]; then
                    a_other_conflicts+=("${l_f}:${l_lineno}=ListenStream:${l_val}")
                fi
            done < <(
                awk '
                    {
                        line = $0
                        sub(/\r$/, "", line)
                        if (line ~ /^[[:space:]]*([#;].*)?$/) next
                        sub(/[[:space:]]*[#;].*$/, "", line)
                        if (line ~ /^[[:space:]]*ListenStream=/) {
                            val = line
                            sub(/^[[:space:]]*ListenStream=[[:space:]]*/, "", val)
                            gsub(/^[[:space:]]+|[[:space:]]+$/, "", val)
                            printf "%d\t%s\n", NR, val
                        }
                    }
                ' "$l_f"
            )
        done < <(find "$l_sock_dir" -maxdepth 1 -type f -name '*.conf' | sort)
    done
elif [[ "$l_ssh_service_active" -eq 1 ]]; then
    MODE="service"
else
    die "Neither ssh.socket nor ssh.service is active"
fi

# Da dung (config + runtime + socket, khong xung dot) -> khong lam gi
# Check whether already compliant
l_socket_ok=1
if [[ "$MODE" == "socket" ]]; then
    l_socket_listen="$(systemctl show ssh.socket -p Listen --value 2>/dev/null || true)"
    [[ "$l_socket_listen" == "$l_expected (Stream)" ]] || l_socket_ok=0
fi

if [[ "$l_configured" == "$l_expected" &&
      "$l_runtime" == "$l_expected" &&
      "$l_socket_ok" -eq 1 &&
      "${#a_other_conflicts[@]}" -eq 0 ]]; then
    echo "ListenAddress is already compliant"
    exit 0
fi

# Phai co phe duyet rieng (tach biet voi phe duyet UFW cua 4.1.4)
# Require explicit approval (isolated from UFW approval)
[[ "${CIS_SSHD_LISTEN_APPROVED:-false}" == "true" ]] || die "SSH ListenAddress change is not approved"

# Co xung dot o file khac -> tu choi, de nguoi quan tri xu ly (khong tu sua file la)
# Refuse to proceed when conflicting ListenAddress / ListenStream directives exist in other files
if [[ "${#a_other_conflicts[@]}" -gt 0 ]]; then
    l_conflict_msg="$(printf '%s; ' "${a_other_conflicts[@]}")"
    die "Conflicting ListenAddress/ListenStream directives found: ${l_conflict_msg%; }"
fi

# Khong chong len 1 rollback dang chay
# Do not overwrite an active rollback timer or service
if systemctl is-active --quiet "${ROLLBACK_UNIT}.timer" 2>/dev/null || \
   systemctl is-active --quiet "${ROLLBACK_UNIT}.service" 2>/dev/null; then
    die "An existing rollback operation (${ROLLBACK_UNIT}) is active"
fi

# Chong symlink / file khong hop le
mkdir -p "$(dirname "$CONFIG_FILE")" "${l_root}/var/backups"

[[ ! -L "$CONFIG_FILE" ]] || die "Configuration file is a symbolic link: $CONFIG_FILE"
if [[ -e "$CONFIG_FILE" && ! -f "$CONFIG_FILE" ]]; then
    die "Invalid configuration file: $CONFIG_FILE"
fi

# BACKUP: sshd_config, sshd_config.d, cau hinh hieu luc, unit ssh.socket/service,
# socket dang nghe, che do chay
# Create backup directory
BACKUP_DIR="$(mktemp -d "${l_root}/var/backups/cis-5.1.24.XXXXXXXX")"
chmod 700 "$BACKUP_DIR"

if [[ -f "${l_root}/etc/ssh/sshd_config" ]]; then
    cp -a "${l_root}/etc/ssh/sshd_config" "$BACKUP_DIR/"
fi
if [[ -d "${l_root}/etc/ssh/sshd_config.d" ]]; then
    cp -a "${l_root}/etc/ssh/sshd_config.d" "$BACKUP_DIR/"
fi
printf '%s\n' "$l_config" > "$BACKUP_DIR/sshd-effective-before.txt"
systemctl cat ssh.socket > "$BACKUP_DIR/ssh.socket-before.txt" 2>/dev/null || true
systemctl cat ssh.service > "$BACKUP_DIR/ssh.service-before.txt" 2>/dev/null || true
printf '%s\n' "$l_sockets" > "$BACKUP_DIR/listening-before.txt"
printf 'MODE=%s\nSOCKET_ACTIVE=%d\nSERVICE_ACTIVE=%d\n' \
    "$MODE" "$l_ssh_socket_active" "$l_ssh_service_active" > "$BACKUP_DIR/mode.txt"

# Thu cu phap cau hinh moi tren BAN XEM TRUOC truoc khi dong vao file that
# Validate candidate configuration syntax before modifying live files when CONFIG_FILE does not exist yet
if [[ ! -e "$CONFIG_FILE" && -f "${l_root}/etc/ssh/sshd_config" ]]; then
    l_preview="$BACKUP_DIR/preview_sshd_config"
    {
        printf 'ListenAddress %s\n' "$l_expected"
        cat "${l_root}/etc/ssh/sshd_config"
    } > "$l_preview"
    sshd -t -f "$l_preview" || die "Preview SSH configuration syntax check failed"
fi

echo "Backup saved to $BACKUP_DIR"

# Sinh rollback.sh: tra file 00-cis-5.1.24.conf ve ban cu (hoac xoa neu truoc
# chua co), daemon-reload, restart ssh.socket / ssh.service theo che do cu
# Create local rollback script
ROLLBACK_SCRIPT="$BACKUP_DIR/rollback.sh"
cat > "$ROLLBACK_SCRIPT" <<EOF
#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
export PATH="\$PATH:/usr/sbin:/sbin"

BACKUP_DIR="$BACKUP_DIR"
CONFIG_FILE="$CONFIG_FILE"
ORIGINAL_FILE="\$BACKUP_DIR/sshd_config.d/00-cis-5.1.24.conf"
MODE="$MODE"
SERVICE_WAS_ACTIVE="$l_ssh_service_active"

if [[ -f "\$ORIGINAL_FILE" ]]; then
    cp -a "\$ORIGINAL_FILE" "\$CONFIG_FILE"
else
    rm -f "\$CONFIG_FILE"
fi

sshd -t
systemctl daemon-reload

if [[ "\$MODE" == "socket" ]]; then
    if [[ "\$SERVICE_WAS_ACTIVE" -eq 1 ]]; then
        systemctl restart ssh.socket ssh.service
    else
        systemctl restart ssh.socket
    fi
else
    systemctl restart ssh.service
fi

date -u '+%Y-%m-%dT%H:%M:%SZ' > "\$BACKUP_DIR/rollback-executed.txt"
echo "CIS 5.1.24 rollback completed"
EOF
chmod 700 "$ROLLBACK_SCRIPT"

# HEN GIO rollback truoc khi sua -> mat SSH thi may tu khoi phuc
# Schedule local rollback timer BEFORE touching SSH config
systemd-run \
    --unit="$ROLLBACK_UNIT" \
    --on-active="$l_rollback_timeout" \
    /bin/bash "$ROLLBACK_SCRIPT"

systemctl is-active --quiet "${ROLLBACK_UNIT}.timer" || die "Rollback timer ${ROLLBACK_UNIT}.timer is not active"
echo "Rollback timer ${ROLLBACK_UNIT}.timer scheduled for $l_rollback_timeout"

# Rollback ngay khi 1 buoc kiem tra that bai, roi dung timer
rollback_now() {
    local reason="$1"
    echo "ERROR: $reason; executing immediate rollback" >&2
    if /bin/bash "$ROLLBACK_SCRIPT"; then
        systemctl stop "${ROLLBACK_UNIT}.timer" >/dev/null 2>&1 || true
        systemctl reset-failed "${ROLLBACK_UNIT}.service" "${ROLLBACK_UNIT}.timer" >/dev/null 2>&1 || true
        echo "ROLLBACK: Immediate rollback succeeded" >&2
    else
        echo "ERROR: Immediate rollback failed; ${ROLLBACK_UNIT}.timer remains active" >&2
    fi
    exit 2
}

# Ghi file tam roi mv -f (nguyen tu: sshd khong bao gio doc file viet do),
# chu root:root, quyen 600
# Apply ListenAddress atomically
l_tmp="$(mktemp "$(dirname "$CONFIG_FILE")/.cis-5.1.24.XXXXXXXX")"
printf '# Managed by CIS rule 5.1.24\nListenAddress %s\n' "$l_expected" > "$l_tmp"
if [[ -z "$l_root" ]]; then
    chown root:root "$l_tmp"
fi
chmod 600 "$l_tmp"
mv -f "$l_tmp" "$CONFIG_FILE"

# sshd -t + sshd -T: cau hinh moi hop le va listenaddress hieu luc dung
# Validate new SSH configuration
sshd -t || rollback_now "New SSH configuration failed sshd -t"
l_config="$(sshd -T)" || rollback_now "Cannot read new effective SSH configuration"
l_configured="$(awk '$1 == "listenaddress" {print $2}' <<< "$l_config" | sort -u)"
[[ "$l_configured" == "$l_expected" ]] || rollback_now "Unexpected effective ListenAddress: $l_configured"

# Nap lai systemd (generator sinh lai ssh.socket), kiem tra Listen cua socket,
# restart dung unit dang dung, xac nhan unit active
# Reload systemd & verify socket/service
systemctl daemon-reload || rollback_now "systemd daemon-reload failed"

if [[ "$MODE" == "socket" ]]; then
    l_socket_config="$(systemctl show ssh.socket -p Listen --value)" || rollback_now "Cannot read ssh.socket Listen configuration"
    if [[ "$l_socket_config" != "$l_expected (Stream)" ]]; then
        l_socket_display="$(tr '\n' ',' <<< "$l_socket_config")"
        rollback_now "Unexpected ssh.socket configuration: ${l_socket_display%,}"
    fi

    if [[ "$l_ssh_service_active" -eq 1 ]]; then
        systemctl restart ssh.socket ssh.service || rollback_now "Failed to restart ssh.socket and ssh.service"
    else
        systemctl restart ssh.socket || rollback_now "Failed to restart ssh.socket"
    fi

    systemctl is-active --quiet ssh.socket || rollback_now "ssh.socket is not active after restart"
    if [[ "$l_ssh_service_active" -eq 1 ]]; then
        systemctl is-active --quiet ssh.service || rollback_now "ssh.service is not active after restart"
    fi
else
    systemctl restart ssh.service || rollback_now "Failed to restart ssh.service"
    systemctl is-active --quiet ssh.service || rollback_now "ssh.service is not active after restart"
fi

# Socket LISTEN thuc te phai dung IP:PORT mong doi
# Verify runtime listening socket
l_sockets="$(ss -H -lnt "sport = :$l_port")" || rollback_now "Cannot read listening sockets after restart"
l_runtime="$(awk '{print $4}' <<< "$l_sockets" | sort -u)"
[[ "$l_runtime" == "$l_expected" ]] || rollback_now "Unexpected runtime ListenAddress: ${l_runtime:-N/A}"

# Thanh cong; timer van con cho Ansible xac nhan bang phien SSH moi
echo "Backup=$BACKUP_DIR"
echo "RollbackUnit=$ROLLBACK_UNIT"
echo "Configured ListenAddress: $l_expected"
echo "Runtime ListenAddress: $l_runtime"
echo "Rollback timer remains active; verify fresh SSH, sudo, DNS, HTTP, and receiver 6514 before cancelling"

exit 0
