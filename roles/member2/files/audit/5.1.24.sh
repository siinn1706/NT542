#!/usr/bin/env bash
# =============================================================================
# AUDIT CIS 5.1.24 - Ensure sshd ListenAddress is configured
# Yeu cau: sshd chi lang nghe tren dung IP:PORT mong doi (IP private cua Victim).
# Kiem tra ca 3 tang:
#   - Configured: cau hinh hieu luc 'sshd -T' (listenaddress)
#   - Runtime   : socket dang LISTEN thuc te tren cong SSH ('ss -lnt')
#   - Khong co file cau hinh / drop-in ssh.socket nao khai bao dia chi khac
# Ngoai ra kiem tra IP mong doi hop le: khop inventory, khop IP dang SSH quan ly,
# gan tren dung 1 NIC vat ly dang UP (khong phai docker/bridge/loopback...).
# exit 0 = PASS, 1 = FAIL, 2 = ERROR
# =============================================================================

set -euo pipefail

export LC_ALL=C
export PATH="$PATH:/usr/sbin:/sbin"

# Dau vao tu Ansible (5.1.24_check.yml):
#   CIS_SSHD_LISTEN_ADDRESS/PORT: dia chi mong doi
#   CIS_INVENTORY_PRIVATE_IP / ANSIBLE_HOST: IP trong inventory de doi chieu
#   CIS_MGMT_LOCAL_IP: IP cua Victim ma phien SSH Ansible dang dung
l_address="${CIS_SSHD_LISTEN_ADDRESS:-}"
l_port="${CIS_SSHD_LISTEN_PORT:-22}"
l_inv_private_ip="${CIS_INVENTORY_PRIVATE_IP:-}"
l_inv_ansible_host="${CIS_INVENTORY_ANSIBLE_HOST:-}"
l_mgmt_ip="${CIS_MGMT_LOCAL_IP:-}"
l_root="${CIS_TEST_ROOT:-}"

# Bao loi va thoat ma 2 (ERROR)
die() {
    echo "ERROR: $*" >&2
    exit 2
}

if [[ -n "$l_root" ]]; then
    l_root="${l_root%/}"
    [[ -n "$l_root" && -d "$l_root" ]] || die "Invalid CIS_TEST_ROOT"
elif [[ "$EUID" -ne 0 ]]; then
    die "Root privileges required"
fi

# Kiem tra chuoi la IPv4 hop le va DUNG DUOC cho ListenAddress:
# moi octet 0-255 (khong cho so 0 o dau), loai 0.x, 127.x (loopback),
# 169.254.x (link-local), >= 224 (multicast / reserved)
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
    # Reject unspecified, loopback, link-local, multicast, reserved/broadcast
    (( 10#$o1 == 0 )) && return 1
    (( 10#$o1 == 127 )) && return 1
    (( 10#$o1 == 169 && 10#$o2 == 254 )) && return 1
    (( 10#$o1 >= 224 )) && return 1
    return 0
}

# Chua cau hinh IP mong doi -> ERROR (khong doan IP)
[[ -n "$l_address" ]] || die "Expected ListenAddress is not configured"
is_valid_usable_ipv4 "$l_address" || die "Invalid or disallowed ListenAddress IPv4: $l_address"

[[ "$l_port" =~ ^[0-9]{1,5}$ ]] || die "Invalid SSH port: $l_port"
(( 10#$l_port >= 1 && 10#$l_port <= 65535 )) || die "SSH port is out of range: $l_port"

l_expected="${l_address}:${l_port}"

# Kiem tra du lenh can dung
for cmd in sshd ip ss awk sort paste; do
    command -v "$cmd" >/dev/null 2>&1 || die "Required command not found: $cmd"
done

# DOI CHIEU 1: IP mong doi phai = private_ip trong inventory
# Cross-check inventory private_ip if provided
if [[ -n "$l_inv_private_ip" && "$l_inv_private_ip" != "$l_address" ]]; then
    die "Expected ListenAddress ($l_address) does not match inventory private_ip ($l_inv_private_ip)"
fi

# DOI CHIEU 2: IP mong doi phai = IP ma phien SSH hien tai dang vao
# (cot 3 cua SSH_CONNECTION). Neu khong co bien, do nguoc cay tien trinh cha
# Cross-check active SSH management server IP (from env or ancestor process environ)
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

# DOI CHIEU 3: IP phai duoc gan tren may nay ('ip -o -4 addr show')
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

# Tim interface dang mang IP do va scope cua no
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

# IP phai gan tren DUNG 1 interface, scope global
[[ -n "$l_matching_ifaces" ]] || die "Expected IP $l_address is not assigned locally"

l_match_count="$(wc -l <<< "$l_matching_ifaces" | awk '{$1=$1; print}')"
(( l_match_count == 1 )) || die "Expected IP $l_address is assigned to multiple interfaces"

IFS=$'\t' read -r l_iface l_scope <<< "$l_matching_ifaces"

[[ "$l_scope" == "global" ]] || die "Expected IP $l_address on $l_iface has scope '$l_scope' (must be global)"

# Loai interface ao (docker, bridge, veth, tunnel, wireguard...) -> neu sshd
# chi nghe tren do thi se mat SSH tu mang that
case "$l_iface" in
    lo|docker*|br-*|virbr*|veth*|cni*|flannel*|cali*|kube*|podman*|tun*|tap*|wg*|dummy*)
        die "Expected IP $l_address is assigned to virtual or bridge interface: $l_iface"
        ;;
esac

if [[ -d "${l_root}/sys/class/net/${l_iface}/bridge" ]]; then
    die "Expected IP $l_address is assigned to bridge interface: $l_iface"
fi

# Kiem tra kieu link va trang thai: khong phai bridge/veth/loopback, khong DOWN
l_link_info="$(ip -o -d link show dev "$l_iface" 2>/dev/null)" || die "Cannot inspect NIC $l_iface"

if grep -Eq '(^|[[:space:]])(bridge|veth|dummy|tun|tap|wireguard|loopback)([[:space:]]|$)|link/loopback' <<< "$l_link_info"; then
    die "Expected IP $l_address is assigned to unsupported link type on $l_iface"
fi

if grep -Eq 'state DOWN|<[^>]*NO-CARRIER' <<< "$l_link_info"; then
    die "Interface $l_iface for $l_address is DOWN or has NO-CARRIER"
fi

# sshd -t: kiem tra cu phap cau hinh; sshd -T: in cau hinh HIEU LUC cuoi cung
# Validate sshd configuration
sshd -t || die "Invalid sshd configuration"

l_config="$(sshd -T)" || die "Cannot read effective sshd configuration"

# Lay tat ca gia tri listenaddress trong cau hinh hieu luc
l_configured="$(
    awk '$1 == "listenaddress" {print $2}' <<< "$l_config" | sort -u
)"
[[ -n "$l_configured" ]] || die "No ListenAddress found in effective sshd configuration"

# Lay cac dia chi dang LISTEN thuc te tren cong SSH (cot 4 cua ss)
l_sockets="$(ss -H -lnt "sport = :$l_port")" || die "Cannot read listening sockets"
l_runtime="$(
    awk '{print $4}' <<< "$l_sockets" | sort -u
)"

# Quet sshd_config va sshd_config.d/*.conf tim dong ListenAddress khac gia tri
# mong doi (khong phan biet hoa thuong, bo comment) -> xung dot
# Scan sshd config files for conflicting ListenAddress directives
a_sshd_files=()
if [[ -f "${l_root}/etc/ssh/sshd_config" ]]; then
    a_sshd_files+=("${l_root}/etc/ssh/sshd_config")
fi
if [[ -d "${l_root}/etc/ssh/sshd_config.d" ]]; then
    while IFS= read -r l_f; do
        a_sshd_files+=("$l_f")
    done < <(find "${l_root}/etc/ssh/sshd_config.d" -maxdepth 1 -type f -name '*.conf' | sort)
fi

a_conflicts=()
for l_f in "${a_sshd_files[@]}"; do
    [[ -r "$l_f" ]] || continue
    while IFS=$'\t' read -r l_lineno l_val; do
        [[ -n "$l_lineno" ]] || continue
        l_norm="$l_val"
        if [[ "$l_val" == "$l_address" && "$l_port" == "22" ]]; then
            l_norm="$l_expected"
        fi
        if [[ "$l_norm" != "$l_expected" ]]; then
            a_conflicts+=("${l_f}:${l_lineno}=${l_val}")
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

# Ubuntu 24.04 co the dung ssh.socket (socket activation) thay vi ssh.service:
# khi do dia chi nghe do systemd quyet dinh -> kiem tra Listen cua ssh.socket
# va cac drop-in ListenStream
# Inspect systemd socket state and drop-ins if ssh.socket is active
l_socket_mismatch=""
if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet ssh.socket 2>/dev/null; then
    l_socket_listen="$(systemctl show ssh.socket -p Listen --value 2>/dev/null || true)"
    if [[ "$l_socket_listen" != "$l_expected (Stream)" ]]; then
        if [[ -n "$l_socket_listen" ]]; then
            l_socket_mismatch="$(paste -sd ',' <<< "$l_socket_listen")"
        else
            l_socket_mismatch="N/A"
        fi
    fi
    for l_sock_dir in "${l_root}/etc/systemd/system/ssh.socket.d" "${l_root}/run/systemd/system/ssh.socket.d"; do
        [[ -d "$l_sock_dir" ]] || continue
        while IFS= read -r l_f; do
            [[ -r "$l_f" ]] || continue
            while IFS=$'\t' read -r l_lineno l_val; do
                [[ -n "$l_lineno" ]] || continue
                if [[ -n "$l_val" && "$l_val" != "$l_expected" ]]; then
                    a_conflicts+=("${l_f}:${l_lineno}=ListenStream:${l_val}")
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
fi

# In 1 dong tom tat: Configured=..., Runtime=..., [Socket=..., Conflicts=...]
l_configured_display="$(paste -sd ',' <<< "$l_configured")"
l_runtime_display="$(paste -sd ',' <<< "$l_runtime")"

l_extra=""
if [[ -n "$l_socket_mismatch" ]]; then
    l_extra="${l_extra}, Socket=${l_socket_mismatch}"
fi
if [[ "${#a_conflicts[@]}" -gt 0 ]]; then
    l_conflicts_str="$(printf '%s;' "${a_conflicts[@]}")"
    l_conflicts_str="${l_conflicts_str%;}"
    l_extra="${l_extra}, Conflicts=${l_conflicts_str}"
fi

printf 'Configured=%s, Runtime=%s%s\n' \
    "${l_configured_display:-N/A}" \
    "${l_runtime_display:-N/A}" \
    "$l_extra"

# PASS khi: cau hinh = mong doi, runtime = mong doi, socket khop, khong xung dot
if [[ "$l_configured" == "$l_expected" &&
      "$l_runtime" == "$l_expected" &&
      -z "$l_socket_mismatch" &&
      "${#a_conflicts[@]}" -eq 0 ]]; then
    exit 0
fi

exit 1
