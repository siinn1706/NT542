#!/usr/bin/env bash
# =============================================================================
# REMEDIATION CIS 4.1.4 - Dat UFW default outgoing = deny (CO ROLLBACK)
# Day la thay doi NGUY HIEM: chan traffic ra co the lam mat SSH, DNS, APT, log.
# Cac lop bao ve:
#   1. Phai co phe duyet rieng CIS_UFW_OUTGOING_APPROVED=true
#   2. PRECHECK (doan python): truoc khi doi, xac minh luat UFW HIEN TAI da cho
#      phep du 5 duong bat buoc: SSH vao, DNS ra, HTTPS ra, APT ra, TLS log 6514 ra.
#      Thieu bat ky duong nao -> DUNG, khong doi gi
#   3. Backup /etc/default/ufw, /etc/ufw, trang thai truoc
#   4. Hen gio ROLLBACK bang systemd-run (mac dinh 5 phut) TRUOC khi doi
#   5. Doi policy; kiem tra lai; loi -> rollback ngay
#   6. Timer van chay: Ansible (confirm-management.yml) mo SSH moi kiem tra, OK
#      thi moi huy timer; neu Ansible mat ket noi thi timer tu khoi phuc
# =============================================================================

set -euo pipefail

export LC_ALL=C
export PATH="$PATH:/usr/sbin:/sbin"

# Tham so dau vao (Ansible truyen qua bien moi truong):
#   CIS_ROLLBACK_TIMEOUT : sau bao lau thi tu rollback
#   CIS_UFW_SSH_PORT     : cong SSH can giu
#   CIS_UFW_CONTROLLER_IP: IP Controller (SSH vao + nhan log)
#   CIS_UFW_DNS_SERVER   : DNS server (tuy chon)
#   CIS_UFW_TLS_TARGET/PORT: may nhan log TLS
l_root="${CIS_TEST_ROOT:-}"
l_rollback_timeout="${CIS_ROLLBACK_TIMEOUT:-5min}"
ROLLBACK_UNIT="${CIS_ROLLBACK_UNIT:-cis-4-1-4-rollback}"

l_ssh_port="${CIS_UFW_SSH_PORT:-22}"
l_controller_ip="${CIS_UFW_CONTROLLER_IP:-}"
l_dns_override="${CIS_UFW_DNS_SERVER:-}"
l_tls_target="${CIS_UFW_TLS_TARGET:-${CIS_TLS_TARGET:-}}"
l_tls_port="${CIS_UFW_TLS_PORT:-${CIS_TLS_PORT:-6514}}"

# Ham bao loi va thoat voi ma 2 (ERROR)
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

# Kiem tra du cong cu va cong hop le (1-65535; 10# de tranh hieu so 0 dau la he 8)
for cmd in ufw python3 systemctl systemd-run awk cp mktemp; do
    command -v "$cmd" >/dev/null 2>&1 || die "Required command not found: $cmd"
done

[[ "$l_ssh_port" =~ ^[0-9]{1,5}$ ]] && (( 10#$l_ssh_port >= 1 && 10#$l_ssh_port <= 65535 )) || die "Invalid SSH port: $l_ssh_port"
[[ "$l_tls_port" =~ ^[0-9]{1,5}$ ]] && (( 10#$l_tls_port >= 1 && 10#$l_tls_port <= 65535 )) || die "Invalid TLS port: $l_tls_port"

# UFW phai dang bat san (setup_firewall.yml lo viec bat UFW an toan)
l_status="$(ufw status verbose 2>/dev/null)" || die "Cannot read UFW status"

if ! grep -Eq '^Status:[[:space:]]+active([[:space:]]|$)' <<< "$l_status"; then
    echo "ERROR: UFW is not active" >&2
    echo "Configure and enable UFW before remediation" >&2
    exit 2
fi

l_policy="$(
    awk '
        /^Default:/ {
            line = $0
            sub(/^Default:[[:space:]]*/, "", line)
            n = split(line, parts, ",")
            for (i = 1; i <= n; i++) {
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", parts[i])
                if (parts[i] ~ /\(outgoing\)$/) {
                    print parts[i]
                    exit
                }
            }
        }
    ' <<< "$l_status"
)"

# Da deny/reject -> khong lam gi (idempotent); allow -> tiep tuc sua
case "$l_policy" in
    "deny (outgoing)"|"reject (outgoing)")
        echo "Outgoing policy is already compliant"
        exit 0
        ;;
    "allow (outgoing)")
        ;;
    *)
        die "Unknown outgoing policy: ${l_policy:-N/A}"
        ;;
esac

# Chua phe duyet -> tu choi (Ansible thuc te con khong goi script khi chua phe duyet)
# Require explicit UFW approval (strictly separated from SSH ListenAddress approval)
if [[ "${CIS_UFW_OUTGOING_APPROVED:-false}" != "true" ]]; then
    die "Outgoing firewall change is not approved"
fi

# Dang co 1 rollback khac chay -> khong chong len (tranh trang thai roi)
# Do not overwrite an active rollback timer or service
if systemctl is-active --quiet "${ROLLBACK_UNIT}.timer" 2>/dev/null || \
   systemctl is-active --quiet "${ROLLBACK_UNIT}.service" 2>/dev/null; then
    die "An existing rollback operation (${ROLLBACK_UNIT}) is active"
fi

# Tim IP may dang SSH vao (tu bien SSH_CONNECTION; neu khong co thi do nguoc
# cay tien trinh cha trong /proc/<pid>/environ, toi da 16 cap) -> phai dam bao
# IP nay van SSH vao duoc sau khi doi
# Detect active SSH client IP so management session cannot be locked out
l_ssh_client_ip="${CIS_MGMT_CLIENT_IP:-}"
if [[ -z "$l_ssh_client_ip" && -n "${SSH_CONNECTION:-}" ]]; then
    l_ssh_client_ip="$(awk '{print $1}' <<< "$SSH_CONNECTION")"
fi

if [[ -z "$l_ssh_client_ip" && -z "$l_root" ]]; then
    pid="$$"
    depth=0
    while [[ "$pid" -gt 1 && "$depth" -lt 16 ]]; do
        if [[ -r "/proc/${pid}/environ" ]]; then
            l_ssh_conn="$(tr '\0' '\n' < "/proc/${pid}/environ" 2>/dev/null | awk -F= '!found && $1 == "SSH_CONNECTION" {print substr($0, index($0, "=") + 1); found=1}' || true)"
            if [[ -n "$l_ssh_conn" ]]; then
                l_ssh_client_ip="$(awk '{print $1}' <<< "$l_ssh_conn")"
                break
            fi
        fi
        pid="$(awk '/^PPid:[[:space:]]+/ {print $2; exit}' "/proc/${pid}/status" 2>/dev/null || echo 0)"
        [[ "$pid" =~ ^[0-9]+$ ]] || pid=0
        depth=$((depth + 1))
    done
fi

# Lay danh sach DNS server dang dung tu resolvectl (systemd-resolved)
# Collect resolvectl DNS info on live host, or when explicitly provided via CIS_RESOLVECTL_BIN
l_resolvectl_out=""
if [[ -n "${CIS_RESOLVECTL_BIN:-}" && -x "${CIS_RESOLVECTL_BIN}" ]]; then
    l_resolvectl_out="$("$CIS_RESOLVECTL_BIN" dns 2>/dev/null || true)"
elif [[ -z "$l_root" ]] && command -v resolvectl >/dev/null 2>&1; then
    l_resolvectl_out="$(resolvectl dns 2>/dev/null || true)"
fi

# PRECHECK bang python (truyen du lieu qua argv): mo phong cach UFW xu ly
# luat theo thu tu 'first match' de tra loi: neu default outgoing = deny thi
# cac ket noi bat buoc co con duoc ALLOW khong?
# Precheck 5 mandatory paths before changing UFW outgoing policy:
# 1. Admin SSH IN rule
# 2. Active DNS resolver OUT 53/udp and 53/tcp
# 3. HTTPS OUT 443/tcp
# 4. Configured APT repository hosts/ports
# 5. Remote syslog TLS receiver OUT port 6514/tcp
if ! python3 - "$l_status" "$l_root" "$l_ssh_port" "$l_controller_ip" "$l_ssh_client_ip" "$l_dns_override" "$l_tls_target" "$l_tls_port" "$l_resolvectl_out" <<'PYEOF'
import glob
import ipaddress
import os
import re
import sys
from urllib.parse import urlsplit

(
    ufw_status,
    root_dir,
    ssh_port_str,
    controller_ip,
    ssh_client_ip,
    dns_override,
    tls_target,
    tls_port_str,
    resolvectl_out,
) = sys.argv[1:]

ssh_port = int(ssh_port_str)
tls_port = int(tls_port_str)

# Ten ung dung UFW (vd 'OpenSSH') -> danh sach (giao thuc, cong dau, cong cuoi)
APP_PORTS = {
    "openssh": [("tcp", 22, 22)],
    "ssh": [("tcp", 22, 22)],
    "dns": [("udp", 53, 53), ("tcp", 53, 53)],
    "http": [("tcp", 80, 80)],
    "www": [("tcp", 80, 80)],
    "https": [("tcp", 443, 443)],
    "www secure": [("tcp", 443, 443)],
    "www full": [("tcp", 80, 80), ("tcp", 443, 443)],
}


# Phan tich 1 cot 'To'/'From' trong bang ufw status: tra ve (mang IP, [cong])
# Bo qua luat tren interface lo; 'Anywhere' = 0.0.0.0/0
def parse_endpoint(raw):
    text = raw.strip()
    text = re.sub(r"(?:\s+\((?:out|log(?:-all)?)\))+\s*$", "", text, flags=re.IGNORECASE)
    if re.search(r"\bon\s+lo\b", text, flags=re.IGNORECASE):
        return None, []
    text = re.sub(r"\s+on\s+\S+", "", text)
    text = text.strip()
    low = text.lower()
    if low == "anywhere":
        return ipaddress.IPv4Network("0.0.0.0/0"), [(None, None, None)]
    if low in APP_PORTS:
        return ipaddress.IPv4Network("0.0.0.0/0"), APP_PORTS[low]

    tokens = text.split()
    if not tokens:
        return None, []

    net = ipaddress.IPv4Network("0.0.0.0/0")
    port_tokens = tokens
    try:
        net = ipaddress.IPv4Network(tokens[0], strict=False)
        port_tokens = tokens[1:]
    except ValueError:
        pass

    if not port_tokens:
        return net, [(None, None, None)]

    spec_str = " ".join(port_tokens).lower()
    if spec_str in APP_PORTS:
        return net, APP_PORTS[spec_str]

    specs = []
    shared_proto = None
    m_shared = re.match(r"^([\d:,]+)/(tcp|udp)$", spec_str)
    if m_shared:
        spec_body, shared_proto = m_shared.group(1), m_shared.group(2)
    else:
        spec_body = spec_str
    for part in spec_body.split(","):
        part = part.strip()
        m = re.match(r"^(\d+)(?::(\d+))?(?:/(tcp|udp))?$", part)
        if not m:
            return None, []
        p1 = int(m.group(1))
        p2 = int(m.group(2)) if m.group(2) else p1
        proto = m.group(3) or shared_proto
        specs.append((proto, min(p1, p2), max(p1, p2)))
    return net, specs


# Doc bang luat UFW (sau dong 'To Action From'), bo luat IPv6 (v6),
# tra ve list luat {action, dir (IN/OUT), to_net, to_specs, from_net}
def parse_ufw_rules(status_text):
    rules = []
    in_table = False
    for raw_line in status_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if re.match(r"^To\s+Action\s+From$", line):
            in_table = True
            continue
        if in_table and line.startswith("--"):
            continue
        if not in_table:
            continue
        if "(v6)" in line:
            continue
        line = re.sub(r"^\[\s*\d+\]\s*", "", line)
        line = re.sub(r"\s+#.*$", "", line).strip()
        m = re.match(
            r"^(?P<to>.+?)\s+(?P<action>ALLOW|DENY|REJECT|LIMIT)\s+(?P<dir>IN|OUT|FWD)(?:\s+(?P<from>.+))?$",
            line,
        )
        if not m:
            continue
        to_net, to_specs = parse_endpoint(m.group("to"))
        from_raw = m.group("from") or "Anywhere"
        from_net, _ = parse_endpoint(from_raw)
        if to_net is None or from_net is None:
            continue
        rules.append(
            {
                "action": m.group("action"),
                "dir": m.group("dir"),
                "to_net": to_net,
                "to_specs": to_specs,
                "from_net": from_net,
            }
        )
    return rules


# Cong/giao thuc co nam trong luat khong (None = moi cong)
def port_matches(specs, port, proto):
    for r_proto, p_start, p_end in specs:
        if r_proto is not None and r_proto != proto:
            continue
        if p_start is None:
            return True
        if p_start <= port <= p_end:
            return True
    return False


# Mo phong UFW: duyet luat tu tren xuong, luat DAU TIEN khop quyet dinh.
# Khong luat nao khop -> 'DEFAULT' (tuc la theo policy mac dinh = se bi chan)
def eval_first_match(rules, direction, peer_ip_str, port, proto):
    peer_ip = ipaddress.IPv4Address(peer_ip_str) if peer_ip_str else None
    for r in rules:
        if r["dir"] != direction:
            continue
        if direction == "OUT":
            if peer_ip is None:
                if r["to_net"].prefixlen != 0:
                    continue
            else:
                if peer_ip not in r["to_net"]:
                    continue
        else:
            if peer_ip is None:
                if r["from_net"].prefixlen != 0:
                    continue
            else:
                if peer_ip not in r["from_net"]:
                    continue
        if not port_matches(r["to_specs"], port, proto):
            continue
        if r["action"] in ("ALLOW", "LIMIT"):
            return "ALLOW"
        return r["action"]
    return "DEFAULT"


# Dung khi khong biet IP quan ly: chi can co it nhat 1 luat cho SSH vao
# ma khong bi luat phia tren chan
def has_any_ssh_in_allow(rules, port):
    for idx, r in enumerate(rules):
        if r["dir"] != "IN" or r["action"] not in ("ALLOW", "LIMIT"):
            continue
        if not port_matches(r["to_specs"], port, "tcp"):
            continue
        # Ensure no earlier rule blocks the exact same source network
        sample_ip = str(r["from_net"].network_address)
        verdict = eval_first_match(rules[: idx + 1], "IN", sample_ip, port, "tcp")
        if verdict == "ALLOW":
            return True
    return False


# Doc nameserver tu resolv.conf (bo 127.0.0.53 loopback) + resolvectl
def collect_upstream_dns():
    found = []
    seen = set()

    def add_ip(candidate):
        try:
            ip = ipaddress.IPv4Address(candidate.strip())
        except ValueError:
            return
        if ip.is_loopback or ip.is_unspecified or ip.is_multicast:
            return
        s = str(ip)
        if s not in seen:
            seen.add(s)
            found.append(s)

    for rel in ("/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"):
        path = (root_dir + rel) if root_dir else rel
        if not os.path.isfile(path):
            continue
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                line = re.sub(r"[#;].*$", "", line).strip()
                m = re.match(r"^nameserver\s+(\S+)$", line)
                if m:
                    add_ip(m.group(1))

    if resolvectl_out:
        for tok in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", resolvectl_out):
            add_ip(tok)

    return found


# Doc nguon APT (sources.list, *.list, *.sources dang deb822) -> (host, cong)
def collect_apt_endpoints():
    endpoints = []
    seen = set()

    def add_url(url_str):
        try:
            parts = urlsplit(url_str)
        except ValueError:
            return
        if parts.scheme not in ("http", "https") or not parts.hostname:
            return
        port = parts.port or (443 if parts.scheme == "https" else 80)
        key = (parts.hostname.lower(), port)
        if key not in seen:
            seen.add(key)
            endpoints.append(key)

    list_files = []
    main_list = (root_dir + "/etc/apt/sources.list") if root_dir else "/etc/apt/sources.list"
    if os.path.isfile(main_list):
        list_files.append(main_list)
    sources_dir = (root_dir + "/etc/apt/sources.list.d") if root_dir else "/etc/apt/sources.list.d"
    if os.path.isdir(sources_dir):
        list_files.extend(sorted(glob.glob(os.path.join(sources_dir, "*.list"))))
        sources_files = sorted(glob.glob(os.path.join(sources_dir, "*.sources")))
    else:
        sources_files = []

    for lf in list_files:
        with open(lf, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                line = re.sub(r"#.*$", "", line).strip()
                if not line:
                    continue
                for u in re.findall(r"https?://[^\s'\"]+", line):
                    add_url(u)

    for sf in sources_files:
        with open(sf, "r", encoding="utf-8", errors="ignore") as fh:
            content = fh.read()
        for stanza in re.split(r"\n\s*\n", content):
            if re.search(r"(?im)^\s*Enabled\s*:\s*no\b", stanza):
                continue
            for line in stanza.splitlines():
                if re.match(r"^\s*#", line):
                    continue
                for u in re.findall(r"https?://[^\s'\"]+", line):
                    add_url(u)

    return endpoints


# Tim cau hinh rsyslog dang gui log bang omfwd + gtls -> lay target, port
def detect_rsyslog_tls():
    rsyslog_dir = (root_dir + "/etc/rsyslog.d") if root_dir else "/etc/rsyslog.d"
    if not os.path.isdir(rsyslog_dir):
        return "", None
    for path in sorted(glob.glob(os.path.join(rsyslog_dir, "*.conf"))):
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            cleaned = "\n".join(
                ln for ln in fh.read().splitlines() if not re.match(r"^\s*#", ln)
            )
        if "omfwd" in cleaned and "gtls" in cleaned:
            m_target = re.search(r'target\s*=\s*"([^"]+)"', cleaned)
            m_port = re.search(r'port\s*=\s*"(\d+)"', cleaned)
            if m_target:
                return m_target.group(1), int(m_port.group(1)) if m_port else None
    return "", None


errors = []
rules = parse_ufw_rules(ufw_status)

# (1) SSH VAO tu Controller va tu IP dang quan ly phai duoc ALLOW
# 1. Verify Admin SSH IN rule
ssh_peers = []
if controller_ip:
    try:
        ipaddress.IPv4Address(controller_ip)
        ssh_peers.append(("controller_ip", controller_ip))
    except ValueError:
        errors.append(f"Invalid controller IPv4: {controller_ip}")

if ssh_client_ip:
    try:
        ipaddress.IPv4Address(ssh_client_ip)
        if ssh_client_ip != controller_ip:
            ssh_peers.append(("active_ssh_client", ssh_client_ip))
    except ValueError:
        pass

if ssh_peers:
    for label, ip_val in ssh_peers:
        verdict = eval_first_match(rules, "IN", ip_val, ssh_port, "tcp")
        if verdict != "ALLOW":
            errors.append(
                f"Missing UFW ALLOW IN {ssh_port}/tcp for {label} ({ip_val}): verdict={verdict}"
            )
else:
    if not has_any_ssh_in_allow(rules, ssh_port):
        errors.append(f"Missing any active UFW ALLOW/LIMIT IN rule for SSH port {ssh_port}/tcp")

# (2) DNS RA (53 udp + tcp) toi tung DNS server phai duoc ALLOW
# 2. Verify DNS resolver OUT 53/udp and 53/tcp
upstream_dns = collect_upstream_dns()
if dns_override:
    try:
        dns_ip_obj = ipaddress.IPv4Address(dns_override)
        if dns_ip_obj.is_loopback or dns_ip_obj.is_unspecified:
            errors.append(f"Disallowed DNS server address: {dns_override}")
        elif upstream_dns and dns_override not in upstream_dns:
            errors.append(
                f"Configured DNS server ({dns_override}) does not match active upstream resolvers ({', '.join(upstream_dns)})"
            )
        elif not upstream_dns:
            upstream_dns = [dns_override]
    except ValueError:
        errors.append(f"Invalid DNS server IPv4: {dns_override}")

if not upstream_dns:
    errors.append("No non-loopback IPv4 DNS resolver detected")
else:
    for dns_ip in upstream_dns:
        for proto in ("udp", "tcp"):
            verdict = eval_first_match(rules, "OUT", dns_ip, 53, proto)
            if verdict != "ALLOW":
                errors.append(
                    f"Missing UFW ALLOW OUT 53/{proto} to DNS resolver {dns_ip}: verdict={verdict}"
                )

# (3) HTTPS RA 443/tcp phai duoc ALLOW
# 3. Verify HTTPS OUT 443/tcp
verdict_https = eval_first_match(rules, "OUT", None, 443, "tcp")
if verdict_https != "ALLOW":
    errors.append(f"Missing UFW ALLOW OUT 443/tcp for HTTPS: verdict={verdict_https}")

# (4) Ket noi RA toi cac kho APT (80/443) phai duoc ALLOW -> van cap nhat duoc
# 4. Verify APT package sources OUT
apt_endpoints = collect_apt_endpoints()
if not apt_endpoints:
    for port in (80, 443):
        v = eval_first_match(rules, "OUT", None, port, "tcp")
        if v != "ALLOW":
            errors.append(f"Missing UFW ALLOW OUT {port}/tcp for package repositories: verdict={v}")
else:
    for host, port in apt_endpoints:
        peer = None
        try:
            ipaddress.IPv4Address(host)
            peer = host
        except ValueError:
            peer = None
        v = eval_first_match(rules, "OUT", peer, port, "tcp")
        if v != "ALLOW":
            errors.append(
                f"Missing UFW ALLOW OUT {port}/tcp for APT source '{host}': verdict={v}"
            )

# (5) Ket noi RA toi may nhan log TLS (6514) phai duoc ALLOW -> khong mat log
# 5. Verify TLS log receiver OUT port 6514/tcp
detected_tls_target, detected_tls_port = detect_rsyslog_tls()
effective_tls_target = tls_target or detected_tls_target or controller_ip or ssh_client_ip
effective_tls_port = detected_tls_port if (not tls_target and detected_tls_port) else tls_port

if not effective_tls_target:
    errors.append(f"Missing TLS log receiver target for port {effective_tls_port}/tcp")
else:
    peer = None
    try:
        ipaddress.IPv4Address(effective_tls_target)
        peer = effective_tls_target
    except ValueError:
        peer = None
    verdict_tls = eval_first_match(rules, "OUT", peer, effective_tls_port, "tcp")
    if verdict_tls != "ALLOW":
        errors.append(
            f"Missing UFW ALLOW OUT {effective_tls_port}/tcp to TLS receiver '{effective_tls_target}': verdict={verdict_tls}"
        )

# Co loi nao -> in ra stderr va exit 2 -> script bash dung lai, KHONG doi gi
if errors:
    for err in errors:
        print(f"ERROR: {err}", file=sys.stderr)
    sys.exit(2)
PYEOF
then
    exit 2
fi

# BACKUP: /etc/default/ufw, thu muc /etc/ufw, output status va 'ufw show added'
mkdir -p "${l_root}/var/backups"
BACKUP_DIR="$(mktemp -d "${l_root}/var/backups/cis-4.1.4.XXXXXXXX")"
chmod 700 "$BACKUP_DIR"

if [[ -f "${l_root}/etc/default/ufw" ]]; then
    cp -a "${l_root}/etc/default/ufw" "$BACKUP_DIR/default-ufw"
fi
if [[ -d "${l_root}/etc/ufw" ]]; then
    cp -a "${l_root}/etc/ufw" "$BACKUP_DIR/ufw"
fi
printf '%s\n' "$l_status" > "$BACKUP_DIR/status-before.txt"
ufw show added > "$BACKUP_DIR/added-before.txt" 2>/dev/null || true

echo "Backup saved to $BACKUP_DIR"

# Sinh script rollback.sh trong thu muc backup: dat lai allow outgoing,
# chep lai cau hinh cu, ufw reload, ghi thoi diem rollback.
# (Bien co dau \ se duoc giu nguyen khi sinh file, bien khong co \ bi thay gia tri ngay)
ROLLBACK_SCRIPT="$BACKUP_DIR/rollback.sh"
cat > "$ROLLBACK_SCRIPT" <<EOF
#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
export PATH="\$PATH:/usr/sbin:/sbin"

BACKUP_DIR="$BACKUP_DIR"
ROOT_DIR="$l_root"

ufw default allow outgoing >/dev/null 2>&1 || true

if [[ -f "\$BACKUP_DIR/default-ufw" ]]; then
    cp -a "\$BACKUP_DIR/default-ufw" "\${ROOT_DIR}/etc/default/ufw"
fi

if [[ -d "\$BACKUP_DIR/ufw" ]]; then
    cp -a "\$BACKUP_DIR/ufw/." "\${ROOT_DIR}/etc/ufw/"
fi

ufw reload >/dev/null 2>&1 || true
date -u '+%Y-%m-%dT%H:%M:%SZ' > "\$BACKUP_DIR/rollback-executed.txt"
echo "CIS 4.1.4 rollback completed"
EOF
chmod 700 "$ROLLBACK_SCRIPT"

# HEN GIO: systemd-run tao 1 timer tam thoi, sau l_rollback_timeout se chay
# rollback.sh. Vi timer chay ngay tren Victim nen du mat SSH van tu khoi phuc
# Schedule local rollback timer BEFORE changing outgoing policy
systemd-run \
    --unit="$ROLLBACK_UNIT" \
    --on-active="$l_rollback_timeout" \
    /bin/bash "$ROLLBACK_SCRIPT"

systemctl is-active --quiet "${ROLLBACK_UNIT}.timer" || die "Rollback timer ${ROLLBACK_UNIT}.timer is not active"
echo "Rollback timer ${ROLLBACK_UNIT}.timer scheduled for $l_rollback_timeout"

# Rollback ngay lap tuc khi buoc sau loi, roi dung timer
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

# THAY DOI CHINH: dat chinh sach mac dinh chieu ra = deny
if ! ufw default deny outgoing; then
    rollback_now "ufw default deny outgoing failed"
fi

# Kiem tra lai: UFW con active va policy outgoing that su la deny
l_status_after="$(ufw status verbose 2>/dev/null)" || rollback_now "Cannot read UFW status after remediation"

if ! grep -Eq '^Status:[[:space:]]+active([[:space:]]|$)' <<< "$l_status_after"; then
    rollback_now "UFW is no longer active after remediation"
fi

l_policy_after="$(
    awk '
        /^Default:/ {
            line = $0
            sub(/^Default:[[:space:]]*/, "", line)
            n = split(line, parts, ",")
            for (i = 1; i <= n; i++) {
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", parts[i])
                if (parts[i] ~ /\(outgoing\)$/) {
                    print parts[i]
                    exit
                }
            }
        }
    ' <<< "$l_status_after"
)"

if [[ "$l_policy_after" != "deny (outgoing)" ]]; then
    rollback_now "Outgoing policy verification failed (${l_policy_after:-N/A})"
fi

# Thanh cong nhung timer VAN CON: Ansible phai xac nhan bang phien SSH moi
# (verify_and_cancel_rollback.sh) roi moi huy timer
echo "RollbackUnit=$ROLLBACK_UNIT"
echo "Configured UFW default outgoing policy: deny"
echo "Rollback timer remains active; verify fresh SSH, sudo, DNS, HTTP, and receiver 6514 before cancelling"

exit 0
