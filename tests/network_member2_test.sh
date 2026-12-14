#!/usr/bin/env bash

set -euo pipefail

export LC_ALL=C

# Isolate sandbox tests from outer SSH sessions and caller CIS_* env vars
unset SSH_CONNECTION SSH_CLIENT SSH_TTY
unset CIS_SSHD_LISTEN_ADDRESS CIS_SSHD_LISTEN_PORT CIS_SSHD_LISTEN_APPROVED \
      CIS_INVENTORY_PRIVATE_IP CIS_INVENTORY_ANSIBLE_HOST CIS_MGMT_LOCAL_IP \
      CIS_MGMT_CLIENT_IP CIS_UFW_OUTGOING_APPROVED CIS_UFW_CONTROLLER_IP \
      CIS_UFW_DNS_SERVER CIS_UFW_SSH_PORT CIS_UFW_TLS_TARGET CIS_UFW_TLS_PORT \
      CIS_TLS_TARGET CIS_TLS_PORT CIS_RESOLVECTL_BIN CIS_ROLLBACK_UNIT \
      CIS_ROLLBACK_TIMEOUT CIS_EXPECTED_CONTROLLER_IP CIS_VERIFY_MODE \
      CIS_VERIFY_DNS_NAME CIS_VERIFY_HTTP_URL CIS_VERIFY_RECEIVER_HOST \
      CIS_VERIFY_RECEIVER_PORT CIS_VERIFY_TLS_DIR CIS_VERIFY_TLS_PEER \
      CIS_VERIFY_REQUIRE_TLS

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROLE_DIR="$REPO_ROOT/roles/member2"

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

PASS_COUNT=0
FAIL_COUNT=0

pass() {
    PASS_COUNT=$((PASS_COUNT + 1))
    printf '[PASS] %s\n' "$1"
}

fail() {
    FAIL_COUNT=$((FAIL_COUNT + 1))
    printf '[FAIL] %s\n' "$1" >&2
}

assert_eq() {
    local actual="$1" expected="$2" msg="$3"
    if [[ "$actual" == "$expected" ]]; then
        pass "$msg"
    else
        fail "$msg (expected='$expected', actual='$actual')"
    fi
}

assert_contains() {
    local haystack="$1" needle="$2" msg="$3"
    if grep -Fq -- "$needle" <<< "$haystack"; then
        pass "$msg"
    else
        fail "$msg (missing '$needle')"
    fi
}

read_state_file() {
    local path="$1"
    if [[ -f "$path" ]]; then
        cat "$path"
    else
        printf '<absent>'
    fi
}

# ==============================================================================
# T1: Static checks (no blank line before shebang/---, no CRLF, bash -n, no stale IP)
# ==============================================================================
check_static_files() {
    local f first_line bad=0
    while IFS= read -r f; do
        first_line="$(head -n 1 "$f" | tr -d '\r')"
        if [[ "$f" == *.sh && "$first_line" != "#!/usr/bin/env bash" ]]; then
            echo "Invalid shebang first line in $f: '$first_line'" >&2
            bad=1
        fi
        if [[ "$f" == *.yml && "$first_line" != "---" ]]; then
            echo "Invalid YAML header first line in $f: '$first_line'" >&2
            bad=1
        fi
        if LC_ALL=C grep -q $'\r' "$f"; then
            echo "CRLF detected in $f" >&2
            bad=1
        fi
        if [[ "$f" == *.sh ]]; then
            if ! bash -n "$f"; then
                bad=1
            fi
        fi
    done < <(
        {
            find "$ROLE_DIR/defaults" "$ROLE_DIR/files" -type f \( -name '*.sh' -o -name '*.yml' \)
            printf '%s\n' "$REPO_ROOT/tests/network_member2_test.sh"
        } | sort
    )

    if grep -Eq "^member2_sshd_listen_address:.*[0-9]+[.][0-9]+[.][0-9]+[.][0-9]+" "$ROLE_DIR/defaults/main.yml"; then
        echo "Stale hardcoded IP still present in defaults/main.yml" >&2
        bad=1
    fi

    if python3 -c "import yaml" >/dev/null 2>&1; then
        if ! python3 - "$ROLE_DIR/defaults/main.yml" "$ROLE_DIR/tasks/"*.yml "$ROLE_DIR/tasks/rules/"*.yml <<'PYEOF'
import sys, yaml
for p in sys.argv[1:]:
    with open(p, "r", encoding="utf-8") as fh:
        yaml.safe_load(fh)
PYEOF
        then
            bad=1
        fi
    fi

    assert_eq "$bad" "0" "T1 static file hygiene, bash -n, YAML, no stale IP"
}

# ==============================================================================
# Sandbox helper
# ==============================================================================
setup_sandbox() {
    local name="$1"
    SB="$TMPDIR/$name"
    rm -rf "$SB"
    mkdir -p \
        "$SB/bin" \
        "$SB/state/systemd" \
        "$SB/root/etc/sysctl.d" \
        "$SB/root/usr/lib/sysctl.d" \
        "$SB/root/etc/default" \
        "$SB/root/etc/ufw" \
        "$SB/root/etc/ssh/sshd_config.d" \
        "$SB/root/etc/systemd/system/ssh.socket.d" \
        "$SB/root/etc/apt/sources.list.d" \
        "$SB/root/etc/rsyslog.d" \
        "$SB/root/run/systemd/resolve" \
        "$SB/root/var/backups" \
        "$SB/root/sys/class/net/eth0"

    cat > "$SB/state/runtime_sysctl" <<'EOF'
net.ipv4.ip_forward=0
net.ipv4.conf.all.forwarding=0
net.ipv4.conf.default.forwarding=0
EOF

    printf 'eth0\t10.0.1.50/24\tglobal\tup\tether\n' > "$SB/state/ifaces"
    printf '0.0.0.0:22\n' > "$SB/state/ss_ports"
    printf 'listenaddress 0.0.0.0:22\n' > "$SB/state/sshd_T"
    printf '0\n' > "$SB/state/sshd_t_rc"
    printf 'active\n' > "$SB/state/ssh_socket_state"
    printf 'active\n' > "$SB/state/ssh_service_state"
    printf '0.0.0.0:22 (Stream)\n' > "$SB/state/ssh_socket_listen"
    printf 'active\n' > "$SB/state/ufw_state"
    printf 'allow (outgoing)\n' > "$SB/state/ufw_outgoing"
    printf '22/tcp ALLOW IN 10.0.1.10\n10.0.1.10 6514/tcp ALLOW OUT Anywhere (out)\n10.0.0.2 53/udp ALLOW OUT Anywhere (out)\n10.0.0.2 53/tcp ALLOW OUT Anywhere (out)\n80/tcp ALLOW OUT Anywhere (out)\n443/tcp ALLOW OUT Anywhere (out)\n' > "$SB/state/ufw_rules"
    printf 'nameserver 127.0.0.53\n' > "$SB/root/etc/resolv.conf"
    printf 'nameserver 10.0.0.2\n' > "$SB/root/run/systemd/resolve/resolv.conf"
    cat > "$SB/root/etc/apt/sources.list.d/ubuntu.sources" <<'EOF'
Types: deb
URIs: http://us-east-1.ec2.archive.ubuntu.com/ubuntu/
Suites: noble
Components: main
EOF
    cat > "$SB/root/etc/rsyslog.d/60-cis-tls-forward.conf" <<'EOF'
action(type="omfwd" target="10.0.1.10" port="6514" protocol="tcp" StreamDriver="gtls")
EOF
    touch "$SB/root/etc/ssh/sshd_config"
    printf '#!/usr/bin/env bash\nexit 0\n' > "$SB/bin/sshd-socket-generator"
    chmod +x "$SB/bin/sshd-socket-generator"

    cat > "$SB/bin/sysctl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
STATE="$SB_STATE/runtime_sysctl"
if [[ "${1:-}" == "-n" ]]; then
    key="$2"
    if [[ -n "${MOCK_SYSCTL_FORCE_RUNTIME:-}" ]]; then
        echo "$MOCK_SYSCTL_FORCE_RUNTIME"
        exit 0
    fi
    awk -F= -v k="$key" '$1 == k { val = $2 } END { if (val == "") exit 1; print val }' "$STATE"
    exit 0
fi
if [[ "${1:-}" == "-w" ]]; then
    kv="$2"
    k="${kv%%=*}"
    v="${kv#*=}"
    if [[ "$k" == "net.ipv4.route.flush" ]]; then
        exit 0
    fi
    awk -F= -v k="$k" -v v="$v" 'BEGIN{found=0} $1==k{print k"="v; found=1; next} {print} END{if(!found) print k"="v}' "$STATE" > "$STATE.tmp"
    mv "$STATE.tmp" "$STATE"
    # Like the kernel, keep ip_forward and conf.all.forwarding in sync when asked to.
    if [[ -n "${MOCK_SYSCTL_LINK_FORWARDING:-}" && -z "${MOCK_SYSCTL_LINKED_WRITE:-}" ]]; then
        case "$k" in
            net.ipv4.ip_forward) MOCK_SYSCTL_LINKED_WRITE=1 "$0" -w "net.ipv4.conf.all.forwarding=$v" ;;
            net.ipv4.conf.all.forwarding) MOCK_SYSCTL_LINKED_WRITE=1 "$0" -w "net.ipv4.ip_forward=$v" ;;
        esac
    fi
    exit 0
fi
if [[ "${1:-}" == "-e" && "${2:-}" == "-p" ]]; then
    file="$3"
    [[ -f "$file" ]] || exit 0
    while IFS='=' read -r k v; do
        k="$(awk '{$1=$1; sub(/^-/, ""); gsub(/\//, "."); print}' <<< "$k")"
        v="$(awk '{sub(/[#;].*$/, ""); $1=$1; print}' <<< "$v")"
        [[ -n "$k" && "$k" != \#* && -n "$v" ]] || continue
        "$0" -w "${k}=${v}" >/dev/null
    done < <(grep -E '^[[:space:]]*[^#;].*=' "$file" || true)
    exit 0
fi
exit 0
EOF
    chmod +x "$SB/bin/sysctl"

    cat > "$SB/bin/systemd-sysctl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
ROOT="$CIS_TEST_ROOT"
collect_sorted() {
    python3 - "$ROOT" <<'PYEOF'
import glob, os, sys
root = sys.argv[1]
seen = {}
for base in (root + "/usr/lib/sysctl.d", root + "/etc/sysctl.d"):
    if not os.path.isdir(base):
        continue
    for p in sorted(glob.glob(os.path.join(base, "*.conf"))):
        seen[os.path.basename(p)] = p
for bn in sorted(seen.keys()):
    print(seen[bn])
PYEOF
}
if [[ "${1:-}" == "--cat-config" ]]; then
    first=1
    while IFS= read -r f; do
        [[ -n "$f" ]] || continue
        if [[ "$first" -eq 0 ]]; then
            printf '\n'
        fi
        first=0
        printf '# %s\n' "$f"
        cat "$f"
    done < <(collect_sorted)
    exit 0
fi
while IFS= read -r f; do
    [[ -n "$f" ]] || continue
    "$SB_BIN/sysctl" -e -p "$f" >/dev/null
done < <(collect_sorted)
if [[ -f "$ROOT/etc/default/ufw" ]]; then
    ufw_sc="$(awk -F= '/^[[:space:]]*IPT_SYSCTL=/ {gsub(/["'\'' ]/, "", $2); print $2}' "$ROOT/etc/default/ufw" | tail -n 1)"
    if [[ -n "$ufw_sc" && -f "${ROOT}${ufw_sc}" ]]; then
        "$SB_BIN/sysctl" -e -p "${ROOT}${ufw_sc}" >/dev/null
    fi
fi
EOF
    chmod +x "$SB/bin/systemd-sysctl"

    cat > "$SB/bin/ip" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "$*" == "-o -4 addr show" ]]; then
    awk -F'\t' '{printf "2: %s    inet %s brd 10.0.1.255 scope %s %s\n", $1, $2, $3, $1}' "$SB_STATE/ifaces"
    exit 0
fi
if [[ "$1" == "-o" && "$2" == "-d" && "$3" == "link" && "$4" == "show" && "$5" == "dev" ]]; then
    dev="$6"
    awk -F'\t' -v d="$dev" '
        $1 == d {
            flags = ($4 == "down") ? "<BROADCAST,MULTICAST> state DOWN" : "<BROADCAST,MULTICAST,UP,LOWER_UP> state UP"
            kind = ($5 == "ether") ? "link/ether 00:11:22:33:44:55" : ($5 == "loopback") ? "link/loopback 00:00:00:00:00:00" : "link/ether 00:11:22:33:44:55 " $5
            printf "2: %s: %s %s\n", d, flags, kind
            found = 1
        }
        END { if (!found) exit 1 }
    ' "$SB_STATE/ifaces"
    exit $?
fi
exit 1
EOF
    chmod +x "$SB/bin/ip"

    cat > "$SB/bin/sshd" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
rc="$(cat "$SB_STATE/sshd_t_rc")"
if [[ "${1:-}" == "-t" ]]; then
    if [[ -n "${MOCK_SSHD_T_FAIL_ON_LIVE:-}" && -f "$CIS_TEST_ROOT/etc/ssh/sshd_config.d/00-cis-5.1.24.conf" && "${2:-}" != "-f" ]]; then
        exit 1
    fi
    exit "$rc"
fi
if [[ "${1:-}" == "-T" ]]; then
    if [[ -f "$CIS_TEST_ROOT/etc/ssh/sshd_config.d/00-cis-5.1.24.conf" ]]; then
        awk '/^[[:space:]]*ListenAddress[[:space:]]+/ {print "listenaddress " $2}' "$CIS_TEST_ROOT/etc/ssh/sshd_config.d/00-cis-5.1.24.conf"
    else
        cat "$SB_STATE/sshd_T"
    fi
    exit 0
fi
exit 1
EOF
    chmod +x "$SB/bin/sshd"

    cat > "$SB/bin/ss" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ -n "${MOCK_SS_RUNTIME:-}" ]]; then
    printf 'LISTEN 0 128 %s 0.0.0.0:*\n' "$MOCK_SS_RUNTIME"
    exit 0
fi
if [[ -f "$CIS_TEST_ROOT/etc/ssh/sshd_config.d/00-cis-5.1.24.conf" ]]; then
    addr="$(awk '/^[[:space:]]*ListenAddress[[:space:]]+/ {print $2}' "$CIS_TEST_ROOT/etc/ssh/sshd_config.d/00-cis-5.1.24.conf" | head -n 1)"
    printf 'LISTEN 0 128 %s 0.0.0.0:*\n' "$addr"
else
    while IFS= read -r p; do
        printf 'LISTEN 0 128 %s 0.0.0.0:*\n' "$p"
    done < "$SB_STATE/ss_ports"
fi
EOF
    chmod +x "$SB/bin/ss"

    cat > "$SB/bin/ufw" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
st="$(cat "$SB_STATE/ufw_state")"
pol="$(cat "$SB_STATE/ufw_outgoing")"
if [[ "$*" == "status verbose" ]]; then
    if [[ "$st" == "inactive" ]]; then
        echo "Status: inactive"
        exit 0
    fi
    echo "Status: active"
    echo "Logging: on (low)"
    echo "Default: deny (incoming), ${pol}, disabled (routed)"
    echo ""
    echo "To                         Action      From"
    echo "--                         ------      ----"
    cat "$SB_STATE/ufw_rules"
    exit 0
fi
if [[ "$*" == "default deny outgoing" ]]; then
    if [[ "${MOCK_UFW_FAIL_APPLY:-0}" == "1" ]]; then
        exit 1
    fi
    echo "deny (outgoing)" > "$SB_STATE/ufw_outgoing"
    exit 0
fi
if [[ "$*" == "default allow outgoing" ]]; then
    echo "allow (outgoing)" > "$SB_STATE/ufw_outgoing"
    exit 0
fi
if [[ "$*" == "show added" || "$*" == "reload" ]]; then
    exit 0
fi
exit 0
EOF
    chmod +x "$SB/bin/ufw"

    cat > "$SB/bin/systemctl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
    is-active)
        shift
        [[ "${1:-}" == "--quiet" ]] && shift
        unit="$1"
        if [[ "$unit" == "ssh.socket" ]]; then
            [[ "$(cat "$SB_STATE/ssh_socket_state")" == "active" ]] && exit 0 || exit 3
        elif [[ "$unit" == "ssh.service" ]]; then
            [[ "$(cat "$SB_STATE/ssh_service_state")" == "active" ]] && exit 0 || exit 3
        fi
        if [[ -f "$SB_STATE/systemd/$unit" ]]; then
            [[ "$(cat "$SB_STATE/systemd/$unit")" == "active" ]] && exit 0 || exit 3
        fi
        exit 3
        ;;
    show)
        if [[ "${2:-}" == "ssh.socket" ]]; then
            if [[ "${MOCK_SSH_SOCKET_MISMATCH:-0}" == "1" ]]; then
                cat "$SB_STATE/ssh_socket_listen"
            elif [[ -f "$CIS_TEST_ROOT/etc/ssh/sshd_config.d/00-cis-5.1.24.conf" ]]; then
                addr="$(awk '/^[[:space:]]*ListenAddress[[:space:]]+/ {print $2}' "$CIS_TEST_ROOT/etc/ssh/sshd_config.d/00-cis-5.1.24.conf" | head -n 1)"
                echo "${addr} (Stream)"
            else
                cat "$SB_STATE/ssh_socket_listen"
            fi
            exit 0
        fi
        ;;
    stop)
        shift
        for u in "$@"; do
            echo "inactive" > "$SB_STATE/systemd/$u"
        done
        exit 0
        ;;
    reset-failed|daemon-reload|restart|cat)
        exit 0
        ;;
esac
exit 0
EOF
    chmod +x "$SB/bin/systemctl"

    cat > "$SB/bin/systemd-run" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
unit=""
for arg in "$@"; do
    case "$arg" in
        --unit=*) unit="${arg#--unit=}" ;;
    esac
done
[[ -n "$unit" ]] || exit 1
echo "active" > "$SB_STATE/systemd/${unit}.timer"
echo "inactive" > "$SB_STATE/systemd/${unit}.service"
exit 0
EOF
    chmod +x "$SB/bin/systemd-run"

    export SB_STATE="$SB/state"
    export SB_BIN="$SB/bin"
    export CIS_TEST_ROOT="$SB/root"
    export CIS_SYSCTL_BIN="$SB/bin/sysctl"
    export CIS_SYSTEMD_SYSCTL_BIN="$SB/bin/systemd-sysctl"
    export CIS_SSHD_SOCKET_GENERATOR="$SB/bin/sshd-socket-generator"
}

run_in_sb() {
    PATH="$SB/bin:$PATH" "$@"
}

# ==============================================================================
# T2-T7: 3.3.1.1 / 3.3.1.2 / 3.3.1.3 tests
# ==============================================================================
check_static_files

setup_sandbox "sysctl_pass"
cat > "$SB/root/etc/sysctl.d/60-ipv4_sysctl.conf" <<'EOF'
net.ipv4.ip_forward = 0
net.ipv4.conf.all.forwarding = 0
net.ipv4.conf.default.forwarding = 0
EOF
for r in 3.3.1.1 3.3.1.2 3.3.1.3; do
    set +e
    out="$(run_in_sb bash "$ROLE_DIR/files/audit/${r}.sh" 2>&1)"
    rc=$?
    set -e
    assert_eq "$rc" "0" "T2 ${r} clean audit PASS"
    assert_contains "$out" "CONFLICTS=none" "T2 ${r} reports CONFLICTS=none"
done

# T3: UFW override =1 causes FAIL (not false PASS)
setup_sandbox "sysctl_ufw_override"
printf 'net.ipv4.ip_forward = 0\n' > "$SB/root/etc/sysctl.d/60-ipv4_sysctl.conf"
printf 'IPT_SYSCTL=/etc/ufw/sysctl.conf\n' > "$SB/root/etc/default/ufw"
printf 'net/ipv4/ip_forward=1\n' > "$SB/root/etc/ufw/sysctl.conf"
set +e
out="$(run_in_sb bash "$ROLE_DIR/files/audit/3.3.1.1.sh" 2>&1)"
rc=$?
set -e
assert_eq "$rc" "1" "T3 3.3.1.1 fails when UFW IPT_SYSCTL overrides to 1"
assert_contains "$out" "EFFECTIVE_PERSISTENT=1" "T3 detects UFW effective override"

# T4: Higher priority sysctl.d override =1 causes FAIL
setup_sandbox "sysctl_high_prio"
printf 'net.ipv4.conf.all.forwarding = 0\n' > "$SB/root/etc/sysctl.d/60-ipv4_sysctl.conf"
printf 'net.ipv4.conf.all.forwarding = 1\n' > "$SB/root/etc/sysctl.d/99-custom.conf"
set +e
out="$(run_in_sb bash "$ROLE_DIR/files/audit/3.3.1.2.sh" 2>&1)"
rc=$?
set -e
assert_eq "$rc" "1" "T4 3.3.1.2 fails when 99-custom.conf overrides to 1"

# T5: Early file =1 + late file =0 still reports conflict and FAILs
setup_sandbox "sysctl_early_conflict"
printf 'net.ipv4.conf.default.forwarding = 1\n' > "$SB/root/etc/sysctl.d/10-early.conf"
printf 'net.ipv4.conf.default.forwarding = 0\n' > "$SB/root/etc/sysctl.d/90-late.conf"
set +e
out="$(run_in_sb bash "$ROLE_DIR/files/audit/3.3.1.3.sh" 2>&1)"
rc=$?
set -e
assert_eq "$rc" "1" "T5 3.3.1.3 fails when early file has conflicting =1"
assert_contains "$out" "10-early.conf:1=1" "T5 reports exact conflicting file and line"

# T6: Remediation fixes UFW + sysctl.d + shadows /usr/lib/sysctl.d without mutating vendor file or creating .bak
setup_sandbox "sysctl_remediate"
cat > "$SB/root/etc/sysctl.d/60-ipv4_sysctl.conf" <<'EOF'
net.ipv4.ip_forward = 1
net.ipv4.conf.all.forwarding = 0
EOF
printf 'net.ipv4.ip_forward = 1\n' > "$SB/root/usr/lib/sysctl.d/50-default.conf"
printf 'IPT_SYSCTL=/etc/ufw/sysctl.conf\n' > "$SB/root/etc/default/ufw"
printf 'net/ipv4/ip_forward=1\n' > "$SB/root/etc/ufw/sysctl.conf"
run_in_sb bash -c 'echo "net.ipv4.ip_forward=1" > "$SB_STATE/runtime_sysctl"; echo "net.ipv4.conf.all.forwarding=0" >> "$SB_STATE/runtime_sysctl"; echo "net.ipv4.conf.default.forwarding=0" >> "$SB_STATE/runtime_sysctl"'
set +e
out="$(run_in_sb bash "$ROLE_DIR/files/remediation/3.3.1.1.sh" 2>&1)"
rc=$?
set -e
assert_eq "$rc" "0" "T6 3.3.1.1 remediation succeeds"
assert_eq "$(grep -Fx 'net.ipv4.ip_forward = 1' "$SB/root/usr/lib/sysctl.d/50-default.conf")" "net.ipv4.ip_forward = 1" "T6 does not mutate /usr/lib/sysctl.d"
assert_eq "$(test -f "$SB/root/etc/sysctl.d/50-default.conf" && echo yes || echo no)" "yes" "T6 shadows vendor file into /etc/sysctl.d"
assert_eq "$(find "$SB/root/etc/sysctl.d" -name '*.bak' | wc -l | awk '{$1=$1;print}')" "0" "T6 creates no .bak files in /etc/sysctl.d"
assert_contains "$(cat "$SB/root/etc/sysctl.d/60-ipv4_sysctl.conf")" "net.ipv4.conf.all.forwarding = 0" "T6 preserves sibling sysctl rules"
set +e
run_in_sb bash "$ROLE_DIR/files/audit/3.3.1.1.sh" >/dev/null 2>&1
rc_after=$?
set -e
assert_eq "$rc_after" "0" "T6 3.3.1.1 passes audit after remediation"

# T7: Remediation rolls back immediately when runtime check fails
setup_sandbox "sysctl_rollback"
printf 'net.ipv4.ip_forward = 1\n' > "$SB/root/etc/sysctl.d/60-ipv4_sysctl.conf"
printf 'net.ipv4.ip_forward=1\n' > "$SB/state/runtime_sysctl"
set +e
MOCK_SYSCTL_FORCE_RUNTIME=1 run_in_sb bash "$ROLE_DIR/files/remediation/3.3.1.1.sh" >/dev/null 2>&1
rc=$?
set -e
assert_eq "$rc" "2" "T7 3.3.1.1 returns error when runtime verification fails"
assert_contains "$(cat "$SB/root/etc/sysctl.d/60-ipv4_sysctl.conf")" "net.ipv4.ip_forward = 1" "T7 rolls back 60-ipv4_sysctl.conf on failure"

# T7b: a later file setting both linked forwarding keys to 1 is fixed by either rule
for r in 3.3.1.1 3.3.1.2; do
    setup_sandbox "sysctl_linked_${r}"
    printf 'net.ipv4.ip_forward = 1\nnet.ipv4.conf.all.forwarding = 1\n' > "$SB/root/etc/sysctl.d/99-app.conf"
    printf 'net.ipv4.ip_forward=1\nnet.ipv4.conf.all.forwarding=1\nnet.ipv4.conf.default.forwarding=0\n' > "$SB/state/runtime_sysctl"
    set +e
    out="$(MOCK_SYSCTL_LINK_FORWARDING=1 run_in_sb bash "$ROLE_DIR/files/remediation/${r}.sh" 2>&1)"
    rc=$?
    set -e
    assert_eq "$rc" "0" "T7b ${r} remediation succeeds when the linked key is also persisted as 1"
    assert_contains "$(cat "$SB/root/etc/sysctl.d/99-app.conf")" "# CIS: net.ipv4.conf.all.forwarding = 1" "T7b ${r} comments out linked all.forwarding"
    assert_contains "$(cat "$SB/root/etc/sysctl.d/99-app.conf")" "# CIS: net.ipv4.ip_forward = 1" "T7b ${r} comments out linked ip_forward"
done

# ==============================================================================
# T8-T14c: 5.1.24 tests
# ==============================================================================
setup_sandbox "ssh_validation"

# T8: reject empty, loopback, and missing local IP
for bad_ip in "" "127.0.0.1" "10.99.99.99"; do
    set +e
    CIS_SSHD_LISTEN_ADDRESS="$bad_ip" CIS_SSHD_LISTEN_PORT=22 \
        run_in_sb bash "$ROLE_DIR/files/audit/5.1.24.sh" >/dev/null 2>&1
    rc=$?
    set -e
    assert_eq "$rc" "2" "T8 5.1.24 audit rejects invalid/foreign IP '${bad_ip:-<empty>}'"
done

# T9: reject docker0 / bridge interface
printf 'docker0\t172.17.0.1/16\tglobal\tup\tbridge\n' >> "$SB/state/ifaces"
mkdir -p "$SB/root/sys/class/net/docker0/bridge"
set +e
out="$(
    CIS_SSHD_LISTEN_ADDRESS="172.17.0.1" CIS_SSHD_LISTEN_PORT=22 \
    run_in_sb bash "$ROLE_DIR/files/audit/5.1.24.sh" 2>&1
)"
rc=$?
set -e
assert_eq "$rc" "2" "T9 5.1.24 rejects Docker bridge IP"
assert_contains "$out" "bridge" "T9 reports bridge interface rejection"

# T10: reject inventory private_ip mismatch and active SSH management IP mismatch
set +e
CIS_SSHD_LISTEN_ADDRESS="10.0.1.50" CIS_SSHD_LISTEN_PORT=22 CIS_INVENTORY_PRIVATE_IP="10.0.1.51" \
    run_in_sb bash "$ROLE_DIR/files/remediation/5.1.24.sh" >/dev/null 2>&1
rc_inv=$?
CIS_SSHD_LISTEN_ADDRESS="10.0.1.50" CIS_SSHD_LISTEN_PORT=22 CIS_MGMT_LOCAL_IP="10.0.1.99" \
    run_in_sb bash "$ROLE_DIR/files/remediation/5.1.24.sh" >/dev/null 2>&1
rc_mgmt=$?
out_ssh_conn="$(
    SSH_CONNECTION="10.0.1.10 50000 10.0.1.99 22" \
    CIS_SSHD_LISTEN_ADDRESS="10.0.1.50" CIS_SSHD_LISTEN_PORT=22 \
    run_in_sb bash "$ROLE_DIR/files/audit/5.1.24.sh" 2>&1
)"
rc_ssh_conn=$?
set -e
assert_eq "$rc_inv" "2" "T10 5.1.24 rejects inventory private_ip mismatch"
assert_eq "$rc_mgmt" "2" "T10 5.1.24 rejects active SSH management IP mismatch"
assert_eq "$rc_ssh_conn" "2" "T10 5.1.24 rejects active SSH_CONNECTION management IP mismatch"
assert_contains "$out_ssh_conn" "active SSH management IP" "T10 reports active SSH management IP mismatch"

# T11: conflict in another sshd config file causes audit FAIL and remediation refusal
printf 'ListenAddress 0.0.0.0\n' > "$SB/root/etc/ssh/sshd_config"
set +e
CIS_SSHD_LISTEN_ADDRESS="10.0.1.50" CIS_SSHD_LISTEN_PORT=22 \
    run_in_sb bash "$ROLE_DIR/files/audit/5.1.24.sh" >/dev/null 2>&1
rc_aud=$?
out_rem="$(
    CIS_SSHD_LISTEN_ADDRESS="10.0.1.50" CIS_SSHD_LISTEN_PORT=22 CIS_SSHD_LISTEN_APPROVED=true \
    run_in_sb bash "$ROLE_DIR/files/remediation/5.1.24.sh" 2>&1
)"
rc_rem=$?
set -e
assert_eq "$rc_aud" "1" "T11 5.1.24 audit fails on conflicting ListenAddress in sshd_config"
assert_eq "$rc_rem" "2" "T11 5.1.24 remediation refuses when conflicting ListenAddress exists"
assert_contains "$out_rem" "Conflicting ListenAddress" "T11 reports conflicting ListenAddress directive"

# T12: separate approval check (UFW approval alone must not approve SSH)
: > "$SB/root/etc/ssh/sshd_config"
set +e
out="$(
    CIS_SSHD_LISTEN_ADDRESS="10.0.1.50" CIS_SSHD_LISTEN_PORT=22 \
    CIS_UFW_OUTGOING_APPROVED=true CIS_SSHD_LISTEN_APPROVED=false \
    run_in_sb bash "$ROLE_DIR/files/remediation/5.1.24.sh" 2>&1
)"
rc=$?
set -e
assert_eq "$rc" "2" "T12 5.1.24 remediation requires CIS_SSHD_LISTEN_APPROVED=true"
assert_contains "$out" "not approved" "T12 reports missing SSH approval"

# T13: successful remediation keeps rollback timer active
set +e
out="$(
    CIS_SSHD_LISTEN_ADDRESS="10.0.1.50" CIS_SSHD_LISTEN_PORT=22 \
    CIS_INVENTORY_PRIVATE_IP="10.0.1.50" CIS_MGMT_LOCAL_IP="10.0.1.50" \
    CIS_SSHD_LISTEN_APPROVED=true \
    run_in_sb bash "$ROLE_DIR/files/remediation/5.1.24.sh" 2>&1
)"
rc=$?
set -e
assert_eq "$rc" "0" "T13 5.1.24 remediation succeeds"
assert_eq "$(read_state_file "$SB/state/systemd/cis-5-1-24-rollback.timer")" "active" "T13 keeps cis-5-1-24-rollback.timer active"
set +e
CIS_SSHD_LISTEN_ADDRESS="10.0.1.50" CIS_SSHD_LISTEN_PORT=22 \
    run_in_sb bash "$ROLE_DIR/files/audit/5.1.24.sh" >/dev/null 2>&1
rc_aud=$?
set -e
assert_eq "$rc_aud" "0" "T13 5.1.24 passes audit after remediation"

# T14: immediate rollback when sshd -t fails after write
setup_sandbox "ssh_rollback"
set +e
MOCK_SSHD_T_FAIL_ON_LIVE=1 \
CIS_SSHD_LISTEN_ADDRESS="10.0.1.50" CIS_SSHD_LISTEN_PORT=22 \
CIS_SSHD_LISTEN_APPROVED=true \
    run_in_sb bash "$ROLE_DIR/files/remediation/5.1.24.sh" >/dev/null 2>&1
rc=$?
set -e
assert_eq "$rc" "2" "T14 5.1.24 returns error when live sshd -t fails"
assert_eq "$(test -e "$SB/root/etc/ssh/sshd_config.d/00-cis-5.1.24.conf" && echo exists || echo removed)" "removed" "T14 removes 00-cis-5.1.24.conf on immediate rollback"
assert_eq "$(read_state_file "$SB/state/systemd/cis-5-1-24-rollback.timer")" "inactive" "T14 stops timer after immediate rollback succeeds"

# T14b: immediate rollback when ssh.socket Listen mismatches expected ListenAddress (generator mismatch)
setup_sandbox "ssh_socket_mismatch"
set +e
MOCK_SSH_SOCKET_MISMATCH=1 \
CIS_SSHD_LISTEN_ADDRESS="10.0.1.50" CIS_SSHD_LISTEN_PORT=22 \
CIS_SSHD_LISTEN_APPROVED=true \
    run_in_sb bash "$ROLE_DIR/files/remediation/5.1.24.sh" >/dev/null 2>&1
rc=$?
set -e
assert_eq "$rc" "2" "T14b 5.1.24 returns error when ssh.socket Listen mismatches"
assert_eq "$(test -e "$SB/root/etc/ssh/sshd_config.d/00-cis-5.1.24.conf" && echo exists || echo removed)" "removed" "T14b removes 00-cis-5.1.24.conf on socket mismatch rollback"
assert_eq "$(read_state_file "$SB/state/systemd/cis-5-1-24-rollback.timer")" "inactive" "T14b stops timer after socket mismatch rollback"

# T14c: refuse before touching config or scheduling timer when sshd-socket-generator is missing
setup_sandbox "ssh_missing_generator"
set +e
CIS_SSHD_SOCKET_GENERATOR="/nonexistent/sshd-socket-generator" \
CIS_SSHD_LISTEN_ADDRESS="10.0.1.50" CIS_SSHD_LISTEN_PORT=22 \
CIS_SSHD_LISTEN_APPROVED=true \
    run_in_sb bash "$ROLE_DIR/files/remediation/5.1.24.sh" >/dev/null 2>&1
rc=$?
set -e
assert_eq "$rc" "2" "T14c 5.1.24 refuses when sshd-socket-generator is unavailable"
assert_eq "$(read_state_file "$SB/state/systemd/cis-5-1-24-rollback.timer")" "<absent>" "T14c schedules no rollback timer when generator is missing"

# ==============================================================================
# T15-T19: 4.1.4 tests
# ==============================================================================
setup_sandbox "ufw_tests"

# T15: audit PASS / FAIL / inactive
set +e
run_in_sb bash "$ROLE_DIR/files/audit/4.1.4.sh" >/dev/null 2>&1
rc_allow=$?
printf 'deny (outgoing)\n' > "$SB/state/ufw_outgoing"
run_in_sb bash "$ROLE_DIR/files/audit/4.1.4.sh" >/dev/null 2>&1
rc_deny=$?
printf 'inactive\n' > "$SB/state/ufw_state"
run_in_sb bash "$ROLE_DIR/files/audit/4.1.4.sh" >/dev/null 2>&1
rc_inact=$?
set -e
assert_eq "$rc_allow" "1" "T15 4.1.4 audit FAIL on allow (outgoing)"
assert_eq "$rc_deny" "0" "T15 4.1.4 audit PASS on deny (outgoing)"
assert_eq "$rc_inact" "1" "T15 4.1.4 audit FAIL on inactive"

# T16: separate approval check (SSH approval alone must not approve UFW)
setup_sandbox "ufw_prechecks"
set +e
out="$(
    CIS_SSHD_LISTEN_APPROVED=true CIS_UFW_OUTGOING_APPROVED=false \
    run_in_sb bash "$ROLE_DIR/files/remediation/4.1.4.sh" 2>&1
)"
rc=$?
set -e
assert_eq "$rc" "2" "T16 4.1.4 refuses when CIS_UFW_OUTGOING_APPROVED is false"
assert_contains "$out" "not approved" "T16 reports missing UFW approval"

# T17: precheck blocks when DNS 53/tcp missing, or DENY shadows ALLOW, or active SSH client lacks IN rule
printf '22/tcp ALLOW IN 10.0.1.10\n10.0.1.10 6514/tcp ALLOW OUT Anywhere (out)\n10.0.0.2 53/udp ALLOW OUT Anywhere (out)\n80/tcp ALLOW OUT Anywhere (out)\n443/tcp ALLOW OUT Anywhere (out)\n' > "$SB/state/ufw_rules"
set +e
out_no_dnstcp="$(
    CIS_UFW_OUTGOING_APPROVED=true CIS_UFW_CONTROLLER_IP="10.0.1.10" \
    run_in_sb bash "$ROLE_DIR/files/remediation/4.1.4.sh" 2>&1
)"
rc_no_dnstcp=$?
set -e
assert_eq "$rc_no_dnstcp" "2" "T17 4.1.4 blocks when DNS 53/tcp OUT rule is missing"
assert_contains "$out_no_dnstcp" "53/tcp" "T17 reports missing 53/tcp rule"

printf '443/tcp DENY OUT Anywhere (out)\n22/tcp ALLOW IN 10.0.1.10\n10.0.1.10 6514/tcp ALLOW OUT Anywhere (out)\n10.0.0.2 53/udp ALLOW OUT Anywhere (out)\n10.0.0.2 53/tcp ALLOW OUT Anywhere (out)\n80/tcp ALLOW OUT Anywhere (out)\n443/tcp ALLOW OUT Anywhere (out)\n' > "$SB/state/ufw_rules"
set +e
out_shadow="$(
    CIS_UFW_OUTGOING_APPROVED=true CIS_UFW_CONTROLLER_IP="10.0.1.10" \
    run_in_sb bash "$ROLE_DIR/files/remediation/4.1.4.sh" 2>&1
)"
rc_shadow=$?
set -e
assert_eq "$rc_shadow" "2" "T17 4.1.4 blocks when earlier DENY OUT shadows ALLOW OUT 443/tcp"
assert_contains "$out_shadow" "verdict=DENY" "T17 reports DENY shadow verdict"
assert_eq "$(cat "$SB/state/ufw_outgoing")" "allow (outgoing)" "T17 leaves UFW untouched on precheck block"

setup_sandbox "ufw_ssh_client_guard"
set +e
out_ssh_client="$(
    SSH_CONNECTION="198.51.100.9 50000 10.0.1.50 22" \
    CIS_UFW_OUTGOING_APPROVED=true CIS_UFW_CONTROLLER_IP="10.0.1.10" \
    run_in_sb bash "$ROLE_DIR/files/remediation/4.1.4.sh" 2>&1
)"
rc_ssh_client=$?
set -e
assert_eq "$rc_ssh_client" "2" "T17 4.1.4 blocks when active SSH client IP lacks IN rule"
assert_contains "$out_ssh_client" "active_ssh_client" "T17 reports active SSH client lockout guard"

# T18: successful 4.1.4 remediation keeps cis-4-1-4-rollback.timer active
setup_sandbox "ufw_success"
set +e
CIS_UFW_OUTGOING_APPROVED=true CIS_UFW_CONTROLLER_IP="10.0.1.10" \
    run_in_sb bash "$ROLE_DIR/files/remediation/4.1.4.sh" >/dev/null 2>&1
rc=$?
set -e
assert_eq "$rc" "0" "T18 4.1.4 remediation succeeds when all 5 prechecks pass"
assert_eq "$(cat "$SB/state/ufw_outgoing")" "deny (outgoing)" "T18 sets UFW outgoing policy to deny"
assert_eq "$(read_state_file "$SB/state/systemd/cis-4-1-4-rollback.timer")" "active" "T18 keeps cis-4-1-4-rollback.timer active"

# T19: immediate rollback when apply fails
setup_sandbox "ufw_fail_apply"
set +e
MOCK_UFW_FAIL_APPLY=1 CIS_UFW_OUTGOING_APPROVED=true CIS_UFW_CONTROLLER_IP="10.0.1.10" \
    run_in_sb bash "$ROLE_DIR/files/remediation/4.1.4.sh" >/dev/null 2>&1
rc=$?
set -e
assert_eq "$rc" "2" "T19 4.1.4 returns error when ufw apply fails"
assert_eq "$(read_state_file "$SB/state/systemd/cis-4-1-4-rollback.timer")" "inactive" "T19 stops timer after immediate rollback"

# ==============================================================================
# T20-T21: verify_and_cancel_rollback.sh tests
# ==============================================================================
setup_sandbox "verify_cancel"
printf 'deny (outgoing)\n' > "$SB/state/ufw_outgoing"
printf 'active\n' > "$SB/state/systemd/cis-4-1-4-rollback.timer"
printf 'inactive\n' > "$SB/state/systemd/cis-4-1-4-rollback.service"

cat > "$SB/bin/getent" <<'EOF'
#!/usr/bin/env bash
if [[ "${MOCK_DNS_FAIL:-0}" == "1" ]]; then
    exit 2
fi
echo "93.184.216.34 STREAM example.com"
EOF
chmod +x "$SB/bin/getent"

cat > "$SB/bin/curl" <<'EOF'
#!/usr/bin/env bash
if [[ "${MOCK_HTTP_FAIL:-0}" == "1" ]]; then
    echo "000"
    exit 7
fi
echo "200"
EOF
chmod +x "$SB/bin/curl"

# Start local TCP receiver on ephemeral port for T20/T21
RECV_PORT_FILE="$SB/recv_port"
python3 - "$RECV_PORT_FILE" <<'PYEOF' &
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
s.listen(5)
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    fh.write(str(s.getsockname()[1]))
deadline = time.time() + 15
s.settimeout(0.5)
while time.time() < deadline:
    try:
        conn, _ = s.accept()
        conn.close()
    except socket.timeout:
        pass
s.close()
PYEOF
RECV_PID=$!
for _ in $(seq 1 50); do
    [[ -s "$RECV_PORT_FILE" ]] && break
    sleep 0.05
done
RECV_PORT="$(cat "$RECV_PORT_FILE")"

# T20: HTTP failure keeps rollback timer active
set +e
MOCK_HTTP_FAIL=1 \
CIS_ROLLBACK_UNIT="cis-4-1-4-rollback" \
CIS_EXPECTED_CONTROLLER_IP="10.0.1.10" \
SSH_CONNECTION="10.0.1.10 51111 10.0.1.50 22" \
CIS_VERIFY_MODE="ufw" \
CIS_VERIFY_RECEIVER_HOST="127.0.0.1" \
CIS_VERIFY_RECEIVER_PORT="$RECV_PORT" \
    run_in_sb bash "$ROLE_DIR/files/verify_and_cancel_rollback.sh" >/dev/null 2>&1
rc_fail=$?
set -e
assert_eq "$rc_fail" "2" "T20 verify_and_cancel_rollback fails when HTTP check fails"
assert_eq "$(read_state_file "$SB/state/systemd/cis-4-1-4-rollback.timer")" "active" "T20 keeps rollback timer active on verification failure"

# T21: All checks passing cancels rollback timer
set +e
CIS_ROLLBACK_UNIT="cis-4-1-4-rollback" \
CIS_EXPECTED_CONTROLLER_IP="10.0.1.10" \
SSH_CONNECTION="10.0.1.10 51112 10.0.1.50 22" \
CIS_VERIFY_MODE="ufw" \
CIS_VERIFY_RECEIVER_HOST="127.0.0.1" \
CIS_VERIFY_RECEIVER_PORT="$RECV_PORT" \
    run_in_sb bash "$ROLE_DIR/files/verify_and_cancel_rollback.sh" >/dev/null 2>&1
rc_ok=$?
set -e
kill "$RECV_PID" >/dev/null 2>&1 || true
wait "$RECV_PID" 2>/dev/null || true
assert_eq "$rc_ok" "0" "T21 verify_and_cancel_rollback succeeds when SSH, sudo, DNS, HTTP, receiver, UFW all pass"
assert_eq "$(read_state_file "$SB/state/systemd/cis-4-1-4-rollback.timer")" "inactive" "T21 cancels rollback timer after full verification"

printf '\nSummary: %d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
(( FAIL_COUNT == 0 ))
