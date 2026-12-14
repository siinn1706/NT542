#!/usr/bin/env bash
# Offline unit & integration tests for member3 CIS scripts (Phase 05 + Phase 07 collectors).
# Safe to run as non-root; operates exclusively inside mktemp directories.

set -euo pipefail
export LC_ALL=C

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AUDIT_DIR="$REPO_ROOT/roles/member3/files/audit"
REM_DIR="$REPO_ROOT/roles/member3/files/remediation"

TMP_ROOT="$(mktemp -d)"
cleanup() {
    # Restore permissions on any chmod 000 test directories before removal
    find "$TMP_ROOT" -type d -exec chmod 700 {} + 2>/dev/null || true
    find "$TMP_ROOT" -type f -exec chmod 600 {} + 2>/dev/null || true
    rm -rf -- "$TMP_ROOT"
}
trap cleanup EXIT

PASS_CNT=0
FAIL_CNT=0

pass() {
    PASS_CNT=$((PASS_CNT + 1))
    printf '[PASS] %s\n' "$1"
}

fail() {
    FAIL_CNT=$((FAIL_CNT + 1))
    printf '[FAIL] %s\n' "$1" >&2
}

assert_rc() {
    local expected="$1" actual="$2" msg="$3"
    if [[ "$actual" -eq "$expected" ]]; then
        pass "$msg (rc=$actual)"
    else
        fail "$msg (expected rc=$expected, got rc=$actual)"
    fi
}

assert_contains() {
    local haystack="$1" needle="$2" msg="$3"
    if grep -qF -- "$needle" <<< "$haystack"; then
        pass "$msg"
    else
        fail "$msg (missing: $needle)"
    fi
}

assert_not_contains() {
    local haystack="$1" needle="$2" msg="$3"
    if grep -qF -- "$needle" <<< "$haystack"; then
        fail "$msg (unexpectedly found: $needle)"
    else
        pass "$msg"
    fi
}

file_sig() {
    local f="$1"
    printf '%s|%s\n' "$(sha256sum -- "$f" | awk '{print $1}')" "$(stat -c '%a:%u:%g' -- "$f")"
}

# ---------------------------------------------------------------------------
# 1. Static syntax, CRLF, and standalone checks
# ---------------------------------------------------------------------------
echo "=== 1. Static checks ==="
for s in \
    "$AUDIT_DIR/5.4.3.1.sh" "$AUDIT_DIR/5.4.3.2.sh" \
    "$AUDIT_DIR/7.1.1.sh" "$AUDIT_DIR/7.1.2.sh" "$AUDIT_DIR/7.1.3.sh" \
    "$AUDIT_DIR/1.1.1.11.sh" "$AUDIT_DIR/7.1.13.sh" \
    "$REM_DIR/5.4.3.1.sh" "$REM_DIR/5.4.3.2.sh" \
    "$REM_DIR/7.1.1.sh" "$REM_DIR/7.1.2.sh" "$REM_DIR/7.1.3.sh"
do
    if bash -n "$s"; then
        pass "bash -n $(basename "$s")"
    else
        fail "bash -n $(basename "$s")"
    fi
    if LC_ALL=C grep -q $'\r' "$s"; then
        fail "CRLF detected in $s"
    else
        pass "LF only in $(basename "$s")"
    fi
    if grep -Eq '(^|[[:space:]])(source|\.)[[:space:]]+.*lib/' "$s"; then
        fail "External lib/ source found in $s"
    else
        pass "Standalone check $(basename "$s")"
    fi
done

# ---------------------------------------------------------------------------
# 2. CIS 5.4.3.1 (/etc/shells)
# ---------------------------------------------------------------------------
echo "=== 2. CIS 5.4.3.1 ==="
t5431_clean="$TMP_ROOT/t5431_clean"
mkdir -p "$t5431_clean"
shells_c="$t5431_clean/shells"
bak_c="$t5431_clean/backups"

cat > "$shells_c" <<'EOF'
# /etc/shells: valid login shells
# /usr/sbin/nologin
/bin/sh
/bin/bash # /sbin/nologin
/usr/local/bin/nologin-wrapper
/opt/nologin/bin/sh
EOF

rc=0
out=$(CIS_SHELLS_FILE="$shells_c" bash "$AUDIT_DIR/5.4.3.1.sh" 2>&1) || rc=$?
assert_rc 0 "$rc" "5.4.3.1 audit PASS when only comments/wrappers mention nologin"
assert_contains "$out" "nologin=absent" "5.4.3.1 output nologin=absent"

cat >> "$shells_c" <<'EOF'
/usr/sbin/nologin
  /sbin/nologin # invalid shell
EOF
chmod 644 "$shells_c"

rc=0
out=$(CIS_SHELLS_FILE="$shells_c" bash "$AUDIT_DIR/5.4.3.1.sh" 2>&1) || rc=$?
assert_rc 1 "$rc" "5.4.3.1 audit FAIL when nologin present"
assert_contains "$out" "nologin=present" "5.4.3.1 output nologin=present"

# Dry-run preserves checksum & metadata and creates no backup
sig_before=$(file_sig "$shells_c")
rc=0
out=$(CIS_SHELLS_FILE="$shells_c" CIS_BACKUP_DIR="$bak_c" CIS_RUN_ID="run1" bash "$REM_DIR/5.4.3.1.sh" --dry-run 2>&1) || rc=$?
assert_rc 0 "$rc" "5.4.3.1 dry-run exits 0"
sig_after=$(file_sig "$shells_c")
if [[ "$sig_before" == "$sig_after" && ! -d "$bak_c" ]]; then
    pass "5.4.3.1 dry-run leaves file and backup dir untouched"
else
    fail "5.4.3.1 dry-run modified state"
fi

# Remediate
rc=0
out=$(CIS_SHELLS_FILE="$shells_c" CIS_BACKUP_DIR="$bak_c" CIS_RUN_ID="run1" bash "$REM_DIR/5.4.3.1.sh" 2>&1) || rc=$?
assert_rc 0 "$rc" "5.4.3.1 remediate exits 0"
assert_contains "$(cat "$shells_c")" "# /usr/sbin/nologin" "5.4.3.1 preserves comment"
assert_contains "$(cat "$shells_c")" "/usr/local/bin/nologin-wrapper" "5.4.3.1 preserves wrapper"
assert_contains "$(cat "$shells_c")" "/opt/nologin/bin/sh" "5.4.3.1 preserves /opt/nologin/bin/sh"
if grep -Eq "^[[:space:]]*/usr/sbin/nologin([[:space:]]|$)" "$shells_c"; then fail "nologin entry remains"; else pass "Removed active nologin entry"; fi

if [[ "$(stat -c '%a' "$bak_c/run1")" == "700" ]]; then
    pass "5.4.3.1 backup dir has mode 700"
else
    fail "5.4.3.1 backup dir mode is not 700"
fi

rc=0
out=$(CIS_SHELLS_FILE="$shells_c" bash "$AUDIT_DIR/5.4.3.1.sh" 2>&1) || rc=$?
assert_rc 0 "$rc" "5.4.3.1 re-audit PASS"

# Idempotent second run
sig_before=$(file_sig "$shells_c")
rc=0
out=$(CIS_SHELLS_FILE="$shells_c" CIS_BACKUP_DIR="$bak_c" CIS_RUN_ID="run2" bash "$REM_DIR/5.4.3.1.sh" 2>&1) || rc=$?
assert_rc 0 "$rc" "5.4.3.1 second remediate idempotent"
if [[ "$sig_before" == "$(file_sig "$shells_c")" && ! -d "$bak_c/run2" ]]; then
    pass "5.4.3.1 idempotent run makes no backup or edits"
else
    fail "5.4.3.1 idempotent run unexpectedly changed files"
fi

# Missing file -> rc 2
rc=0
out=$(CIS_SHELLS_FILE="$t5431_clean/missing" bash "$AUDIT_DIR/5.4.3.1.sh" 2>&1) || rc=$?
assert_rc 2 "$rc" "5.4.3.1 missing file returns ERROR (rc=2)"

if [[ $EUID -ne 0 ]]; then
    chmod 000 "$shells_c"
    rc=0
    out=$(CIS_SHELLS_FILE="$shells_c" bash "$AUDIT_DIR/5.4.3.1.sh" 2>&1) || rc=$?
    assert_rc 2 "$rc" "5.4.3.1 unreadable file returns ERROR (rc=2)"
    chmod 644 "$shells_c"
fi

# ---------------------------------------------------------------------------
# 3. CIS 5.4.3.2 (TMOUT)
# ---------------------------------------------------------------------------
echo "=== 3. CIS 5.4.3.2 ==="
make_tmout_env() {
    local dir="$1"
    rm -rf "$dir"
    mkdir -p "$dir/etc/profile.d"
    cat > "$dir/etc/profile" <<'EOF'
if [ -d /etc/profile.d ]; then
  for i in /etc/profile.d/*.sh; do
    if [ -r "$i" ]; then
      . "$i"
    fi
  done
  unset i
fi
EOF
}

# 3a. Not configured -> FAIL
t5432="$TMP_ROOT/t5432"
make_tmout_env "$t5432"
rc=0
out=$(CIS_TMOUT_ROOT="$t5432" bash "$AUDIT_DIR/5.4.3.2.sh" 2>&1) || rc=$?
assert_rc 1 "$rc" "5.4.3.2 unconfigured -> FAIL"

# 3b. Variable read only + valid POSIX -> PASS
cat > "$t5432/etc/profile.d/20-reader.sh" <<'EOF'
echo "${TMOUT:-}" >/dev/null
FOO="$TMOUT"
EOF
cat > "$t5432/etc/profile.d/50-tmout.sh" <<'EOF'
TMOUT=600
readonly TMOUT
export TMOUT
EOF
rc=0
out=$(CIS_TMOUT_ROOT="$t5432" bash "$AUDIT_DIR/5.4.3.2.sh" 2>&1) || rc=$?
assert_rc 0 "$rc" "5.4.3.2 POSIX + reader file -> PASS"

# 3c. Bash-only typeset -xr -> FAIL
cat > "$t5432/etc/profile.d/50-tmout.sh" <<'EOF'
typeset -xr TMOUT=900
EOF
rc=0
out=$(CIS_TMOUT_ROOT="$t5432" bash "$AUDIT_DIR/5.4.3.2.sh" 2>&1) || rc=$?
assert_rc 1 "$rc" "5.4.3.2 typeset -xr in profile.d -> FAIL (not POSIX)"

# 3d. Two files: stricter 300 in 10-corp.sh + conflicting 0 in 90-bad.sh + reader in 20-reader.sh
make_tmout_env "$t5432"
cat > "$t5432/etc/profile.d/10-corp.sh" <<'EOF'
TMOUT=300
readonly TMOUT
export TMOUT
EOF
cat > "$t5432/etc/profile.d/20-reader.sh" <<'EOF'
if [ -n "${TMOUT:-}" ]; then
  IDLE_ECHO="$TMOUT"
fi
EOF
cat > "$t5432/etc/profile.d/90-bad.sh" <<'EOF'
TMOUT=0
EOF
reader_sig_before=$(file_sig "$t5432/etc/profile.d/20-reader.sh")

rc=0
out=$(CIS_TMOUT_ROOT="$t5432" bash "$AUDIT_DIR/5.4.3.2.sh" 2>&1) || rc=$?
assert_rc 1 "$rc" "5.4.3.2 conflicting TMOUT across files -> FAIL"

# Dry-run check
corp_sig=$(file_sig "$t5432/etc/profile.d/10-corp.sh")
bad_sig=$(file_sig "$t5432/etc/profile.d/90-bad.sh")
rc=0
out=$(CIS_TMOUT_ROOT="$t5432" CIS_BACKUP_DIR="$t5432/bak" CIS_RUN_ID="dry1" bash "$REM_DIR/5.4.3.2.sh" --dry-run 2>&1) || rc=$?
assert_rc 0 "$rc" "5.4.3.2 dry-run exits 0"
if [[ "$corp_sig" == "$(file_sig "$t5432/etc/profile.d/10-corp.sh")" && "$bad_sig" == "$(file_sig "$t5432/etc/profile.d/90-bad.sh")" && ! -d "$t5432/bak" ]]; then
    pass "5.4.3.2 dry-run preserves checksums and creates no backup"
else
    fail "5.4.3.2 dry-run modified files or backups"
fi

# Real remediation
rc=0
out=$(CIS_TMOUT_ROOT="$t5432" CIS_BACKUP_DIR="$t5432/bak" CIS_RUN_ID="run1" bash "$REM_DIR/5.4.3.2.sh" 2>&1) || rc=$?
assert_rc 0 "$rc" "5.4.3.2 remediation exits 0"
assert_contains "$out" "TMOUT=300" "5.4.3.2 preserves stricter valid TMOUT=300"
if [[ "$reader_sig_before" == "$(file_sig "$t5432/etc/profile.d/20-reader.sh")" ]]; then
    pass "5.4.3.2 remediation does not touch reader-only file"
else
    fail "5.4.3.2 remediation modified reader-only file"
fi

rc=0
out=$(CIS_TMOUT_ROOT="$t5432" bash "$AUDIT_DIR/5.4.3.2.sh" 2>&1) || rc=$?
assert_rc 0 "$rc" "5.4.3.2 re-audit PASS"

# Runtime test on BOTH dash (or sh) and bash
for sh_bin in dash bash; do
    if ! command -v "$sh_bin" >/dev/null 2>&1; then
        continue
    fi
    runtime_out=$("$sh_bin" -c '
        root="$1"
        for f in "$root"/etc/profile.d/*.sh; do
            . "$f"
        done
        echo "VAL=$TMOUT"
        env_val=$(sh -c '\''printf "%s" "$TMOUT"'\'')
        echo "EXP=$env_val"
        if (TMOUT=5) 2>/dev/null; then
            echo "RO=no"
        else
            echo "RO=yes"
        fi
    ' _ "$t5432" 2>&1) || true
    assert_contains "$runtime_out" "VAL=300" "5.4.3.2 runtime $sh_bin TMOUT=300"
    assert_contains "$runtime_out" "EXP=300" "5.4.3.2 runtime $sh_bin exported"
    assert_contains "$runtime_out" "RO=yes" "5.4.3.2 runtime $sh_bin readonly enforced"
done

# Idempotent second remediation run
tmout_sig=$(file_sig "$t5432/etc/profile.d/50-tmout.sh")
rc=0
out=$(CIS_TMOUT_ROOT="$t5432" CIS_BACKUP_DIR="$t5432/bak" CIS_RUN_ID="run2" bash "$REM_DIR/5.4.3.2.sh" 2>&1) || rc=$?
assert_rc 0 "$rc" "5.4.3.2 second remediation exits 0"
if [[ "$tmout_sig" == "$(file_sig "$t5432/etc/profile.d/50-tmout.sh")" && ! -d "$t5432/bak/run2" ]]; then
    pass "5.4.3.2 idempotent run creates no backup or changes"
else
    fail "5.4.3.2 idempotent run modified target"
fi

# 3e. Safety gate stops on conditional / chained / dynamic TMOUT
for bad_case in \
    'if [ -n "${SSH_TTY:-}" ]; then TMOUT=0; fi' \
    'export PATH=/usr/bin TMOUT=0' \
    'TMOUT=$CUSTOM_IDLE'
do
    make_tmout_env "$t5432"
    printf '%s\n' "$bad_case" > "$t5432/etc/profile.d/80-unsafe.sh"
    sig_u=$(file_sig "$t5432/etc/profile.d/80-unsafe.sh")
    rc=0
    out=$(CIS_TMOUT_ROOT="$t5432" CIS_BACKUP_DIR="$t5432/bak" bash "$REM_DIR/5.4.3.2.sh" 2>&1) || rc=$?
    assert_rc 2 "$rc" "5.4.3.2 safety gate stops on: $bad_case"
    if [[ "$sig_u" == "$(file_sig "$t5432/etc/profile.d/80-unsafe.sh")" && ! -e "$t5432/etc/profile.d/50-tmout.sh" ]]; then
        pass "5.4.3.2 safety gate leaves files untouched"
    else
        fail "5.4.3.2 safety gate unexpectedly modified files"
    fi
done

# 3f. Order & readonly before assignment
make_tmout_env "$t5432"
cat > "$t5432/etc/profile.d/50-tmout.sh" <<'EOF'
readonly TMOUT
TMOUT=900
export TMOUT
EOF
rc=0
out=$(CIS_TMOUT_ROOT="$t5432" bash "$AUDIT_DIR/5.4.3.2.sh" 2>&1) || rc=$?
assert_rc 1 "$rc" "5.4.3.2 readonly before assignment -> FAIL"

if [[ $EUID -ne 0 ]]; then
    chmod 000 "$t5432/etc/profile.d/50-tmout.sh"
    rc=0
    out=$(CIS_TMOUT_ROOT="$t5432" bash "$AUDIT_DIR/5.4.3.2.sh" 2>&1) || rc=$?
    assert_rc 2 "$rc" "5.4.3.2 unreadable profile.d script -> ERROR (rc=2)"
    chmod 644 "$t5432/etc/profile.d/50-tmout.sh"
fi

# ---------------------------------------------------------------------------
# 4. CIS 7.1.1, 7.1.2, 7.1.3 (/etc/passwd, /etc/passwd-, /etc/group)
# ---------------------------------------------------------------------------
echo "=== 4. CIS 7.1.1, 7.1.2, 7.1.3 ==="
t71="$TMP_ROOT/t71"
mkdir -p "$t71"
my_uid=$(id -u)
my_gid=$(id -g)

for spec in "7.1.1:passwd" "7.1.2:passwd-" "7.1.3:group"; do
    rule="${spec%%:*}"
    fname="${spec#*:}"
    fpath="$t71/$fname"
    bak71="$t71/bak_$rule"

    printf 'root:x:0:0:root:/root:/bin/bash\nSECRET_SENTINEL_%s\n' "$rule" > "$fpath"

    for ok_mode in 644 600 400; do
        chmod "$ok_mode" "$fpath"
        rc=0
        out=$(CIS_TARGET_FILE="$fpath" CIS_EXPECT_UID="$my_uid" CIS_EXPECT_GID="$my_gid" bash "$AUDIT_DIR/${rule}.sh" 2>&1) || rc=$?
        assert_rc 0 "$rc" "$rule mode $ok_mode -> PASS"
    done

    for bad_mode in 666 744 4644 2644 1644 2640; do
        chmod "$bad_mode" "$fpath"
        rc=0
        out=$(CIS_TARGET_FILE="$fpath" CIS_EXPECT_UID="$my_uid" CIS_EXPECT_GID="$my_gid" bash "$AUDIT_DIR/${rule}.sh" 2>&1) || rc=$?
        assert_rc 1 "$rc" "$rule mode $bad_mode -> FAIL"
    done

    # Wrong owner check
    chmod 644 "$fpath"
    rc=0
    out=$(CIS_TARGET_FILE="$fpath" CIS_EXPECT_UID="$((my_uid + 1))" CIS_EXPECT_GID="$my_gid" bash "$AUDIT_DIR/${rule}.sh" 2>&1) || rc=$?
    assert_rc 1 "$rc" "$rule wrong owner -> FAIL"

    # Dry-run on 4644 preserves mode & checksum
    chmod 4644 "$fpath"
    sig_before=$(file_sig "$fpath")
    rc=0
    out=$(CIS_TARGET_FILE="$fpath" CIS_EXPECT_UID="$my_uid" CIS_EXPECT_GID="$my_gid" CIS_BACKUP_DIR="$bak71" CIS_RUN_ID="dry1" bash "$REM_DIR/${rule}.sh" --dry-run 2>&1) || rc=$?
    assert_rc 0 "$rc" "$rule dry-run exits 0"
    assert_not_contains "$out" "SECRET_SENTINEL_${rule}" "$rule dry-run does not leak file content"
    if [[ "$sig_before" == "$(file_sig "$fpath")" && ! -d "$bak71" ]]; then
        pass "$rule dry-run preserves special bit 4644 and creates no backup"
    else
        fail "$rule dry-run altered state"
    fi

    # Remediate 2640 -> must become 640 (not widen to 644!)
    chmod 2640 "$fpath"
    rc=0
    out=$(CIS_TARGET_FILE="$fpath" CIS_EXPECT_UID="$my_uid" CIS_EXPECT_GID="$my_gid" CIS_BACKUP_DIR="$bak71" CIS_RUN_ID="r1" bash "$REM_DIR/${rule}.sh" 2>&1) || rc=$?
    assert_rc 0 "$rc" "$rule remediate 2640 exits 0"
    assert_not_contains "$out" "SECRET_SENTINEL_${rule}" "$rule remediation stdout does not leak file content"
    if [[ "$(stat -c '%a' "$fpath")" == "640" ]]; then
        pass "$rule 2640 tightened to 640 without widening"
    else
        fail "$rule expected mode 640, got $(stat -c '%a' "$fpath")"
    fi

    # Remediate 4644 -> 644 and backup keeps 4644
    chmod 4644 "$fpath"
    rc=0
    out=$(CIS_TARGET_FILE="$fpath" CIS_EXPECT_UID="$my_uid" CIS_EXPECT_GID="$my_gid" CIS_BACKUP_DIR="$bak71" CIS_RUN_ID="r2" bash "$REM_DIR/${rule}.sh" 2>&1) || rc=$?
    assert_rc 0 "$rc" "$rule remediate 4644 exits 0"
    if [[ "$(stat -c '%a' "$fpath")" == "644" ]]; then
        pass "$rule 4644 cleared SUID to 644"
    else
        fail "$rule expected 644, got $(stat -c '%a' "$fpath")"
    fi
    bak_file=$(find "$bak71/r2" -maxdepth 1 -type f ! -name 'metadata.log' | head -n1)
    if [[ -n "$bak_file" && "$(stat -c '%a' "$bak_file")" == "4644" && "$(stat -c '%a' "$bak71/r2")" == "700" ]]; then
        pass "$rule backup preserves original mode 4644 in 0700 dir"
    else
        fail "$rule backup metadata/mode mismatch"
    fi

    # Re-audit PASS + idempotent second run
    rc=0
    out=$(CIS_TARGET_FILE="$fpath" CIS_EXPECT_UID="$my_uid" CIS_EXPECT_GID="$my_gid" bash "$AUDIT_DIR/${rule}.sh" 2>&1) || rc=$?
    assert_rc 0 "$rc" "$rule re-audit PASS"

    rc=0
    out=$(CIS_TARGET_FILE="$fpath" CIS_EXPECT_UID="$my_uid" CIS_EXPECT_GID="$my_gid" CIS_BACKUP_DIR="$bak71" CIS_RUN_ID="r3" bash "$REM_DIR/${rule}.sh" 2>&1) || rc=$?
    assert_rc 0 "$rc" "$rule second remediation idempotent"
    if [[ ! -d "$bak71/r3" ]]; then
        pass "$rule idempotent run creates no unnecessary backup"
    else
        fail "$rule idempotent run created backup"
    fi
done

# Missing file behavior: 7.1.1 & 7.1.3 -> rc=2; 7.1.2 absent -> rc=0; 7.1.2 broken symlink -> rc=2
rm -f "$t71/passwd" "$t71/passwd-" "$t71/group"
rc=0
out=$(CIS_TARGET_FILE="$t71/passwd" bash "$AUDIT_DIR/7.1.1.sh" 2>&1) || rc=$?
assert_rc 2 "$rc" "7.1.1 missing file -> ERROR (rc=2)"

rc=0
out=$(CIS_TARGET_FILE="$t71/group" bash "$AUDIT_DIR/7.1.3.sh" 2>&1) || rc=$?
assert_rc 2 "$rc" "7.1.3 missing file -> ERROR (rc=2)"

rc=0
out=$(CIS_TARGET_FILE="$t71/passwd-" bash "$AUDIT_DIR/7.1.2.sh" 2>&1) || rc=$?
assert_rc 0 "$rc" "7.1.2 absent /etc/passwd- -> PASS (rc=0)"

rc=0
out=$(CIS_TARGET_FILE="$t71/passwd-" bash "$REM_DIR/7.1.2.sh" 2>&1) || rc=$?
assert_rc 0 "$rc" "7.1.2 remediation on absent file -> rc=0"
if [[ ! -e "$t71/passwd-" ]]; then
    pass "7.1.2 remediation does not create absent file"
else
    fail "7.1.2 remediation unexpectedly created file"
fi

ln -s "$t71/nonexistent_target" "$t71/broken_passwd-"
rc=0
out=$(CIS_TARGET_FILE="$t71/broken_passwd-" bash "$AUDIT_DIR/7.1.2.sh" 2>&1) || rc=$?
assert_rc 2 "$rc" "7.1.2 broken symlink -> ERROR (rc=2)"

if [[ $EUID -ne 0 ]]; then
    noaccess_dir="$t71/locked"
    mkdir -p "$noaccess_dir"
    touch "$noaccess_dir/passwd-"
    chmod 000 "$noaccess_dir"
    rc=0
    out=$(CIS_TARGET_FILE="$noaccess_dir/passwd-" bash "$AUDIT_DIR/7.1.2.sh" 2>&1) || rc=$?
    assert_rc 2 "$rc" "7.1.2 EACCES on parent dir -> ERROR (rc=2)"
    chmod 700 "$noaccess_dir"
fi

# ---------------------------------------------------------------------------
# 5. Phase 07 read-only collectors (1.1.1.11 and 7.1.13)
# ---------------------------------------------------------------------------
echo "=== 5. Phase 07 read-only collectors ==="

# 5a. 1.1.1.11
t111="$TMP_ROOT/t111"
mkdir -p "$t111/fs/ext4" "$t111/fs/xfs" "$t111/fs/nfs" "$t111/fs/cramfs"
touch "$t111/fs/ext4/ext4.ko.zst" "$t111/fs/xfs/xfs.ko.zst" "$t111/fs/nfs/nfs.ko.zst" "$t111/fs/cramfs/cramfs.ko.zst"

cat > "$t111/mounted" <<'EOF'
ext4
EOF
cat > "$t111/lsmod" <<'EOF'
Module                  Size  Used by
ext4                  900000  1
nfs                   400000  0
EOF
cat > "$t111/modprobe.cfg" <<'EOF'
install xfs /bin/false
blacklist xfs
EOF

rc=0
out=$(
    FS_MOD_DIR="$t111/fs" \
    CIS_MOUNTED_FS_FILE="$t111/mounted" \
    CIS_LSMOD_FILE="$t111/lsmod" \
    CIS_MODPROBE_CFG_FILE="$t111/modprobe.cfg" \
    bash "$AUDIT_DIR/1.1.1.11.sh" 2>&1
) || rc=$?
assert_rc 0 "$rc" "1.1.1.11 collector exits 0"
assert_contains "$out" "Mode: read-only" "1.1.1.11 marks read-only mode"
assert_contains "$out" "Kept (1): ext4(loaded)" "1.1.1.11 classifies ext4 as Kept"
assert_contains "$out" "Disabled (1): xfs" "1.1.1.11 classifies xfs as Disabled"
assert_contains "$out" "Dedicated (1): cramfs:loadable" "1.1.1.11 classifies cramfs as Dedicated"
assert_contains "$out" "LoadableUnused (1): nfs(loaded)" "1.1.1.11 classifies nfs as LoadableUnused"
assert_contains "$out" "[MANUAL] AssessmentCandidate=REVIEW_REQUIRED" "1.1.1.11 emits REVIEW_REQUIRED"

t111u="$TMP_ROOT/t111-unloaded"
mkdir -p "$t111u/fs/9p" "$t111u/fs/fat"
touch "$t111u/fs/9p/9p.ko.zst" "$t111u/fs/fat/vfat.ko.zst"
printf 'Module                  Size  Used by\n' > "$t111u/lsmod"
: > "$t111u/mounted"
: > "$t111u/modprobe.cfg"
rc=0
out=$(
    FS_MOD_DIR="$t111u/fs" \
    CIS_MOUNTED_FS_FILE="$t111u/mounted" \
    CIS_LSMOD_FILE="$t111u/lsmod" \
    CIS_MODPROBE_CFG_FILE="$t111u/modprobe.cfg" \
    bash "$AUDIT_DIR/1.1.1.11.sh" 2>&1
) || rc=$?
assert_rc 0 "$rc" "1.1.1.11 exits 0 when kept and unused modules are not loaded"
assert_contains "$out" "Kept (1): vfat" "1.1.1.11 lists unloaded safe module as Kept"
assert_contains "$out" "LoadableUnused (1): 9p" "1.1.1.11 lists unloaded open module without loaded marker"

rc=0
out=$(FS_MOD_DIR="$t111/nonexistent_fs" bash "$AUDIT_DIR/1.1.1.11.sh" 2>&1) || rc=$?
assert_rc 0 "$rc" "1.1.1.11 missing FS_MOD_DIR exits 0"
assert_contains "$out" "[MANUAL/N/A]" "1.1.1.11 missing FS_MOD_DIR reports N/A"

# 5a2. 1.1.1.11 remediation: disables only unused, unloaded modules
r111="$TMP_ROOT/r111"
mkdir -p "$r111/root" "$r111/fs/9p" "$r111/fs/btrfs" "$r111/fs/nfs" "$r111/fs/ext4" "$r111/fs/cramfs"
touch "$r111/fs/9p/9p.ko.zst" "$r111/fs/btrfs/btrfs.ko.zst" "$r111/fs/nfs/nfs.ko.zst" "$r111/fs/ext4/ext4.ko.zst" "$r111/fs/cramfs/cramfs.ko.zst"
printf 'ext4\n' > "$r111/mounted"
printf 'Module                  Size  Used by\next4                  900000  1\n' > "$r111/lsmod"
r111_env=(
    CIS_TEST_ROOT="$r111/root"
    FS_MOD_DIR="$r111/fs"
    CIS_MOUNTED_FS_FILE="$r111/mounted"
    CIS_LSMOD_FILE="$r111/lsmod"
    CIS_MODPROBE_CFG_FILE="$r111/root/etc/modprobe.d/60-cis-unused-fs.conf"
    CIS_1_1_1_11_COLLECTOR="$AUDIT_DIR/1.1.1.11.sh"
)
rc=0
out=$(env "${r111_env[@]}" DRY_RUN=1 bash "$REM_DIR/1.1.1.11.sh" 2>&1) || rc=$?
assert_rc 0 "$rc" "1.1.1.11 remediation dry-run exits 0"
assert_contains "$out" "would disable 3 module(s)" "1.1.1.11 dry-run plans 3 modules"
[[ ! -e "$r111/root/etc/modprobe.d/60-cis-unused-fs.conf" ]] && pass "1.1.1.11 dry-run writes nothing" || fail "1.1.1.11 dry-run wrote config"

rc=0
out=$(env "${r111_env[@]}" bash "$REM_DIR/1.1.1.11.sh" 2>&1) || rc=$?
assert_rc 0 "$rc" "1.1.1.11 remediation exits 0"
assert_contains "$out" "0 unused filesystem modules remain loadable" "1.1.1.11 remediation verifies via collector"
conf111="$(cat "$r111/root/etc/modprobe.d/60-cis-unused-fs.conf")"
assert_contains "$conf111" "install btrfs /bin/false" "1.1.1.11 writes install line"
assert_contains "$conf111" "blacklist 9p" "1.1.1.11 writes blacklist line"
assert_not_contains "$conf111" "ext4" "1.1.1.11 never disables in-use ext4"
assert_not_contains "$conf111" "cramfs" "1.1.1.11 leaves dedicated cramfs to its own rule"
ls "$r111/root/var/backups"/cis-1.1.1.11.*/.absent >/dev/null 2>&1 && pass "1.1.1.11 backup records absent config" || fail "1.1.1.11 backup missing"

rc=0
out=$(env "${r111_env[@]}" bash "$REM_DIR/1.1.1.11.sh" 2>&1) || rc=$?
assert_rc 0 "$rc" "1.1.1.11 second run exits 0"
assert_contains "$out" "already compliant" "1.1.1.11 second run changes nothing"

printf 'Module                  Size  Used by\next4                  900000  1\nzz_newfs                 1000  0\n' > "$r111/lsmod"
mkdir -p "$r111/fs/zz_newfs"; touch "$r111/fs/zz_newfs/zz_newfs.ko.zst"
rc=0
out=$(env "${r111_env[@]}" bash "$REM_DIR/1.1.1.11.sh" 2>&1) || rc=$?
assert_rc 1 "$rc" "1.1.1.11 loaded unused module needs manual unload"
assert_contains "$out" "zz_newfs(loaded)" "1.1.1.11 names the loaded module"

# 5a3. 6.1.1.1.5 remediation: journald rotation drop-in, last-wins verification
r6115="$TMP_ROOT/r6115"
mkdir -p "$r6115/etc/systemd"
printf '[Journal]\n#SystemMaxUse=\nForwardToSyslog=yes\n' > "$r6115/etc/systemd/journald.conf"
J6115="$REPO_ROOT/roles/member4/files/remediation/6.1.1.1.5.sh"
rc=0
out=$(CIS_TEST_ROOT="$r6115" DRY_RUN=1 bash "$J6115" 2>&1) || rc=$?
assert_rc 0 "$rc" "6.1.1.1.5 dry-run exits 0"
assert_contains "$out" "SystemMaxUse=unset" "6.1.1.1.5 dry-run reports unset limits"
[[ ! -e "$r6115/etc/systemd/journald.conf.d/60-cis-rotation.conf" ]] && pass "6.1.1.1.5 dry-run writes nothing" || fail "6.1.1.1.5 dry-run wrote config"

rc=0
out=$(CIS_TEST_ROOT="$r6115" bash "$J6115" 2>&1) || rc=$?
assert_rc 0 "$rc" "6.1.1.1.5 remediation exits 0"
conf6115="$(cat "$r6115/etc/systemd/journald.conf.d/60-cis-rotation.conf")"
assert_contains "$conf6115" "SystemMaxUse=1G" "6.1.1.1.5 sets SystemMaxUse"
assert_contains "$conf6115" "MaxFileSec=1month" "6.1.1.1.5 sets MaxFileSec"

rc=0
out=$(CIS_TEST_ROOT="$r6115" bash "$J6115" 2>&1) || rc=$?
assert_contains "$out" "already compliant" "6.1.1.1.5 second run changes nothing"

printf '[Journal]\nSystemMaxUse=5G\n' > "$r6115/etc/systemd/journald.conf.d/90-override.conf"
rm -f "$r6115/etc/systemd/journald.conf.d/60-cis-rotation.conf"
rc=0
out=$(CIS_TEST_ROOT="$r6115" bash "$J6115" 2>&1) || rc=$?
assert_rc 2 "$rc" "6.1.1.1.5 fails when a later drop-in overrides the limit"
assert_contains "$out" "SystemMaxUse=5G" "6.1.1.1.5 names the overriding value"
[[ ! -e "$r6115/etc/systemd/journald.conf.d/60-cis-rotation.conf" ]] && pass "6.1.1.1.5 restores the absent drop-in" || fail "6.1.1.1.5 left drop-in after failed verification"

# 5b. 7.1.13
t7113="$TMP_ROOT/t7113"
mkdir -p "$t7113/scan/bin"
touch "$t7113/scan/bin/pkg_ok" "$t7113/scan/bin/pkg_mod" "$t7113/scan/bin/unowned_bin"
chmod 4755 "$t7113/scan/bin/pkg_ok"
chmod 2755 "$t7113/scan/bin/pkg_mod"
chmod 6755 "$t7113/scan/bin/unowned_bin"

cat > "$t7113/mock_dpkg.sh" <<'EOF'
#!/usr/bin/env bash
cmd="$1"; shift
if [[ "$cmd" == "-S" ]]; then
    case "$1" in
        */pkg_ok)  echo "goodpkg: $1"; exit 0 ;;
        */pkg_mod) echo "modpkg: $1"; exit 0 ;;
        *)         exit 1 ;;
    esac
elif [[ "$cmd" == "--verify" ]]; then
    if [[ "$1" == "modpkg" ]]; then
        echo "??5??????   ${MOCK_MOD_PATH}"
    fi
    exit 0
fi
exit 1
EOF
chmod +x "$t7113/mock_dpkg.sh"

rc=0
out=$(
    cd "$t7113" && \
    MOCK_MOD_PATH="$t7113/scan/bin/pkg_mod" \
    CIS_SCAN_PATHS="$t7113/scan" \
    CIS_DPKG_CMD="$t7113/mock_dpkg.sh" \
    bash "$AUDIT_DIR/7.1.13.sh" 2>&1
) || rc=$?
assert_rc 0 "$rc" "7.1.13 collector exits 0"
assert_contains "$out" "Summary: Total=3, PKG=1, MODIFIED=1, UNOWNED=1" "7.1.13 counts PKG/MODIFIED/UNOWNED accurately"
assert_contains "$out" "path,mode,owner,group,type,package,status" "7.1.13 emits CSV header to stdout"
assert_contains "$out" ',SUID,"goodpkg",PKG' "7.1.13 marks pkg_ok as PKG"
assert_contains "$out" ',SGID,"modpkg",MODIFIED' "7.1.13 marks pkg_mod as MODIFIED"
assert_contains "$out" ',SUID/SGID,"-",UNOWNED' "7.1.13 marks unowned_bin as UNOWNED"
if [[ "$(stat -c '%a' "$t7113/scan/bin/unowned_bin")" == "6755" && ! -d "$t7113/evidence" ]]; then
    pass "7.1.13 is strictly read-only (bits unchanged, no evidence dir written)"
else
    fail "7.1.13 modified files or wrote directory"
fi

echo
echo "=== Summary: PASS=$PASS_CNT FAIL=$FAIL_CNT ==="
(( FAIL_CNT == 0 ))
