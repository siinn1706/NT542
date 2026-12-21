# shellcheck shell=bash
# CIS 6.1.1.1.4 (L1, Manual) - Ensure journald log file access is configured
# File nay chua ham cham (audit) cua muc 6.1.1.1.4; playbooks/cis.sh nap tat ca file trong thu muc.

# Dong tmpfiles trong /etc/tmpfiles.d dat quyen rong cho journal:
# file (f/F/w, z/Z tren *.journal) rong hon 0640, thu muc (d/D/v/q/Q, z/Z con lai) co g+w hoac o+w.
# Bo qua mode dang ~ hoac -.
journal_tmpfiles_bad() {
    awk '
        function has(m, b) { return int(m / b) % 2 }
        $2 !~ /^\/(var|run)\/log\/journal/ || $3 !~ /^[0-7]+$/ {next}
        {
            m = 0; for (i = 1; i <= length($3); i++) m = m * 8 + substr($3, i, 1)
            t = substr($1, 1, 1)
            # z/Z sua quyen duong dan co san: tro toi file *.journal thi xet nhu file.
            if (t ~ /[zZ]/) t = ($2 ~ /\.journal[~*]*$/) ? "f" : "d"
            if (t ~ /[fFw]/) bad = has(m, 16) || has(m, 8) || has(m, 4) || has(m, 2) || has(m, 1)
            else if (t ~ /[dDvqQ]/) bad = has(m, 16) || has(m, 2)
            else bad = 0
            if (bad) print FILENAME ":" FNR ": " $0
        }' "${TMPFILES_DIR:-/etc/tmpfiles.d}"/*.conf 2>/dev/null
}

# 6.1.1.1.4 (Manual): theo CIS file journal phai 0640 hoac chat hon (xet ca cau hinh tmpfiles).
# PASS khi: file trong /var/log/journal va /run/log/journal khong co g+wx, o+rwx;
# thu muc khong co g+w, o+w; chu root, nhom systemd-journal; /etc/tmpfiles.d khong noi rong quyen.
audit_6_1_1_1_4() {
    local ev d files dirs owner tmp
    ev=$(evfile 6.1.1.1.4)
    d=$(ls -d /var/log/journal /run/log/journal 2>/dev/null)
    [[ -n $d ]] || { DETAIL="khong co thu muc journal"; return 2; }
    # shellcheck disable=SC2086
    {
        find $d -exec stat -c '%a %U %G %n' {} +
        command -v getfacl >/dev/null && getfacl -R -p $d 2>/dev/null
        echo "# /etc/tmpfiles.d"; grep -Hs journal /etc/tmpfiles.d/*.conf
    } > "$ev"
    # shellcheck disable=SC2086
    files=$(find $d -type f -perm /g+wx,o+rwx | head -n3 | paste -sd' ')
    # shellcheck disable=SC2086
    dirs=$(find $d -type d -perm /g+w,o+w | head -n3 | paste -sd' ')
    # shellcheck disable=SC2086
    owner=$(find $d \( ! -user root -o ! -group systemd-journal \) | head -n3 | paste -sd' ')
    tmp=$(journal_tmpfiles_bad | head -n2 | paste -sd' ')
    [[ -z $files ]] || { DETAIL="file quyen rong: $files"; return 1; }
    [[ -z $dirs ]] || { DETAIL="thu muc ghi duoc boi g/o: $dirs"; return 1; }
    [[ -z $owner ]] || { DETAIL="sai chu/nhom: $owner"; return 1; }
    [[ -z $tmp ]] || { DETAIL="tmpfiles noi quyen: $tmp"; return 1; }
    DETAIL="file <= 0640, root:systemd-journal"; return 0
}
