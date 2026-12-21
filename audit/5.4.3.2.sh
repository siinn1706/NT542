# shellcheck shell=bash
# CIS 5.4.3.2 (L1, Automated) - Ensure default user shell timeout is configured
# File nay chua ham cham (audit) cua muc 5.4.3.2; playbooks/cis.sh nap tat ca file trong thu muc.

# 5.4.3.2: theo script CIS, xet moi file trong /etc/*bashrc, /etc/profile, /etc/profile.d/*.sh
# co nhac TMOUT: file do phai dat TMOUT=n voi 0 < n <= TMOUT_VALUE, co readonly va export.
# FAIL neu file nao dat sai gia tri, nhac TMOUT ma khong dat gia tri (vd unset), hoac khong file nao dat.
audit_5_4_3_2() {
    local f vals v ok="" bad=""
    while IFS= read -r f; do
        vals=$(grep -Po '^([^#\n\r]+)?\bTMOUT=\d+\b' "$f" | awk -F= '{print $NF}')
        [[ -n $vals ]] || { bad+="$f nhac TMOUT khong dat gia tri; "; continue; }
        for v in $vals; do
            (( v > 0 && v <= TMOUT_VALUE )) || bad+="$f TMOUT=$v; "
        done
        grep -Pq '^\h*(typeset\h-xr\hTMOUT=\d+|([^#\n\r]+)?\breadonly\h+TMOUT\b)' "$f" ||
            bad+="$f thieu readonly; "
        grep -Pq '^\h*(typeset\h-xr\hTMOUT=\d+|([^#\n\r]+)?\bexport\b([^#\n\r]+\b)?TMOUT\b)' "$f" ||
            bad+="$f thieu export; "
        ok+="$f "
    done < <(grep -Pls '^([^#\n\r]+)?\bTMOUT\b' /etc/*bashrc /etc/profile /etc/profile.d/*.sh)
    [[ -n $bad ]] && { DETAIL="${bad%; }"; return 1; }
    [[ -n $ok ]] || { DETAIL="TMOUT chua cau hinh"; return 1; }
    DETAIL="TMOUT dung o: ${ok% }"; return 0
}
