# shellcheck shell=bash
# Xuat ket qua ra CSV. Duoc source sau common/lib.sh.

# Dat chuoi trong ngoac kep, nhan doi ngoac kep ben trong (chuan CSV, Excel mo dung).
csvq() { local s=${1//\"/\"\"}; printf '"%s"' "$s"; }

# Ghi ket qua luat: id,level,type,status,detail. level va type lay tu controls.csv.
export_csv() {
    local out=$1 i id lt
    install -d -m 700 "$(dirname "$out")"
    (
        umask 077
        echo "id,level,type,status,detail"
        for i in "${!RES_ID[@]}"; do
            id=${RES_ID[$i]}
            lt=$(awk -F, -v id="$id" 'NR > 1 && $1 == id {print $2 "," $3}' "$CONTROLS")
            echo "$id,${lt:-,},${RES_STATUS[$i]},$(csvq "${RES_DETAIL[$i]}")"
        done
    ) > "$out"
    echo "CSV: $out"
}

# Ghi ket qua kiem tra cua verify.sh: check,status,detail.
export_checks() {
    local out=$1 i
    install -d -m 700 "$(dirname "$out")"
    (
        umask 077
        echo "check,status,detail"
        for i in "${!RES_ID[@]}"; do
            echo "$(csvq "${RES_ID[$i]}"),${RES_STATUS[$i]},$(csvq "${RES_DETAIL[$i]}")"
        done
    ) > "$out"
    echo "CSV: $out"
}

# Ghep hai file ket qua theo id: id,before,after. 4 cot dau khong co dau phay nen cat theo dau phay la du.
compare_csv() {
    local before=$1 after=$2 out=$3
    (
        umask 077
        awk -F, '
            FNR == 1 {next}
            NR == FNR {b[$1] = $4; next}
            {print $1 "," ($1 in b ? b[$1] : "-") "," $4; seen[$1] = 1}
            END {for (id in b) if (!(id in seen)) print id "," b[id] ",-"}
        ' "$before" "$after" | { echo "id,before,after"; cat; }
    ) > "$out"
    echo "CSV: $out"
}

# File CSV moi nhat co tien to PREFIX trong reports/ (vd latest_csv audit).
latest_csv() {
    # Chi lay ban chay du 28 muc (<kind>-YYYYMMDD-HHMMSS.csv), bo ban chay rieng 1 muc.
    ls -1t "$REPORTS/$1"-*.csv 2>/dev/null | grep -E "/$1-[0-9]{8}-[0-9]{6}\.csv$" | head -n1
}
