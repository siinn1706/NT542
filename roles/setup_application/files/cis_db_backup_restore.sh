#!/usr/bin/env bash
# =============================================================================
# cis_db_backup_restore.sh - Backup va khoi phuc CSDL MariaDB cua WordPress demo
# 2 che do:
#   backup-verify (mac dinh): mariadb-dump -> file .sql (0600) + checksum sha256 ->
#       RESTORE THU vao 1 database tam (scratch) -> so so bang va so dong marker voi
#       DB that -> giong nhau moi in RESTORE_VERIFY=PASS -> xoa DB tam.
#       (Backup chua restore thu thi chua chac dung duoc.)
#   restore: khoi phuc tu file backup; bat buoc --approve-restore, kiem tra sha256,
#       va TU TAO snapshot moi truoc khi ghi de DB hien tai.
# Mat khau root DB doc tu /run/secrets trong container (khong qua tham so dong lenh,
# khong hien trong ps). Cai len Victim bang demo_stack.yml.
# =============================================================================
set -euo pipefail
export LC_ALL=C

# Gia tri mac dinh cac tham so
MODE="backup-verify"
CONTAINER="cis-mariadb"
DATABASE="cis_demo_wp"
BACKUP_DIR="/var/backups/cis-demo"
MARKER_TABLE="cis_demo_state"
BACKUP_FILE=""
APPROVE_RESTORE="false"
SCRATCH_DB=""

# usage: huong dan su dung
usage() {
    cat <<'EOF'
Usage: cis_db_backup_restore.sh [OPTIONS]
  --mode backup-verify|restore   Operation mode (default: backup-verify)
  --container <name>             MariaDB container name (default: cis-mariadb)
  --database <name>              Target database name (default: cis_demo_wp)
  --backup-dir <dir>             Backup directory (default: /var/backups/cis-demo)
  --marker-table <name>          Marker table to verify row count (default: cis_demo_state)
  --backup-file <path>           SQL dump file path (required for restore mode)
  --approve-restore              Explicit confirmation required for restore mode
  --help                         Show this help message
EOF
}

# fail: in loi va thoat ma khac 0
fail() {
    echo "[ERROR] $*" >&2
    exit 1
}

# Doc tham so dong lenh (--mode, --container, --database, --backup-dir, --backup-file, --approve-restore...)
while [[ "$#" -gt 0 ]]; do
    case "$1" in
        --mode)
            [[ "$#" -ge 2 ]] || fail "Missing value for --mode"
            MODE="$2"
            shift 2
            ;;
        --container)
            [[ "$#" -ge 2 ]] || fail "Missing value for --container"
            CONTAINER="$2"
            shift 2
            ;;
        --database)
            [[ "$#" -ge 2 ]] || fail "Missing value for --database"
            DATABASE="$2"
            shift 2
            ;;
        --backup-dir)
            [[ "$#" -ge 2 ]] || fail "Missing value for --backup-dir"
            BACKUP_DIR="$2"
            shift 2
            ;;
        --marker-table)
            [[ "$#" -ge 2 ]] || fail "Missing value for --marker-table"
            MARKER_TABLE="$2"
            shift 2
            ;;
        --backup-file)
            [[ "$#" -ge 2 ]] || fail "Missing value for --backup-file"
            BACKUP_FILE="$2"
            shift 2
            ;;
        --approve-restore)
            APPROVE_RESTORE="true"
            shift
            ;;
        --help)
            usage
            exit 0
            ;;
        *)
            fail "Unknown argument: $1"
            ;;
    esac
done

[[ "$EUID" -eq 0 ]] || fail "Root privileges required"

# Kiem tra dau vao: che do hop le, ten container/DB/bang chi gom ky tu an toan
# (chong chen SQL/lenh), thu muc backup la duong dan tuyet doi
case "$MODE" in
    backup-verify|restore) ;;
    *) fail "Invalid mode: $MODE" ;;
esac

[[ "$CONTAINER" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]] || fail "Invalid container name"
[[ "$DATABASE" =~ ^[a-zA-Z0-9_]+$ ]] || fail "Invalid database name"
[[ "$MARKER_TABLE" =~ ^[a-zA-Z0-9_]+$ ]] || fail "Invalid marker table name"
[[ -n "$BACKUP_DIR" && "$BACKUP_DIR" == /* ]] || fail "Backup directory must be an absolute path"

# Can docker CLI, sha256sum va container DB dang chay
command -v docker >/dev/null 2>&1 || fail "docker CLI not found"
command -v sha256sum >/dev/null 2>&1 || fail "sha256sum not found"

RUNNING_STATE="$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null || true)"
[[ "$RUNNING_STATE" == "true" ]] || fail "Container $CONTAINER is not running"

# Thu muc backup khong duoc la symlink; quyen 0700
if [[ -L "$BACKUP_DIR" ]]; then
    fail "Backup directory must not be a symlink: $BACKUP_DIR"
fi
mkdir -p "$BACKUP_DIR"
chmod 0700 "$BACKUP_DIR"

# Cac ham chay lenh SQL trong container: mat khau dua qua bien MYSQL_PWD doc tu file
# secret, SQL truyen nhu tham so vi tri ($1, $2) cua sh -c
exec_mariadb_query() {
    local target_db="$1"
    local sql="$2"
    docker exec -i "$CONTAINER" sh -eu -c '
        MYSQL_PWD="$(tr -d "\r\n" < /run/secrets/db_root_password)"
        export MYSQL_PWD
        exec mariadb -u root -Nse "$1" "$2"
    ' sh "$sql" "$target_db"
}

exec_mariadb_admin() {
    local sql="$1"
    docker exec -i "$CONTAINER" sh -eu -c '
        MYSQL_PWD="$(tr -d "\r\n" < /run/secrets/db_root_password)"
        export MYSQL_PWD
        exec mariadb -u root -Nse "$1"
    ' sh "$sql"
}

exec_mariadb_import() {
    local target_db="$1"
    local sql_file="$2"
    docker exec -i "$CONTAINER" sh -eu -c '
        MYSQL_PWD="$(tr -d "\r\n" < /run/secrets/db_root_password)"
        export MYSQL_PWD
        exec mariadb -u root "$1"
    ' sh "$target_db" < "$sql_file"
}

# cleanup_scratch: xoa database tam dung de restore thu
cleanup_scratch() {
    if [[ -n "$SCRATCH_DB" ]]; then
        exec_mariadb_admin "DROP DATABASE IF EXISTS \`${SCRATCH_DB}\`;" >/dev/null 2>&1 || true
    fi
}

# get_table_count: dem so bang trong 1 database
get_table_count() {
    local db_name="$1"
    exec_mariadb_admin "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = '${db_name}';"
}

# get_marker_rows: dem so dong trong bang marker cis_demo_state (0 neu chua co bang)
get_marker_rows() {
    local db_name="$1"
    local exists
    exists="$(exec_mariadb_admin "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = '${db_name}' AND table_name = '${MARKER_TABLE}';")"
    if [[ "$exists" == "1" ]]; then
        exec_mariadb_query "$db_name" "SELECT COUNT(*) FROM \`${MARKER_TABLE}\`;"
    else
        echo "0"
    fi
}

# run_backup_verify: backup + restore thu + doi chieu (mo ta o dau file).
# --single-transaction: dump nhat quan khong khoa bang; kiem tra dong '-- Dump completed'
# de chac file khong bi cat giua chung.
run_backup_verify() {
    local ts out_file out_sha live_tables live_markers restored_tables restored_markers
    ts="$(date -u +%Y%m%dT%H%M%SZ)"
    out_file="${BACKUP_DIR}/${DATABASE}-${ts}-$$.sql"
    [[ ! -e "$out_file" && ! -L "$out_file" ]] || fail "Backup target already exists: $out_file"

    umask 077
    docker exec "$CONTAINER" sh -eu -c '
        MYSQL_PWD="$(tr -d "\r\n" < /run/secrets/db_root_password)"
        export MYSQL_PWD
        exec mariadb-dump \
            --single-transaction \
            --routines \
            --triggers \
            --events \
            --no-create-db \
            -u root \
            "$1"
    ' sh "$DATABASE" > "$out_file"

    [[ -s "$out_file" ]] || fail "Backup file is empty: $out_file"
    if ! tail -n 5 "$out_file" | grep -q '^-- Dump completed'; then
        fail "Backup file missing completion footer: $out_file"
    fi

    chmod 0600 "$out_file"
    sha256sum "$out_file" > "${out_file}.sha256"
    chmod 0600 "${out_file}.sha256"
    out_sha="$(awk '{print $1}' "${out_file}.sha256")"

    live_tables="$(get_table_count "$DATABASE")"
    live_markers="$(get_marker_rows "$DATABASE")"

    SCRATCH_DB="cis_restore_check_${ts}_$$"
    [[ "$SCRATCH_DB" =~ ^[a-zA-Z0-9_]+$ ]] || fail "Invalid scratch database name"
    trap cleanup_scratch EXIT

    exec_mariadb_admin "CREATE DATABASE \`${SCRATCH_DB}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
    exec_mariadb_import "$SCRATCH_DB" "$out_file"

    restored_tables="$(get_table_count "$SCRATCH_DB")"
    restored_markers="$(get_marker_rows "$SCRATCH_DB")"

    [[ "$restored_tables" == "$live_tables" ]] || fail "Scratch restore table mismatch: live=$live_tables restored=$restored_tables"
    [[ "$restored_markers" == "$live_markers" ]] || fail "Scratch restore marker mismatch: live=$live_markers restored=$restored_markers"

    cleanup_scratch
    SCRATCH_DB=""
    trap - EXIT

    echo "BACKUP_FILE=$out_file"
    echo "SHA256=$out_sha"
    echo "LIVE_TABLES=$live_tables"
    echo "RESTORED_TABLES=$restored_tables"
    echo "MARKER_ROWS=$restored_markers"
    echo "RESTORE_VERIFY=PASS"
}

# run_restore: khoi phuc co kiem soat (phe duyet, sha256, snapshot truoc khi ghi de)
run_restore() {
    local restored_tables
    [[ "$APPROVE_RESTORE" == "true" ]] || fail "Restore mode requires --approve-restore"
    [[ -n "$BACKUP_FILE" ]] || fail "Restore mode requires --backup-file <path>"
    [[ ! -L "$BACKUP_FILE" ]] || fail "Backup file must not be a symlink: $BACKUP_FILE"
    [[ -f "$BACKUP_FILE" && -r "$BACKUP_FILE" && -s "$BACKUP_FILE" ]] || fail "Invalid or unreadable backup file: $BACKUP_FILE"

    if [[ -f "${BACKUP_FILE}.sha256" && ! -L "${BACKUP_FILE}.sha256" ]]; then
        sha256sum -c "${BACKUP_FILE}.sha256" >/dev/null || fail "SHA256 verification failed for $BACKUP_FILE"
    fi

    echo "[INFO] Creating pre-restore snapshot before modifying $DATABASE"
    run_backup_verify

    exec_mariadb_admin "CREATE DATABASE IF NOT EXISTS \`${DATABASE}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
    exec_mariadb_import "$DATABASE" "$BACKUP_FILE"

    restored_tables="$(get_table_count "$DATABASE")"
    echo "RESTORE_TARGET=$DATABASE"
    echo "RESTORED_FROM=$BACKUP_FILE"
    echo "TARGET_TABLES=$restored_tables"
    echo "RESTORE_STATUS=PASS"
}

# Diem vao: chon che do
if [[ "$MODE" == "backup-verify" ]]; then
    run_backup_verify
else
    run_restore
fi
