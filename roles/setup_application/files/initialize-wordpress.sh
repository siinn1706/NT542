#!/usr/bin/env bash
# =============================================================================
# initialize-wordpress.sh - Cai dat WordPress lan dau (chi khi la site MOI)
# Tham so: <container wp> <container db> <database> <thu muc config> <thu muc backup> <port>
# Cac buoc:
#   1. Goi trang chu: chi tiep tuc neu bi chuyen huong sang wp-admin/install.php
#      (site chua cai). Site da cai -> thoat 0, khong dung den du lieu.
#   2. Backup + restore thu DB truoc (phai ra RESTORE_VERIFY=PASS)
#   3. Sinh mat khau admin ngau nhien vao file 0600 (set -C: khong ghi de file cu)
#   4. Chay wp_install() bang PHP trong container; mat khau dua qua stdin (khong lo
#      tren dong lenh), chan gui mail va HTTP ra ngoai
#   5. Kiem tra trang chu co chu 'NT542'
# =============================================================================
set -euo pipefail
# umask 077: file tao ra chi chu so huu doc/ghi
umask 077
wp=$1
db=$2
database=$3
config=$4
backups=$5
port=$6
url="http://127.0.0.1:$port"
password="$config/wp-admin-password"
# Buoc 1: kiem tra WordPress co dang o trang cai dat khong
location=$(curl -sS -o /dev/null -w '%{redirect_url}' "$url/")
case "$location" in
    "$url/wp-admin/install.php"*) ;;
    *) echo "No fresh WordPress installer detected"; exit 0 ;;
esac
# Buoc 2: backup + restore thu, bat buoc PASS (grep -Fx loi -> set -e dung script)
"$config/bin/db-backup-restore.sh" --mode backup-verify --container "$db" \
    --database "$database" --backup-dir "$backups" | grep -Fx 'RESTORE_VERIFY=PASS'
# Buoc 3: tao mat khau admin neu chua co, roi kiem tra file khong rong, chu root, quyen 600
if [[ ! -e $password ]]; then
    (set -C; openssl rand -hex 24 > "$password")
fi
[[ -s $password && $(stat -c '%u:%a' "$password") == 0:600 ]]
# Buoc 4: chay PHP voi user www-data trong container de cai site
docker exec -i -u www-data "$wp" php -r '
  define("WP_INSTALLING", true);
  define("WP_HTTP_BLOCK_EXTERNAL", true);
  $_SERVER["HTTP_HOST"] = "127.0.0.1:" . $argv[1];
  $_SERVER["SERVER_PORT"] = $argv[1];
  $_SERVER["REQUEST_URI"] = "/wp-admin/install.php";
  $_SERVER["SERVER_PROTOCOL"] = "HTTP/1.1";
  require "/var/www/html/wp-load.php";
  require_once ABSPATH . "wp-admin/includes/upgrade.php";
  if (is_blog_installed()) { exit(0); }
  if (!function_exists("wp_mail")) { exit(2); }
  add_filter("pre_wp_mail", "__return_false");
  $result = wp_install("NT542 · WordPress", "nt542admin", "admin@example.invalid", false, "", trim(stream_get_contents(STDIN)));
  if (empty($result["user_id"])) { exit(1); }
  update_option("blogdescription", "CIS Ubuntu 24.04");
  echo "Site initialized\n";
' "$port" < "$password"
# Buoc 5: xac minh trang chu da len
curl -fsS "$url/" | grep -F 'NT542' >/dev/null
