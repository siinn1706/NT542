#!/usr/bin/env bash
set -euo pipefail
umask 077
wp=$1
db=$2
database=$3
config=$4
backups=$5
port=$6
url="http://127.0.0.1:$port"
password="$config/wp-admin-password"
location=$(curl -sS -o /dev/null -w '%{redirect_url}' "$url/")
case "$location" in
    "$url/wp-admin/install.php"*) ;;
    *) echo "No fresh WordPress installer detected"; exit 0 ;;
esac
"$config/bin/db-backup-restore.sh" --mode backup-verify --container "$db" \
    --database "$database" --backup-dir "$backups" | grep -Fx 'RESTORE_VERIFY=PASS'
if [[ ! -e $password ]]; then
    (set -C; openssl rand -hex 24 > "$password")
fi
[[ -s $password && $(stat -c '%u:%a' "$password") == 0:600 ]]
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
curl -fsS "$url/" | grep -F 'NT542' >/dev/null
