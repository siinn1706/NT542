---
phase: 5
title: "playbooks/setup.sh và verify.sh"
status: completed
blockedBy: [1]
---

# Phase 05: playbooks/setup.sh và verify.sh (chạy trên controller)

Hai playbook này chạy trên controller. Phần việc trên victim được đẩy qua `ssh victim sudo bash -s`, giống Ansible cũ chạy từ controller.

## setup.sh controller

Thay `setup_pki.yml`, `setup_logging.yml`, `roles/setup_pki`, `setup_pki_client`, `setup_logging`.

1. Cài `openssl rsyslog rsyslog-gnutls`.
2. Tạo PKI trong `/etc/cis-log-pki` (quyền 700), bỏ qua nếu đã có: CA, cert server `CN=cis-controller` (SAN có IP controller), cert client `CN=cis-victim` dùng cho client. Kiểm bằng `openssl verify`.
3. Đặt cert server vào `/etc/rsyslog-tls`. Thêm AppArmor local cho rsyslog đọc thư mục này, rồi reload profile.
4. Ghi `files/rsyslog-receiver.conf` vào `/etc/rsyslog.d/60-cis-tls-receiver.conf`, giữ nội dung template cũ: imtcp gtls mode 1, x509/name, `PermittedPeer=["cis-victim"]`, cổng 6514 trên IP controller, ghi vào `/var/log/cis-remote/nginx.log`. `rsyslogd -N1` lỗi thì khôi phục, không lỗi thì restart. Kiểm cổng 6514 đang nghe.

Khác bản cũ: khóa victim sinh trên controller và chuyển qua SSH, thay vì sinh CSR trên victim rồi gửi về ký. Comment ghi rõ lý do là gọn hơn cho lab.

## setup.sh victim [--demo]

Thay `setup_victim.yml`, `setup_application.yml`, `setup_firewall.yml` và các role tương ứng.

1. Kiểm Ubuntu 24.04. Cài `openssh-server ufw auditd ca-certificates openssl` như danh sách cũ.
2. Chép `ca.crt victim.crt victim.key` vào `/etc/rsyslog-tls` (thư mục 750, key 640 nhóm syslog). Thêm AppArmor local.
3. Cài `docker.io`. Gộp `"ip-forward": false` và `"log-driver": "journald"` vào `/etc/docker/daemon.json`, giữ khóa có sẵn. Restart docker.
4. Chạy `cis-nginx` (`nginx:stable-alpine`, host network, `files/nginx.conf` nghe `127.0.0.1:8080`, `--restart unless-stopped`, log journald). Kiểm HTTP 200.
5. Thêm rule UFW nền như `setup_firewall` cũ, nhưng không bật. Việc bật nằm ở 4.1.4.
6. `--demo`: `docker compose -f files/demo-compose.yml up -d` (WordPress `127.0.0.1:8081`, MariaDB `127.0.0.1:13306`, volume bền). Mật khẩu sinh ngẫu nhiên, lưu `/etc/cis-demo/` quyền 600. Bỏ phần cũ về tiền kiểm tài nguyên, sao lưu và khôi phục DB, tạo lại container có phê duyệt.

`setup.sh all` chạy `controller` rồi `victim`.

## verify.sh initial | final

Thay `verify_application.yml` và `scripts/demo-verify.sh`. Giữ các kiểm tra chính của bản cũ.

| Kiểm tra | initial | final |
|---|---|---|
| SSH mới từ controller vào victim, `sudo -n true` | có | có |
| docker và rsyslog active trên victim | có | có |
| `cis-nginx` đang chạy, restart policy `unless-stopped` | có | có |
| Nginx nghe `127.0.0.1:8080`; `curl` trả 200 và đúng nội dung | có | có |
| Container ra Internet được | có | có |
| Log Nginx có trong journald | có | có |
| Bắt tay mTLS từ victim tới controller:6514 bằng cert client | có | có |
| Receiver trên controller active và giữ đúng IP | có | có |
| Marker `logger -t cis-verify <mã>` trên victim xuất hiện trong `/var/log/cis-remote/nginx.log` | không | có |
| WordPress và MariaDB chỉ nghe loopback, HTTP 200 (chỉ khi có container demo) | có | có |

Xuất `reports/verify-<mode>-<run>.csv` với cột `check,status,detail`.

## Kiểm tra

- `bash -n`, `shellcheck -S warning`.
- Trên cặp EC2: `verify.sh initial` toàn PASS trước khi audit.
