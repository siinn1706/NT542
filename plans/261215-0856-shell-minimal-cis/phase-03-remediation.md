---
phase: 3
title: "Remediation, cis.sh remediate, manual, confirm"
status: completed
blockedBy: [2]
---

# Phase 03: Remediation, cis.sh remediate, manual, confirm

## Thay cho

`roles/member*/files/remediation/*.sh`, `*_remediation.yml`, `member2/files/verify_and_cancel_rollback.sh`, `playbooks/remediation.yml`, `manual_remediation.yml`, cùng bước `apt upgrade` làm tay ngày 14/12.

## Luồng của một mục (giữ như bản cũ)

1. Chạy `audit_<id>`. PASS thì ghi `SKIP`.
2. Cần phê duyệt mà chưa có thì ghi `SKIP` với detail `not_approved`.
3. Chạy `fix_<id>` (bên trong gọi `backup` trước khi sửa).
4. Chạy lại audit. PASS thì ghi `FIXED`. Vẫn FAIL thì ghi `FAIL` kèm detail. Lỗi lệnh thì ghi `ERROR`.

Thứ tự: mọi mục khác trước, 4.1.4 và 5.1.24 sau cùng, như bản cũ để member2 chạy cuối.

## Hàm phụ dùng chung

| Hàm | Việc làm |
|---|---|
| `mod_disable MOD FILE` | Nếu module đang mount hoặc có refcnt thì trả ERROR "in use, manual". Nếu đang nạp thì `modprobe -r`. Ghi `install MOD /bin/false` và `blacklist MOD` vào FILE. |
| `sysctl_set KEY VAL [LINKED]` | Comment (tiền tố `# CIS: `) các dòng đặt sai KEY, hoặc sai khóa liên kết LINKED, trong file `/etc`. Ghi `KEY = VAL` vào `/etc/sysctl.d/60-cis.conf`. Chạy `sysctl -w`. Nếu file vendor ngoài `/etc` đặt sai thì trả ERROR. |

## Cách sửa

| ID | Sửa | Phê duyệt |
|---|---|---|
| 1.1.1.1-3 | `mod_disable` vào `/etc/modprobe.d/60-<mod>.conf` (tên file như bản cũ). | |
| 1.2.1.4 | `chown root:root`, `chmod u-s,g-s,o-t,go-w` thư mục. | |
| 1.5.2 | `sysctl_set fs.protected_symlinks 1`. | |
| 3.3.1.1 | `sysctl_set net.ipv4.ip_forward 0 net.ipv4.conf.all.forwarding`. | |
| 3.3.1.2 | `sysctl_set net.ipv4.conf.all.forwarding 0 net.ipv4.ip_forward`. | |
| 3.3.1.3 | `sysctl_set net.ipv4.conf.default.forwarding 0`. | |
| 5.4.3.1 | Xóa dòng `/nologin` trong `/etc/shells`. | |
| 5.4.3.2 | Comment mọi dòng TMOUT ở file khác. Ghi `/etc/profile.d/50-tmout.sh` gồm `TMOUT=900`, `readonly TMOUT`, `export TMOUT`. | |
| 6.1.1.1.1 | `systemctl unmask systemd-journald`, rồi start. | |
| 6.1.2.1, 6.1.2.8 | `apt-get install -y rsyslog rsyslog-gnutls`. | |
| 6.1.2.2 | `systemctl unmask rsyslog`, rồi `enable --now`. | |
| 6.1.2.9 | Kiểm `/etc/rsyslog-tls/{ca.crt,victim.crt,victim.key}` (thiếu thì ERROR, chỉ sang `setup.sh`). Chuyển các file forward không TLS thành `.disabled`. Ghi `/etc/rsyslog.d/60-cis-tls-forward.conf` theo nội dung bản cũ: `global()` cho CA, cert, key; `*.* action(type="omfwd" ... gtls, mode 1, x509/name, PermittedPeers, queue LinkedList, resumeRetryCount -1)`. Chạy `rsyslogd -N1` rồi restart; lỗi thì khôi phục bản sao lưu. | `CIS_APPROVE_TLS` |
| 7.1.1-3 | `chown root:root`, `chmod 0644`. | |
| 4.1.4 | Xem mục bên dưới. | `CIS_APPROVE_UFW` |
| 5.1.24 | Xem mục bên dưới. | `CIS_APPROVE_SSH` |

Các mục Manual không sửa trong `remediate`. Chúng được sửa ở `cis.sh manual`.

## 4.1.4: UFW chặn chiều ra

1. Sao lưu `/etc/ufw` và `/etc/default/ufw`.
2. Thêm các rule như `setup_firewall` cũ: SSH vào từ controller; ra tới controller cổng TLS; ra DNS (53 udp/tcp tới `DNS_SERVER`, hoặc resolver từ `resolvectl`); ra 80/tcp, 443/tcp, 123/udp, 67/udp.
3. Đặt hẹn giờ khôi phục: chép lại bản sao lưu rồi `ufw reload`, hoặc `ufw disable` nếu trước đó UFW tắt.
4. `ufw --force enable` nếu đang tắt, rồi `ufw default deny outgoing`.
5. In hướng dẫn: mở SSH mới từ controller, được thì chạy `cis.sh confirm`.

Thêm rule cho phép trước khi chặn thay cho phần Python mô phỏng luật UFW để kiểm trước của bản cũ. Kết quả giống nhau (các đường bắt buộc đều được mở) mà dễ giải thích hơn.

## 5.1.24: sshd ListenAddress

1. Nếu file khác trong `sshd_config` hoặc `sshd_config.d` đã có `ListenAddress` khác thì ERROR, như bản cũ.
2. Sao lưu, đặt hẹn giờ khôi phục: xóa file mới, `daemon-reload`, restart ssh.socket hoặc ssh.
3. Ghi `/etc/ssh/sshd_config.d/00-cis-5.1.24.conf` với `ListenAddress <my_ip>:22`. Tên bắt đầu bằng 00 để được đọc trước.
4. `sshd -t` lỗi thì khôi phục ngay.
5. Nếu đang dùng ssh.socket (mặc định Ubuntu 24.04) thì `daemon-reload` rồi `restart ssh.socket`; không thì `restart ssh`.
6. Kiểm `ss` thấy cổng 22 chỉ nghe trên `<my_ip>`, rồi in hướng dẫn `confirm`.

## Lệnh trong playbooks/cis.sh

| Lệnh | Việc làm |
|---|---|
| `cis.sh remediate [ID]` | Vòng trên cho các mục Automated, xuất `remediation-<run>.csv`. |
| `cis.sh manual [--dry-run] [ID]` | Cần `CIS_APPROVE_MANUAL_FIX=true` (trừ khi dry-run). Sửa các mục Manual đang FAIL, mỗi mục kiểm lại sau khi sửa và khôi phục nếu không đạt. Xuất `manual-<run>.csv`. |
| `cis.sh confirm` | `cancel_rollback` cho mọi `cis-rollback-*`. |
| `cis.sh all` | audit, remediate, manual, reaudit. Dừng trước reaudit nếu còn hẹn giờ chưa confirm. |

## Sửa Manual trong `cis.sh manual`

| ID | Sửa |
|---|---|
| 1.1.1.11 | `mod_disable` các module LoadableUnused vào `/etc/modprobe.d/60-cis-unused-fs.conf`. Module đang nạp thì bỏ qua và báo. |
| 1.2.2.1 | `apt-mark unhold` các gói bị hold, `apt-get update`, `apt-get -y upgrade` (bản cũ làm tay). |
| 6.1.1.1.4 | Comment dòng tmpfiles đặt quyền rộng cho journal; `chmod` file về 0640, thư mục bỏ `g+w`/`o+w`; `chgrp systemd-journal`. |
| 6.1.1.1.5 | Ghi `/etc/systemd/journald.conf.d/60-cis-rotation.conf` (5 giá trị). Comment 5 khóa đó ở drop-in `/etc` khác, ví dụ `99-vulnmon.conf`. Restart journald. |
| 6.2.3.30 | Cài auditd nếu thiếu, rồi `augenrules --load`. |
| 7.1.13 | Bỏ SUID/SGID (`chmod u-s,g-s`) ở các file không thuộc gói nào. File thuộc gói nhưng bị sửa thì chỉ báo, không đụng. (Câu hỏi mở 2.) |
| 2.1.4 | Với tiến trình nghe ngoài danh sách cho phép: tìm unit qua `systemctl status <pid>`, rồi `systemctl disable --now`. (Câu hỏi mở 2.) |
| 3.1.1 | Không có việc sửa, chỉ xác định trạng thái. |

## Kiểm tra

- Không bật phê duyệt thì 4.1.4, 5.1.24, 6.1.2.9 ra `SKIP not_approved` và máy không đổi.
- Chạy `remediate` lần hai thì toàn bộ là SKIP.
- `manual --dry-run` không đổi file nào.
- Hẹn giờ khôi phục chạy đúng: thử không confirm, sau 5 phút UFW quay về trạng thái cũ.
