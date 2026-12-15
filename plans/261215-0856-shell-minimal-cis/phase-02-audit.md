---
phase: 2
title: "Audit 28 mục, cis.sh audit và reaudit"
status: completed
blockedBy: [1]
---

# Phase 02: Audit 28 mục, cis.sh audit và reaudit

## Thay cho

`roles/member*/files/audit/*.sh`, `roles/member*/tasks/rules/*_check.yml` và `*_audit.yml`, `playbooks/audit.yml`, `re_audit.yml`, `evidence.yml`.

## Nguyên tắc

- Audit chỉ đọc.
- Mỗi mục là một hàm `audit_<id>`. Comment đầu hàm ghi: CIS yêu cầu gì, PASS khi nào.
- Điều kiện lấy từ script cũ, bỏ phần giả lập và kiểm đầu vào thừa. Thêm các bẫy đã biết trong `vulnmon/docs/vulnmon-lab-app.md`.
- Mục Manual ghi output lệnh vào `reports/evidence-<run>/<id>.txt` (quyền 600) rồi mới chấm.

## Hàm phụ dùng chung

| Hàm | Dùng cho | Cách kiểm |
|---|---|---|
| `mod_off MOD` | 1.1.1.1-3, 1.1.1.11 | PASS nếu không có file module trong `/lib/modules/$(uname -r)/kernel/fs`, hoặc module không nạp và `modprobe --showconfig` có `blacklist MOD` và dòng `install MOD` cuối cùng là `/bin/false` hoặc `/bin/true`. FAIL nếu đang nạp hoặc là builtin. |
| `sysctl_ok KEY VAL` | 1.5.2, 3.3.1.1-3 | Giá trị đang chạy bằng VAL; giá trị lưu cuối cùng theo thứ tự nạp bằng VAL; không file `/etc` nào đặt khác. Thứ tự nạp: các file theo `systemd-sysctl --cat-config`, rồi `/etc/sysctl.conf`, rồi file `IPT_SYSCTL` của UFW. Phải theo thứ tự vì `99-vulnmon.conf` nạp sau `60-*.conf` (V03, V04). |
| `perm_ok FILE MAXMODE` | 7.1.1-3 | root:root và quyền không rộng hơn MAXMODE (`mode & ~max == 0`). |
| `pkg_ok PKG` | 6.1.2.1, 6.1.2.8 | `dpkg-query -W -f='${Status}'` bằng `install ok installed`. |

## Điều kiện PASS

| File | ID | PASS khi |
|---|---|---|
| 1-initial-setup.sh | 1.1.1.1, 1.1.1.2, 1.1.1.3 | `mod_off cramfs`, `mod_off freevxfs`, `mod_off hfs`. |
| | 1.1.1.11 (M) | Mọi module trong `kernel/fs` không thuộc danh sách giữ lại (`ext4 jbd2 mbcache vfat fat msdos overlay squashfs isofs fuse autofs4 binfmt_misc efivarfs nls_* mac_*`), không thuộc mục riêng (`cramfs freevxfs hfs hfsplus jffs2 udf usb_storage`) và không đang mount đều `mod_off`. Bằng chứng gồm các nhóm Kept, Disabled, LoadableUnused. |
| | 1.2.1.4 | `/etc/apt/trusted.gpg.d` thuộc root:root, quyền khớp `^0[0-7][0145][0145]$` (không ghi cho g/o, không suid/sgid/sticky). Chỉ kiểm thư mục, như bản cũ. |
| | 1.2.2.1 (M) | `apt-get -s upgrade` báo 0 gói nâng cấp, `apt-mark showhold` rỗng (V07), có apparmor, auditd, ufw. Bằng chứng gồm ngày apt lists. |
| | 1.5.2 | `sysctl_ok fs.protected_symlinks 1`. |
| 2-services.sh | 2.1.4 (M) | Mọi dòng `ss -Hlntup` có địa chỉ không phải loopback (`127.*`, `[::1]`, `%lo`) thì cổng/giao thức nằm trong `ALLOWED_LISTEN`. Detail liệt kê tiến trình vi phạm (V02). |
| 3-network.sh | 3.1.1 (M) | Đọc được mọi `/proc/sys/net/ipv6/conf/*/disable_ipv6` và `/proc/cmdline`. Detail ghi trạng thái, ví dụ "IPv6 enabled, link-local only". Mục này chỉ yêu cầu xác định trạng thái. |
| | 3.3.1.1, 3.3.1.2, 3.3.1.3 | `sysctl_ok` với `net.ipv4.ip_forward`, `net.ipv4.conf.all.forwarding`, `net.ipv4.conf.default.forwarding` bằng 0. |
| 4-firewall.sh | 4.1.4 | `ufw status verbose` có `Status: active` và chính sách outgoing là `deny` hoặc `reject`. |
| 5-access.sh | 5.1.24 | `sshd -T` chỉ có `listenaddress <my_ip>:22`, và `ss -Hltn` cho thấy cổng 22 chỉ nghe trên `<my_ip>`. |
| | 5.4.3.1 | `/etc/shells` không có dòng chưa comment kết thúc bằng `/nologin`. |
| | 5.4.3.2 | Theo cách kiểm của CIS: trong `/etc/profile`, `/etc/profile.d/*.sh`, `/etc/bash.bashrc`, các dòng chưa comment có ít nhất một `TMOUT=` từ 1 đến 900, có `readonly TMOUT` và `export TMOUT`, và không dòng nào đặt TMOUT bằng 0 hoặc lớn hơn 900 (V11). |
| 6-logging.sh | 6.1.1.1.1 | journald có LoadState `loaded` và ActiveState `active`. |
| | 6.1.1.1.4 (M) | File trong `/var/log/journal` và `/run/log/journal` không có `g+wx` và `o+rwx`, thư mục không có `g+w` và `o+w`; chủ là root, nhóm là systemd-journal; `/etc/tmpfiles.d/` không có dòng nào đặt quyền rộng hơn cho journal (V13). Bằng chứng gồm quyền và ACL. |
| | 6.1.1.1.5 (M) | Giá trị hiệu lực (dòng cuối của mỗi khóa trong `systemd-analyze cat-config systemd/journald.conf`) đúng chính sách nhóm: SystemMaxUse=1G, SystemKeepFree=2G, RuntimeMaxUse=200M, RuntimeKeepFree=500M, MaxFileSec=1month. Kiểm giá trị, không chỉ kiểm có khóa (V14). |
| | 6.1.2.1, 6.1.2.8 | `pkg_ok rsyslog`, `pkg_ok rsyslog-gnutls`. |
| | 6.1.2.2 | rsyslog `is-enabled` bằng enabled và `is-active` bằng active. |
| | 6.1.2.9 | Trong `/etc/rsyslog.conf` và `/etc/rsyslog.d/*.conf` (bỏ dòng comment): có `*.*` gửi qua `omfwd` với `protocol="tcp"`, `StreamDriver="gtls"`, `StreamDriverMode="1"`, `StreamDriverAuthMode="x509/name"`, `StreamDriverPermittedPeers` khác rỗng; không có forward không TLS (`@host`, `@@host`, hay omfwd thiếu gtls) (V16); và `rsyslogd -N1` hợp lệ. |
| | 6.2.3.30 (M) | auditd đã cài; `augenrules --check` báo `No change`; các dòng rule trong `auditctl -l` khớp các dòng `-a`/`-w` của `/etc/audit/audit.rules` (V08). |
| 7-maintenance.sh | 7.1.1, 7.1.3 | `perm_ok /etc/passwd 644`, `perm_ok /etc/group 644`. |
| | 7.1.2 | `/etc/passwd-` không tồn tại, hoặc `perm_ok /etc/passwd- 644`. |
| | 7.1.13 (M) | Mọi file SUID/SGID trên mount cục bộ (bỏ mount `nosuid`) thuộc một gói (`dpkg -S`) và `dpkg --verify` của gói đó không báo file đó bị sửa. Bằng chứng là bảng `path,mode,owner,package,status` (V09). |

## Lệnh trong playbooks/cis.sh

| Lệnh | Việc làm |
|---|---|
| `cis.sh audit [ID]` | `need_root`; từ chối nếu máy giữ `CONTROLLER_IP`; nạp lib và `audit/*.sh`; `run_rules audit`; `summary`; `export_csv reports/audit-<run>.csv`. |
| `cis.sh reaudit [ID]` | Như audit, xuất `reaudit-<run>.csv`, `compare_csv` với `latest_csv audit`. Cảnh báo và trả mã 2 nếu còn hẹn giờ `cis-rollback-*` đang chờ. |

## Kiểm tra

- Có đủ 28 hàm `audit_*` khớp `controls.csv`.
- Chạy audit hai lần, checksum `/etc` không đổi.
- Trên container có vulnmon, các mục V03 đến V16 đều ra FAIL.
