# NT542 · CIS Benchmark Automation (shell)

Tự động chấm và sửa 28 mục của **CIS Ubuntu Linux 24.04 LTS Benchmark v2.0.0** trên một victim EC2, bằng các script Bash ngắn thay cho bộ Ansible cũ. Mỗi lần chạy xuất báo cáo CSV; lần chạy thử gần nhất đạt 28/28 PASS (xem [evidence/run-20261215](evidence/run-20261215)).

Mô hình lab gồm hai máy Ubuntu 24.04 trên AWS Academy Learner Lab:

- **Controller**: nhận log từ victim qua rsyslog mTLS (TCP 6514), là điểm SSH duy nhất vào victim.
- **Victim**: máy được harden, chạy Nginx trong Docker (`cis-nginx`, cổng 127.0.0.1:8080), tùy chọn chạy thêm demo WordPress.

Máy local chỉ SSH vào controller qua public IP; controller SSH vào victim qua private IP.

## Mục lục

1. [28 mục CIS](#1-28-mục-cis)
2. [Cấu trúc thư mục](#2-cấu-trúc-thư-mục)
3. [Chuẩn bị](#3-chuẩn-bị)
4. [Vòng CIS](#4-vòng-cis)
5. [Đọc báo cáo CSV](#5-đọc-báo-cáo-csv)
6. [Khôi phục phiên Learner Lab và SSH](#6-khôi-phục-phiên-learner-lab-và-ssh)
7. [Troubleshooting](#7-troubleshooting)
8. [Phát triển](#8-phát-triển)

## 1. 28 mục CIS

Danh sách gốc nằm ở [common/controls.csv](common/controls.csv). Mỗi mục có hai file riêng: `audit/<id>.sh` chứa hàm chấm `audit_<id>` và `remediation/<id>.sh` chứa hàm sửa `fix_<id>` (dấu chấm trong ID đổi thành gạch dưới, ví dụ `audit/5.1.24.sh` có `audit_5_1_24`). Đầu mỗi file ghi ID, level, loại, tên mục CIS và điều kiện PASS hoặc việc sửa. Các mục giống nhau (1.1.1.1-3, 3.3.1.x, 7.1.1-3...) gọi chung helper trong `common/lib.sh` như `mod_off`, `sysctl_ok`, `perm_ok`.

| ID | Level | Loại | PASS khi |
|---|---|---|---|
| 1.1.1.1 | L1 | Automated | Module `cramfs` không có trong kernel, hoặc chưa nạp, bị blacklist và `install /bin/false`. |
| 1.1.1.2 | L1 | Automated | Như trên với `freevxfs`. |
| 1.1.1.3 | L1 | Automated | Như trên với `hfs`. |
| 1.1.1.11 | L1 | Manual | Mọi module filesystem nạp được mà không đang mount và không nằm trong danh sách giữ lại đều đã bị tắt. |
| 1.2.1.4 | L1 | Automated | `/etc/apt/trusted.gpg.d` thuộc root:root, quyền không rộng hơn 0755. |
| 1.2.2.1 | L1 | Manual | `apt` không còn gói cần nâng cấp hay gói bị hold, đã cài apparmor, auditd, ufw và không chờ reboot. |
| 1.5.2 | L2 | Automated | `fs.protected_symlinks=1` cả khi đang chạy lẫn trong file sysctl được nạp sau cùng. |
| 2.1.4 | L1 | Manual | Ngoài loopback chỉ có các cổng trong `ALLOWED_LISTEN` (mặc định `22/tcp 68/udp`) đang nghe. |
| 3.1.1 | L1 | Manual | Trạng thái IPv6 được xác định và ghi vào bằng chứng (mục này luôn PASS nếu đọc được). |
| 3.3.1.1 | L1 | Automated | `net.ipv4.ip_forward=0` khi chạy và trong cấu hình. |
| 3.3.1.2 | L1 | Automated | `net.ipv4.conf.all.forwarding=0` khi chạy và trong cấu hình. |
| 3.3.1.3 | L1 | Automated | `net.ipv4.conf.default.forwarding=0` khi chạy và trong cấu hình. |
| 4.1.4 | L2 | Automated | UFW đang bật và chính sách mặc định chiều ra là deny hoặc reject. |
| 5.1.24 | L2 | Automated | `sshd -T` chỉ có `listenaddress <IP private victim>:22` và socket chỉ nghe đúng địa chỉ đó. |
| 5.4.3.1 | L2 | Automated | `/etc/shells` không chứa dòng `nologin`. |
| 5.4.3.2 | L2 | Automated | `TMOUT` được đặt từ 1 đến `TMOUT_VALUE` (900), `readonly` và `export`, không file nào đặt giá trị khác. |
| 6.1.1.1.1 | L1 | Automated | `systemd-journald` đang active. |
| 6.1.1.1.4 | L1 | Manual | File journal không rộng hơn 0640 và không luật tmpfiles nào nới quyền. |
| 6.1.1.1.5 | L1 | Manual | Giá trị xoay vòng journald cuối cùng khớp `JOURNAL_POLICY` (mặc định là giá trị ví dụ của CIS). |
| 6.1.2.1 | L1 | Automated | Gói `rsyslog` đã cài. |
| 6.1.2.2 | L1 | Automated | `rsyslog` enabled và active. |
| 6.1.2.8 | L2 | Automated | Gói `rsyslog-gnutls` đã cài. |
| 6.1.2.9 | L2 | Automated | `*.*` được forward bằng `omfwd` TCP, `gtls`, mode 1, `x509/name` có PermittedPeers, không còn forward thường, `rsyslogd -N1` qua. |
| 6.2.3.30 | L2 | Manual | `augenrules --check` báo không đổi và số luật đang chạy bằng số luật trên đĩa. |
| 7.1.1 | L1 | Automated | `/etc/passwd` root:root, không rộng hơn 0644. |
| 7.1.2 | L1 | Automated | `/etc/passwd-` không tồn tại, hoặc root:root và không rộng hơn 0644. |
| 7.1.3 | L1 | Automated | `/etc/group` root:root, không rộng hơn 0644. |
| 7.1.13 | L1 | Manual | Mọi file SUID/SGID đều thuộc gói dpkg chưa bị sửa, thuộc snap, hoặc nằm trong image Docker. |

Mục Manual được script tự chấm theo điều kiện trên và lưu bằng chứng vào `reports/evidence-<run>/<id>.txt` để người chấm xem lại.

Khác biệt có chủ đích so với CIS: 6.1.2.9 chặt hơn CIS (bắt buộc `*.*`, xác thực `x509/name`); 6.1.1.1.5 dùng giá trị ví dụ trong CIS làm chính sách mặc định, có thể đổi qua `JOURNAL_POLICY`.

## 2. Cấu trúc thư mục

```text
.
├── config.env.example     # chép thành config.env (không commit)
├── playbooks/
│   ├── infra.sh           # local:      provision | sg | deploy | ssh | destroy
│   ├── setup.sh           # controller: controller | victim [--demo] | all
│   ├── verify.sh          # controller: initial | final
│   └── cis.sh             # victim:     audit | remediate | confirm | manual | reaudit | all
├── common/
│   ├── controls.csv       # 28 mục: id, level, type, title
│   ├── lib.sh             # cấu hình, ghi kết quả, sao lưu, hẹn giờ khôi phục, helper sysctl/module/quyền
│   └── report.sh          # export_csv, export_checks, compare_csv
├── audit/                 # mỗi mục một file: 1.1.1.1.sh ... 7.1.13.sh (hàm audit_<id>)
├── remediation/           # mỗi mục một file cùng tên (hàm fix_<id>)
├── files/                 # nginx.conf, rsyslog-receiver.conf, demo-compose.yml
├── tests/run.sh           # kiểm tĩnh và kiểm hàm CSV
├── evidence/              # báo cáo các lần chạy thật
├── docs/                  # báo cáo môn học và slide
└── plans/                 # kế hoạch thực hiện
```

Đối chiếu 15 playbook Ansible cũ:

| Cũ | Mới |
|---|---|
| provision, update_security_group, setup_controller, destroy | `infra.sh provision`, `infra.sh sg`, `infra.sh deploy`, `infra.sh destroy` |
| setup_pki, setup_logging | `setup.sh controller` |
| setup_victim, setup_application, setup_firewall | `setup.sh victim [--demo]` |
| audit, re_audit, evidence | `cis.sh audit`, `cis.sh reaudit` (bằng chứng Manual ghi ngay trong lúc audit) |
| remediation, manual_remediation | `cis.sh remediate`, `cis.sh manual` |
| verify_application (và demo-verify.sh) | `verify.sh initial`, `verify.sh final` |
| `cis-refresh`, `cis-connect` | `infra.sh sg`, `infra.sh ssh [victim]` |
| dashboard.py | `compare-<run>.csv` do `compare_csv` sinh ra |

## 3. Chuẩn bị

Máy local cần Bash (WSL hoặc Git Bash), AWS CLI v2, `ssh`, `scp`, `git` và `curl`.

### 3.1. AWS credentials

Trong Learner Lab, bấm **AWS Details** rồi chép khối `[default]` (gồm `aws_access_key_id`, `aws_secret_access_key`, `aws_session_token`) vào `~/.aws/credentials`. Kiểm tra:

```bash
aws sts get-caller-identity
```

Credentials hết hạn khi phiên lab kết thúc; mỗi phiên mới phải chép lại cả ba trường. Không commit credentials vào repo.

### 3.2. Key SSH

Tải `labsuser.pem` từ AWS Details, lưu thành `~/.ssh/cis-benchmark.pem` và chạy `chmod 600 ~/.ssh/cis-benchmark.pem`. Key này ứng với key pair `vockey` của lab. Key controller → victim do `infra.sh deploy` tự tạo trên controller (`~/.ssh/cis-controller`).

### 3.3. config.env

```bash
cp config.env.example config.env
```

Các biến chính:

| Biến | Ý nghĩa |
|---|---|
| `AWS_REGION`, `AWS_KEY_NAME`, `SSH_KEY`, `INSTANCE_TYPE`, `AWS_SUBNET_ID` | Tham số tạo EC2 |
| `PROJECT`, `SG_NAME`, `CONTROLLER_NAME`, `VICTIM_NAME` | Tag và tên dùng để tìm lại máy |
| `SSH_PORT`, `TLS_PORT`, `DNS_SERVER` | Cổng SSH, cổng log mTLS, DNS cho rule UFW |
| `ALLOWED_LISTEN`, `TMOUT_VALUE`, `JOURNAL_POLICY` | Tham số chấm của 2.1.4, 5.4.3.2, 6.1.1.1.5 |
| `CIS_APPROVE_*` | Phê duyệt các thay đổi nguy hiểm (mục 4.2) |

`infra.sh` ghi ID và IP thật của hai máy vào `hosts.env` (quyền 600, không commit). `config.env` và `hosts.env` được `infra.sh deploy` chép lên cả hai máy.

## 4. Vòng CIS

### 4.1. Các lệnh theo thứ tự

```text
[local]      playbooks/infra.sh provision     # SG, 2 EC2, ghi hosts.env rồi deploy repo
[controller] playbooks/setup.sh all           # PKI + receiver; victim: gói nền, Docker/Nginx, rule UFW (chưa bật)
[controller] playbooks/verify.sh initial
[victim]     sudo playbooks/cis.sh audit      # reports/audit-<run>.csv + reports/evidence-<run>/
[victim]     sudo playbooks/cis.sh remediate  # reports/remediation-<run>.csv
[victim]     sudo playbooks/cis.sh confirm    # sau khi mở được SSH mới từ controller
[victim]     sudo playbooks/cis.sh manual --dry-run
[victim]     sudo playbooks/cis.sh manual     # reports/manual-<run>.csv
[victim]     sudo playbooks/cis.sh reaudit    # reports/reaudit-<run>.csv + compare-<run>.csv
[controller] playbooks/verify.sh final        # reports/verify-final-<run>.csv
```

Vào từng máy:

```bash
playbooks/infra.sh ssh          # vào controller, repo ở ~/cis
playbooks/infra.sh ssh victim   # qua controller vào victim, repo ở ~/cis
```

Trên controller có sẵn alias `ssh victim`. Sửa code ở local thì commit rồi chạy lại `infra.sh deploy` (deploy lấy nội dung từ `git archive HEAD`).

`cis.sh` chấp nhận thêm một ID để chạy riêng một mục, ví dụ `sudo playbooks/cis.sh audit 5.1.24`. Lệnh `cis.sh all` chạy audit, remediate, manual, reaudit liền nhau, chỉ nên dùng khi đã chắc phần SSH và UFW.

### 4.2. Phê duyệt, sao lưu và hẹn giờ khôi phục

Mỗi lần sửa, `cis.sh` bỏ qua mục đã PASS, sao lưu file sắp đổi vào `/var/backups/cis/<run>/`, sửa, rồi chấm lại ngay. Mục chấm lại vẫn FAIL được khôi phục từ bản sao lưu.

Các thay đổi có thể cắt đường quản trị phải bật biến phê duyệt trong `config.env`:

| Biến | Mục | Rủi ro |
|---|---|---|
| `CIS_APPROVE_UFW` | 4.1.4 | Chặn chiều ra có thể cắt DNS, NTP, log |
| `CIS_APPROVE_SSH` | 5.1.24 | Đổi ListenAddress có thể mất SSH |
| `CIS_APPROVE_TLS` | 6.1.2.9 | Đổi đường gửi log sang controller |
| `CIS_APPROVE_MANUAL_FIX` | mọi mục Manual | Nâng cấp gói, tắt dịch vụ, bỏ SUID |

Mục chưa được phê duyệt được ghi `SKIP` kèm lý do. Hai mục mạng (4.1.4 và 5.1.24) luôn sửa sau cùng. Trước khi đổi, script đặt hẹn giờ `systemd-run` 5 phút để tự khôi phục cấu hình cũ. Sau khi sửa xong:

1. Từ controller mở một phiên SSH mới vào victim (`ssh victim`).
2. Vào được thì chạy `sudo playbooks/cis.sh confirm` để hủy hẹn giờ.

Quên `confirm` thì sau 5 phút cấu hình UFW/SSH quay lại như cũ; `cis.sh reaudit` sẽ cảnh báo và trả mã 2 nếu còn hẹn giờ đang chờ. Với SSH, nếu `sshd -t` báo lỗi thì cấu hình được khôi phục ngay, không chờ hẹn giờ.

`cis.sh manual --dry-run` in ra việc sẽ làm với từng mục Manual đang FAIL mà không đổi gì. 2.1.4 dừng và mask các unit nghe ngoài `ALLOWED_LISTEN` (container Docker thì dừng và tắt tự khởi động); 7.1.13 chỉ bỏ SUID/SGID của file không thuộc gói nào, file thuộc gói nhưng bị sửa thì báo ERROR để người xem xử lý.

### 4.3. Mã thoát

`cis.sh` trả 0 khi mọi mục PASS/FIXED/SKIP, 1 khi còn FAIL, 2 khi có ERROR hoặc còn hẹn giờ khôi phục. Không coi mã 0 là đủ: luôn đọc dòng `Tong:` và file CSV.

## 5. Đọc báo cáo CSV

Báo cáo nằm trong `~/cis/reports/` trên máy tạo ra nó. Thư mục thuộc root nên lấy về bằng `sudo`.

| File | Cột |
|---|---|
| `audit-<run>.csv`, `reaudit-<run>.csv`, `remediation-<run>.csv`, `manual-<run>.csv`, `manual-dry-run-<run>.csv` | `id,level,type,status,detail` |
| `compare-<run>.csv` | `id,before,after` (audit gần nhất so với reaudit) |
| `verify-initial-<run>.csv`, `verify-final-<run>.csv` | `check,status,detail` |

`status` khi chấm là PASS, FAIL hoặc ERROR; khi sửa là FIXED, SKIP, FAIL hoặc ERROR. `detail` là một câu ngắn nói vì sao. `<run>` có dạng `YYYYMMDD-HHMMSS`.

Lấy báo cáo của victim về local:

```bash
ssh -i ~/.ssh/cis-benchmark.pem ubuntu@<controller-public-ip> \
    'ssh victim "sudo tar -C /home/ubuntu/cis/reports -cf - ."' | tar -xf - -C evidence/run-<ngày>/victim
```

## 6. Khôi phục phiên Learner Lab và SSH

Khi lab End rồi Start lại, EC2 vẫn còn nhưng public IP có thể đổi, credentials đổi, IP local cũng có thể đổi.

1. Start lab, chép lại credentials (mục 3.1), chạy `aws sts get-caller-identity`.
2. Chạy `playbooks/infra.sh sg`: thêm IP public hiện tại vào Security Group và ghi lại `hosts.env` với IP mới.
3. `playbooks/infra.sh ssh` để vào controller, `ssh victim` để vào victim.
4. Không chạy lại provision hay setup chỉ vì lab đã End/Start. Có thể chạy `verify.sh final` để kiểm hệ thống.

Nếu `infra.sh` không dùng được, khôi phục bằng tay:

```bash
aws ec2 describe-instances --region us-east-1 \
    --filters Name=instance-state-name,Values=running \
    --query 'Reservations[].Instances[].{Name:Tags[?Key==`Name`]|[0].Value,ID:InstanceId,Public:PublicIpAddress,Private:PrivateIpAddress}' \
    --output table
aws ec2 authorize-security-group-ingress --region us-east-1 --group-id <sg-id> \
    --protocol tcp --port 22 --cidr "$(curl -4fsS https://api.ipify.org)/32"
ssh -i ~/.ssh/cis-benchmark.pem -o IdentitiesOnly=yes ubuntu@<controller-public-ip>
```

Không mở TCP 22 cho `0.0.0.0/0`. Sau khi harden, victim chỉ nghe SSH trên private IP và chỉ nhận SSH từ controller, nên luôn vào victim qua controller.

Nếu controller mất key vào victim (ví dụ dựng lại controller), chạy `infra.sh deploy` khi victim chưa harden; nếu victim đã harden, dùng EC2 Instance Connect hoặc Session Manager để thêm `~/.ssh/cis-controller.pub` của controller vào `~/.ssh/authorized_keys` của victim.

Trước khi End lab, lưu báo cáo vào `evidence/`. Không terminate EC2 hay chạy `infra.sh destroy` nếu còn cần dùng tiếp.

## 7. Troubleshooting

| Hiện tượng | Xử lý |
|---|---|
| `ExpiredToken`, `UnauthorizedOperation` | Lab chưa Running hoặc credentials cũ. Chép lại cả ba trường, thử `aws ec2 describe-instances`. |
| SSH vào controller timeout | Kiểm tra EC2 Running, chạy `infra.sh sg` để cập nhật IP local và public IP mới. |
| `setup.sh` báo phải chạy trên controller | `hosts.env` sai hoặc cũ. Chạy lại `infra.sh sg` rồi `infra.sh deploy`. |
| SSH host key thay đổi | Xác minh instance ID trước khi sửa `known_hosts`; đừng bỏ qua cảnh báo khi chưa rõ nguyên nhân. |
| Mất SSH sau 4.1.4 hoặc 5.1.24 | Đợi 5 phút để hẹn giờ tự khôi phục, rồi vào lại và kiểm tra rule UFW/ListenAddress. |
| reaudit trả mã 2 vì còn hẹn giờ | Mở SSH mới từ controller, chạy `cis.sh confirm`, rồi reaudit lại. |
| 3.3.1.x FAIL lại sau khi sửa | Docker bật lại forwarding; kiểm tra `/etc/docker/daemon.json` có `"ip-forward": false` và không còn file sysctl nào đặt giá trị 1. |
| 6.1.2.9 ERROR | Thiếu cert trong `/etc/rsyslog-tls` hoặc AppArmor chặn rsyslog đọc cert. Chạy lại `setup.sh victim`. |
| 6.2.3.30 ERROR | Luật audit đang ở chế độ immutable (`-e 2`); cần reboot để nạp luật mới. |
| 1.2.2.1 báo cần reboot | Chạy `cis.sh confirm` trước, rồi `sudo reboot` victim từ controller. |
| EC2 mới tạo chuyển ngay sang `shutting-down` | Learner Lab chỉ cho chạy tối đa 9 EC2 cùng lúc. Dừng máy không dùng rồi provision lại. |
| Lỗi `$'\r'` khi chạy script | File bị lưu với CRLF trên Windows. Đổi về LF (`sed -i 's/\r$//' <file>`). |

## 8. Phát triển

- Chạy `bash tests/run.sh` trước khi commit: kiểm cú pháp mọi file `.sh`, `shellcheck` nếu có, 28 hàm `audit_*` khớp `controls.csv`, mỗi `fix_*` có `audit_*` tương ứng, và các hàm CSV.
- Thêm mục mới: thêm dòng vào `common/controls.csv`, tạo `audit/<id>.sh` với hàm `audit_<id>` (đặt `DETAIL`, trả 0 PASS, 1 FAIL, khác là ERROR) và `remediation/<id>.sh` với hàm `fix_<id>` nếu sửa được.
- Hàm sửa phải gọi `backup` trước khi đổi file để `restore_rule` khôi phục được.
- Không commit `config.env`, `hosts.env`, key, credentials hay thư mục `reports/`.

Tài liệu tham khảo: *CIS Ubuntu Linux 24.04 LTS Benchmark v2.0.0*, Center for Internet Security.
