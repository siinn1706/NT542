---
phase: 1
title: "Khung, common/, config"
status: completed
---

# Phase 01: Khung, common/, config

## Thay cho

`roles/common/tasks/*` (init, record_result, report, summary, report_remediation, summary_remediation, validate_members, manual), `callback_plugins/cis_report.py`, `group_vars/aws.yml.example`, `inventory/hosts.ini.example`, `controls.csv`.

## common/lib.sh

| Hàm | Việc làm |
|---|---|
| `need_root` | Thoát nếu không chạy bằng root. |
| `record ID STATUS DETAIL` | Lưu một dòng kết quả vào mảng và in một dòng màu ra màn hình. |
| `run_rules PREFIX [ID]` | Đọc id trong `controls.csv`, đổi `1.1.1.1` thành hàm `PREFIX_1_1_1_1`, gọi hàm rồi `record`. Hàm trả 0 là PASS, 1 là FAIL, mã khác hoặc thiếu hàm là ERROR. Hàm đặt biến `DETAIL` để giải thích. |
| `summary` | In số PASS, FAIL, ERROR (hoặc FIXED, SKIP) và tỉ lệ PASS trên 28. Trả mã 0, 1 hoặc 2 như quy ước cũ. |
| `backup FILE...` | Chép vào `/var/backups/cis/<run>/` giữ nguyên cây thư mục, mỗi file một lần trong một lượt chạy. |
| `arm_rollback NAME CMD` / `cancel_rollback` | `systemd-run --unit=cis-rollback-NAME --on-active=5min`; hủy bằng `systemctl stop`. Từ chối nếu đã có hẹn giờ cùng tên. |
| `need_approval VAR` | Trả 1 và đặt `DETAIL=not_approved` nếu biến chưa là `true`. |
| `my_ip` | IP private của victim, lấy bằng `ip -4 route get $CONTROLLER_IP` (trường `src`). |

## common/report.sh

| Hàm | Việc làm |
|---|---|
| `export_csv FILE` | Ghi header `id,level,type,status,detail`, lấy level và type từ `controls.csv`, đặt `detail` trong ngoặc kép (nhân đôi dấu ngoặc kép bên trong), quyền 600. |
| `compare_csv BEFORE AFTER OUT` | Ghép theo id thành `id,before,after`. |
| `latest_csv PREFIX` | Trả file CSV mới nhất theo tiền tố, dùng cho `reaudit` để tìm audit trước. |

## common/controls.csv

Cột `id,level,type,title`. Bỏ cột `member` và cột `check` (diễn giải nằm trong comment của hàm audit).

## config.env.example

```bash
# AWS (infra.sh)
AWS_REGION=us-east-1
AWS_KEY_NAME=nt542
SSH_KEY=~/.ssh/cis-benchmark.pem
PROJECT=cis-benchmark
SG_NAME=cis-benchmark-sg
INSTANCE_TYPE=t3.small
CONTROLLER_NAME=cis-controller
VICTIM_NAME=cis-victim
# Mạng (infra.sh ghi IP thật vào hosts.env)
TLS_PORT=6514
SSH_PORT=22
DNS_SERVER=              # trống = lấy từ resolvectl
# CIS
ALLOWED_LISTEN="22/tcp 68/udp"   # 2.1.4: cổng được nghe ngoài loopback
TMOUT_VALUE=900
CIS_APPROVE_TLS=false
CIS_APPROVE_UFW=false
CIS_APPROVE_SSH=false
CIS_APPROVE_MANUAL_FIX=false
```

`hosts.env` (do `infra.sh` sinh, gitignore): `CONTROLLER_PUBLIC_IP`, `CONTROLLER_IP`, `VICTIM_PUBLIC_IP`, `VICTIM_IP`, instance ID.

`ALLOWED_LISTEN` lấy từ bằng chứng 2.1.4 ngày 14/12: ngoài loopback chỉ có sshd `172.31.37.96:22` và DHCP `ens5:68`.

## Các bước

1. Trong `D:/NT542/repo`, tạo nhánh `refactor/shell-minimal` từ `main`.
2. Viết các file trên và thêm `.gitignore` cho `config.env`, `hosts.env`, `reports/`.
3. Thử `run_rules`, `export_csv` và `compare_csv` bằng hai hàm audit giả.

## Kiểm tra

- `bash -n`, `shellcheck -S warning`.
- CSV mở đúng cột trong Excel, kể cả khi `detail` có dấu phẩy và dấu ngoặc kép.
