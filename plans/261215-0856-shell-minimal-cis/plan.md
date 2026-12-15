---
title: "Rút gọn repo CIS: Ansible sang shell, giữ đủ chức năng, 28/28 PASS"
description: "Bỏ phần lặp và phần dựng sẵn của Ansible, gom 4 role member thành code theo chương CIS, 4 playbook bash, báo cáo CSV."
status: completed
priority: P1
branch: refactor/shell-minimal
tags: [cis, bash, refactor]
created: 2026-12-15
---

# Rút gọn repo CIS sang shell script

## Yêu cầu gốc

1. Đổi Ansible sang sh, rút gọn hết mức nhưng vẫn PASS đủ 28/28.
2. Cấu trúc chỉ còn kiểu `playbooks/`, `common/`, `audit/`..., không chia theo member.
3. Dùng vòng CIS cũ.
4. Báo cáo xuất CSV ngắn, có hàm xuất.
5. Comment vừa đủ để giải thích được.

Rút gọn nghĩa là bỏ phần lặp, phần dựng sẵn cho Ansible và phần phòng thủ thừa. Không bỏ chức năng nào của vòng cũ, không bỏ lớp an toàn nào thật sự bảo vệ máy.

## Quyết định đã chốt

| Câu hỏi | Quyết định |
|---|---|
| Vòng CIS | Như lần chạy thật 14/12: provision, setup (PKI, logging, app, firewall), verify initial, audit, remediation, manual, re-audit, verify final. |
| Nơi chạy | `infra.sh` ở local; `setup.sh` và `verify.sh` ở controller (đẩy phần victim qua SSH như Ansible cũ); `cis.sh` chạy thẳng trên victim. |
| 8 mục Manual | Script tự chấm theo điều kiện ghi trong code, bằng chứng lưu thành file. |
| Báo cáo | CSV, hàm `export_csv` và `compare_csv`. |

## Bỏ gì, giữ gì

**Bỏ được vì là phần dựng của Ansible hoặc trùng lặp:**

- 3 file yml cho mỗi mục (`_check`, `_audit`, `_remediation`, tổng 60 file) chỉ để gọi script và đọc mã thoát. Thay bằng một vòng lặp `run_rules`.
- `roles/common/tasks/*` và `callback_plugins/cis_report.py`, vốn chỉ dùng để ghi kết quả, kiểm số lượng theo member, in bảng và xuất JSON. Thay bằng `record`, `summary`, `export_csv`.
- Các script giống hệt nhau, chỉ khác tên: 1.1.1.1 đến 1.1.1.3 (3 bản 386 dòng), 3.3.1.1 đến 3.3.1.3, 7.1.1 đến 7.1.3, 6.1.2.1 và 6.1.2.8. Gộp mỗi nhóm thành một hàm có tham số.
- Móc giả lập dùng để test (`CIS_TEST_ROOT`, `CIS_SYSCTL_BIN`...) cùng 5 file test dựa vào chúng.
- Cơ chế buộc kết luận Manual vào máy: `manual.py`, `init_manual_results.py`, YAML kết quả, `target.json`, sha256. Thay bằng tự chấm, vì bằng chứng và kết luận sinh trong cùng một lần chạy trên cùng máy.
- Kiểm tra đích của Ansible (inventory phải đúng 1 host, IP khớp...). Thay bằng một dòng: `cis.sh` từ chối chạy trên máy đang giữ IP của controller.
- Bộ phân tích tự viết quá mức cần: awk mô phỏng shell cho TMOUT (khoảng 2.200 dòng), parser Python cho rsyslog (878 dòng), Python mô phỏng luật UFW để kiểm trước (khoảng 400 dòng). Thay bằng cách kiểm của chính CIS Benchmark, cộng thêm các bẫy đã biết từ vulnmon (xem phase 02).
- venv Ansible, `bootstrap.sh`, `requirements.*`, `ansible.cfg`, `group_vars`, `inventory`.

**Giữ, chỉ viết gọn lại:**

- Đủ 28 mục, mỗi mục có audit; mục nào có thể tự sửa thì có remediation.
- Sao lưu trước khi sửa, kiểm lại sau khi sửa, bỏ qua mục đã PASS.
- Biến phê duyệt cho các thay đổi nguy hiểm: UFW, SSH, TLS, sửa Manual.
- Hẹn giờ tự khôi phục khi sửa UFW và SSH.
- `sshd -t` và `rsyslogd -N1` trước khi restart.
- Xử lý ssh.socket của Ubuntu 24.04.
- Khóa sysctl liên kết (ip_forward với all.forwarding) và thứ tự nạp file sysctl.
- Docker `"ip-forward": false`: đây là lý do thật khiến 3.3.1.x FAIL ngày 14/12.
- AppArmor local cho rsyslog đọc cert.
- mTLS hai chiều.
- Thứ tự sửa mạng sau cùng.
- Tạo hạ tầng AWS, PKI, receiver, Nginx, demo WordPress tùy chọn, verify initial và final, dry-run khi sửa Manual.

## Cấu trúc đích

```text
repo/
├── README.md
├── config.env.example     # thay group_vars/aws.yml + inventory
├── playbooks/
│   ├── infra.sh           # local:      provision | sg | deploy | ssh | destroy
│   ├── setup.sh           # controller: controller | victim [--demo] | all
│   ├── cis.sh             # victim:     audit | remediate | manual [--dry-run] | reaudit | confirm | all
│   └── verify.sh          # controller: initial | final
├── common/
│   ├── lib.sh             # record, run_rules, summary, backup, arm_rollback, need_approval
│   ├── report.sh          # export_csv, compare_csv
│   └── controls.csv       # id, level, type, title
├── audit/                 # theo chương CIS, mỗi mục một hàm audit_<id>
│   ├── 1-initial-setup.sh
│   ├── 2-services.sh
│   ├── 3-network.sh
│   ├── 4-firewall.sh
│   ├── 5-access.sh
│   ├── 6-logging.sh
│   └── 7-maintenance.sh
├── remediation/           # cùng tên file, mỗi mục một hàm fix_<id>
├── files/                 # nginx.conf, docker daemon.json, rsyslog receiver, demo compose
├── tests/run.sh
├── docs/                  # report/ và presentation/ chuyển vào
└── evidence/              # giữ nguyên
```

## Đối chiếu 15 playbook cũ

| Cũ | Mới |
|---|---|
| provision, update_security_group, setup_controller, destroy | `infra.sh provision / sg / deploy / destroy` |
| setup_pki, setup_logging | `setup.sh controller` |
| setup_victim, setup_application, setup_firewall | `setup.sh victim [--demo]` |
| audit, re_audit, evidence | `cis.sh audit`, `cis.sh reaudit` (bằng chứng Manual ghi trong lúc audit) |
| remediation, manual_remediation | `cis.sh remediate`, `cis.sh manual` |
| verify_application, demo-verify.sh | `verify.sh initial / final` |
| cis_commands.sh, network_info.sh (`cis-refresh`, `cis-connect`) | `infra.sh sg`, `infra.sh ssh` |
| dashboard.py | `compare_csv` |

## Vòng CIS

```text
[local]      infra.sh provision            # SG, 2 EC2, rồi tự deploy repo lên controller và victim
[controller] setup.sh all                  # PKI + receiver; victim: gói nền, Docker/Nginx, rule UFW (chưa bật)
[controller] verify.sh initial
[victim]     cis.sh audit                  # reports/audit-<time>.csv + reports/evidence-<time>/
[victim]     cis.sh remediate              # reports/remediation-<time>.csv
[victim]     cis.sh confirm                # sau khi SSH mới từ controller vào được
[victim]     cis.sh manual --dry-run, rồi cis.sh manual
[victim]     cis.sh reaudit                # reports/reaudit-<time>.csv + compare-<time>.csv
[controller] verify.sh final               # reports/verify-final-<time>.csv
```

## CSV

| File | Cột |
|---|---|
| audit, reaudit, remediation | `id,level,type,status,detail` |
| compare | `id,before,after` |
| verify | `check,status,detail` |

Status: PASS, FAIL, ERROR khi audit; FIXED, SKIP, FAIL, ERROR khi sửa. `detail` là một câu ngắn.

## Phases

| # | Phase | Phụ thuộc |
|---|---|---|
| 1 | [Khung, common/, config](phase-01-skeleton-and-common.md) | - |
| 2 | [Audit 28 mục, cis.sh audit và reaudit](phase-02-audit.md) | 1 |
| 3 | [Remediation, cis.sh remediate, manual, confirm](phase-03-remediation.md) | 2 |
| 4 | [infra.sh](phase-04-infra.md) | 1 |
| 5 | [setup.sh và verify.sh](phase-05-setup-verify.md) | 1 |
| 6 | [Dọn Ansible, tests, README](phase-06-cleanup-readme.md) | 2-5 |
| 7 | [Kiểm thử 28/28](phase-07-test.md) | 6 |

## Tiêu chí hoàn thành

1. Mọi chức năng trong bảng đối chiếu gọi được bằng lệnh mới.
2. Trên victim có cài vulnmon, audit ra FAIL ở các mục vulnmon phá. Sau remediate, manual và reaudit thì đạt 28/28 PASS, 0 ERROR.
3. `verify.sh final` toàn PASS, có marker log đến controller.
4. Không còn Ansible, không còn thư mục hay biến theo member, không còn script trùng nội dung.
5. Mỗi hàm audit có comment "CIS yêu cầu gì, PASS khi nào". Mỗi hàm fix có comment "sửa gì, sao lưu ở đâu".

## Rủi ro

| Rủi ro | Cách giảm |
|---|---|
| UFW hoặc ListenAddress làm mất SSH | Phê duyệt riêng; thêm rule cho phép trước khi chặn; hẹn giờ khôi phục 5 phút; `cis.sh confirm`. |
| Quên `confirm` làm máy tự quay về FAIL sau 5 phút | `reaudit` cảnh báo và trả mã lỗi nếu còn hẹn giờ khôi phục đang chờ. |
| Audit đơn giản chấm sai | Mỗi audit bám đúng cách kiểm của CIS và các bẫy vulnmon đã ghi; thử trên victim có vulnmon. |
| Mất bản Ansible | Làm trên nhánh `refactor/shell-minimal`, `main` giữ nguyên. |

## Câu hỏi chưa giải quyết

Đã chốt khi chạy `--auto` (15/12/2026):

1. Comment trong code viết không dấu như repo cũ; README viết có dấu.
2. Đồng ý, đã làm. Để đạt 28/28 trên victim có vulnmon, `cis.sh manual` cần thêm hai việc mà bản cũ làm bằng tay: bỏ SUID ở file không thuộc gói nào (7.1.13), và dừng dịch vụ nghe ngoài danh sách cho phép (2.1.4). Cả hai đều có dry-run và cần phê duyệt. Đồng ý không?
