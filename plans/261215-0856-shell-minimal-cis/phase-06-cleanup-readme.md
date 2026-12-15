---
phase: 6
title: "Dọn Ansible, tests, README"
status: completed
blockedBy: [2, 3, 4, 5]
---

# Phase 06: Dọn Ansible, tests, README

## Dọn

1. `git rm -r` các file và thư mục sau:
   - `ansible.cfg`, `playbooks/*.yml`, `roles`, `callback_plugins`
   - `group_vars`, `host_vars`, `inventory`
   - `requirements.txt`, `requirements.yml`, `scripts`, `controls.csv`, `tests/*`
2. `git mv report docs/report` và `git mv presentation docs/presentation`. Không sửa nội dung báo cáo và slide.
3. Giữ nguyên `evidence/`.

## tests/run.sh

1. `bash -n` cho mọi file `.sh`.
2. `shellcheck -S warning` nếu máy có cài.
3. 28 hàm `audit_*` khớp id trong `controls.csv`; mỗi hàm `fix_*` có hàm `audit_*` tương ứng.
4. `export_csv` và `compare_csv` cho đúng kết quả trên dữ liệu mẫu, có dấu phẩy và dấu ngoặc kép trong `detail`.

## README

1. Giới thiệu, bảng 28 mục: id, level, type, điều kiện PASS một câu (lấy từ phase 02).
2. Cấu trúc thư mục và bảng đối chiếu 15 playbook cũ.
3. Chuẩn bị: `config.env`, AWS credentials, key SSH.
4. Vòng CIS: từng lệnh theo thứ tự ở plan.md, biến phê duyệt, hẹn giờ khôi phục và `confirm`.
5. Đọc CSV.
6. Khôi phục phiên Learner Lab và SSH, rút gọn từ mục 15 đến 17 cũ.
7. Troubleshooting: giữ các dòng còn đúng (credentials hết hạn, IP đổi, host key, giới hạn 9 EC2), bỏ các dòng chỉ dành cho Ansible.

## Kiểm tra

- `tests/run.sh` qua.
- `git grep -n -i member` không còn kết quả trong code.
- Không còn file `.yml` của Ansible.
