---
phase: 7
title: "Kiểm thử 28/28"
status: completed
blockedBy: [6]
---

# Phase 07: Kiểm thử 28/28

## Bước 1: container Ubuntu 24.04 có systemd (máy cá nhân)

Người dùng tự mở Docker Desktop từ Start menu, không mở từ shell của Claude.

1. Dựng container `ubuntu:24.04` có systemd, chép repo vào.
2. Cài vulnmon: `HOLES` gồm mọi lỗ trừ những lỗ cần kernel module thật.
3. Chạy `cis.sh audit`: các mục vulnmon phá phải FAIL.
4. Chạy `cis.sh remediate`, `cis.sh manual`, `cis.sh reaudit`.

Container không thử trọn được module kernel (1.1.1.x), UFW, ssh.socket và TLS tới controller. Các mục này kiểm ở bước 2.

## Bước 2: cặp EC2

Cần Learner Lab đang chạy và credentials mới do người dùng dán vào `C:\Users\triho\.aws\credentials`.

1. `infra.sh sg`, rồi `infra.sh deploy` vào thư mục mới `~/cis`. Không ghi đè thư mục Ansible cũ trên controller.
2. Victim hiện đã harden bằng bản Ansible, nên audit đầu sẽ PASS gần hết. Cài vulnmon trên victim để có vòng FAIL rồi FIXED, hoặc dựng victim mới (giới hạn 9 EC2).
3. Chạy vòng CIS đúng thứ tự trong plan.md, bật đủ 4 biến phê duyệt.
4. Chép `reports/*.csv` về `D:/NT542/evidence/run-<ngày>/`.

## Đạt khi

- `reaudit-*.csv` có 28 dòng PASS.
- `compare-*.csv` cho thấy các mục bị phá đi từ FAIL sang PASS.
- `verify-final-*.csv` toàn PASS.

## Không đạt thì

Đọc `detail` trong CSV, đối chiếu điều kiện ở phase 02 và 03, sửa hàm tương ứng, chạy lại `cis.sh audit <id>`.

## Kết quả 15/12/2026

- Bước 1 chưa chạy: Docker Desktop không mở trên máy local.
- Bước 2 chạy trên cặp `cis-controller` và `cis-victim-test` (victim chính `cis-victim` không bị đụng). Không tìm thấy vulnmon nên dùng một script phá thử tương đương (sysctl, quyền file, gói hold, dịch vụ nghe 0.0.0.0:8888, UFW allow outgoing, nologin, TMOUT=0, journald, forward log không TLS, luật audit lệch, file SUID lạ, tắt rsyslog, bỏ ListenAddress).
- audit: 4/28 PASS. remediate: 16 FIXED, 4 SKIP. manual: lần đầu 2.1.4 ERROR do `systemctl mask` không ghi đè được unit trong `/etc/systemd/system`; đã sửa bằng `mask_unit` và chạy lại thành FIXED.
- reaudit: 28/28 PASS, 0 ERROR. compare: 24 mục FAIL sang PASS. verify final: 10/10 PASS, marker log tới controller.
- Báo cáo: [evidence/run-20261215](../../evidence/run-20261215).
