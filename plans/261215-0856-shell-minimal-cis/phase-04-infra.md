---
phase: 4
title: "playbooks/infra.sh"
status: completed
blockedBy: [1]
---

# Phase 04: playbooks/infra.sh (chạy ở local WSL)

## Thay cho

`provision.yml`, `update_security_group.yml`, `setup_controller.yml`, `destroy.yml`, `roles/provision`, `roles/setup_controller`, `scripts/cis_commands.sh`, `scripts/network_info.sh`, `scripts/bootstrap.sh`.

Dùng AWS CLI thay module `amazon.aws` và boto3. Giữ tên máy, tag `Project`, `Name`, `Role` và tên SG như cũ, để dùng tiếp được cặp EC2 đang có.

## Lệnh

| Lệnh | Việc làm |
|---|---|
| `infra.sh provision` | Kiểm có đủ `aws ssh scp git curl`. Lấy `MY_PUBLIC_IP`. Chạy `aws sts get-caller-identity`. Tìm AMI Ubuntu 24.04 mới nhất của Canonical. Tạo hoặc dùng lại SG (SSH 22 từ `MY_PUBLIC_IP/32`; TCP 22 và 6514 giữa các máy cùng SG). Với controller và victim: dùng lại EC2 đang chạy cùng tag, không có thì `run-instances` (gp3 20 GiB). Chờ running, chờ SSH. Ghi `hosts.env` quyền 600. Cuối cùng gọi `deploy`. |
| `infra.sh sg` | Thêm SSH 22 từ `MY_PUBLIC_IP/32` nếu chưa có. Không xóa rule cũ (giống `purge_rules: false`). Thay `cis-refresh`. |
| `infra.sh deploy` | `git archive HEAD` rồi scp lên controller `~/cis`. Trên controller: tạo `~/.ssh/cis-controller` nếu chưa có. Đưa public key vào `authorized_keys` của victim (qua key local, chỉ làm được khi victim chưa harden), ghi host key victim vào `known_hosts` của controller. Từ controller chép `~/cis` sang victim. Kiểm `ssh victim sudo -n true`. |
| `infra.sh ssh [victim]` | SSH vào controller, hoặc qua controller vào victim (`-J`). Thay `cis-connect`. |
| `infra.sh destroy [--with-sg]` | Liệt kê EC2 theo tag Project, bắt gõ `yes` mới terminate. `--with-sg` xóa SG sau khi máy đã terminated. |

Không mở SSH cho `0.0.0.0/0`. Không tắt kiểm tra host key.

## Kiểm tra

- `bash -n`, `shellcheck -S warning`.
- `infra.sh provision` khi cặp EC2 đang có phải báo dùng lại, không tạo mới.
- `infra.sh sg` chạy hai lần không báo lỗi trùng rule.
- Không chạy `destroy` khi kiểm thử.
