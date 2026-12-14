# NT542 · CIS Benchmark Automation

Phát triển từ [CIS-Benchmark-Ubuntu-24.04](https://github.com/UniVniLo5c6/CIS-Benchmark-Ubuntu-24.04/tree/0dfd3fe357743a845ad30bcadb59732d0490d953). Bộ tiêu chí trong repo này bám theo phân công NT542.

Tự động hóa Audit, Remediation và Re-audit theo **CIS Ubuntu Linux 24.04 LTS Benchmark v2.0.0** bằng Ansible trên AWS Academy Learner Lab.

> [!IMPORTANT]
> Project có 28 chỉ tiêu được chọn, không phải toàn bộ CIS Benchmark. Workflow CIS đã vượt qua Smoke Test trên Victim Test đã được harden. Quy trình Provision và Setup tích hợp trên EC2 sạch vẫn cần kiểm thử thực tế. Không chạy các lệnh Setup hoặc Destroy trên môi trường Development/Smoke đang sử dụng.

## Mục lục

- [1. Phạm vi](#1-phạm-vi)
- [2. Kiến trúc](#2-kiến-trúc)
- [3. Cấu trúc project](#3-cấu-trúc-project)
- [4. Yêu cầu môi trường](#4-yêu-cầu-môi-trường)
- [5. Cài đặt và Bootstrap](#5-cài-đặt-và-bootstrap)
- [6. Cấu hình local](#6-cấu-hình-local)
- [7. Quản lý hạ tầng AWS](#7-quản-lý-hạ-tầng-aws)
- [8. Setup ứng dụng và logging](#8-setup-ứng-dụng-và-logging)
- [9. Workflow CIS](#9-workflow-cis)
- [10. Manual Assessment](#10-manual-assessment)
- [11. Hướng dẫn thành viên](#11-hướng-dẫn-thành-viên)
- [12. Git Workflow](#12-git-workflow)
- [13. Quy ước phát triển và bảo mật](#13-quy-ước-phát-triển-và-bảo-mật)
- [14. Kết quả kiểm thử](#14-kết-quả-kiểm-thử)
- [15. Khôi phục phiên AWS](#15-khôi-phục-phiên-aws)
- [16. Troubleshooting](#16-troubleshooting)
- [17. Khôi phục SSH thủ công](#17-khôi-phục-ssh-thủ-công)

## 1. Phạm vi

| Nội dung | Giá trị |
|---|---|
| Benchmark | CIS Ubuntu Linux 24.04 LTS v2.0.0 |
| Thành viên | 4 |
| Chỉ tiêu được chọn | 28 |
| Automated | 20 (5 mỗi thành viên) |
| Manual | 8 (2 mỗi thành viên) |
| Mục tiêu Final | 28/28 PASS, có minh chứng kiểm tra |

| Thành viên | Nhóm chức năng | Automated rule ID | Manual rule ID |
|---|---|---|---|
| Member 1 | Baseline | 1.1.1.1, 1.1.1.2, 1.1.1.3, 1.2.1.4, 1.5.2 | 1.2.2.1, 6.2.3.30 |
| Member 2 | Network / Remote Access | 3.3.1.1, 3.3.1.2, 3.3.1.3, 4.1.4, 5.1.24 | 2.1.4, 3.1.1 |
| Member 3 | File / Account | 5.4.3.1, 5.4.3.2, 7.1.1, 7.1.2, 7.1.3 | 7.1.13, 1.1.1.11 |
| Member 4 | Logging | 6.1.1.1.1, 6.1.2.1, 6.1.2.2, 6.1.2.8, 6.1.2.9 | 6.1.1.1.4, 6.1.1.1.5 |

Xem [controls.csv](controls.csv) để đối chiếu 20 mục L1 và 8 mục L2 theo phân công môn học. Mỗi nhóm có 5 mục tự động và 2 mục thủ công.

## 2. Kiến trúc

```mermaid
flowchart TD
    G[GitHub · siinn1706/NT542]
    M[Máy cá nhân các thành viên]
    L[Local Ubuntu / WSL - quản lý AWS]
    A[AWS API]
    C[EC2 Controller - Ansible / TLS receiver]
    V[EC2 Victim - Ubuntu 24.04 / Docker / Nginx]
    G --> M
    G --> L
    L -->|AWS API| A
    L -->|SSH public IP / phân phối source| C
    M -.->|SSH sau khi được cấp quyền| C
    C -->|SSH private IP TCP 22| V
    V -->|TLS Syslog TCP 6514| C
```

- **Local (WSL/Ubuntu):** quản lý hạ tầng AWS, source code, Git và phân phối code lên Controller.
- **Controller:** thực thi Ansible CIS qua private IP của Victim; nhận log TLS. Source mặc định tại `~/projects/cis-benchmark-unified`.
- **Victim:** đối tượng CIS, chạy Docker/Nginx. Nginx phục vụ HTTP trên `127.0.0.1:8080`; không yêu cầu mở cổng HTTP public.
- **GitHub:** lưu source code dùng chung. Git không tự động triển khai code lên Controller. Cần trưởng nhóm điều phối việc phân phối và phiên bản chạy.
- Thành viên phát triển trên máy cá nhân; thực thi CIS trên Controller sau khi được cấp quyền. Cơ chế tài khoản riêng và đồng bộ cho cả nhóm chưa được kiểm thử; không mặc định bốn người đã có quyền truy cập.

Hạ tầng dự kiến gồm hai EC2 Ubuntu 24.04 LTS, `t3.small`, ổ 20 GiB gp3, region `us-east-1`. Victim Test là máy bổ sung dùng cho Development/Smoke, không phải máy Final sạch.

## 3. Cấu trúc project

```text
cis-benchmark-unified/
├── README.md
├── .gitignore
├── ansible.cfg
├── requirements.txt
├── requirements.yml
├── callback_plugins/cis_report.py
├── group_vars/aws.yml.example
├── host_vars/
├── inventory/hosts.ini.example
├── playbooks/
│   ├── provision.yml
│   ├── update_security_group.yml
│   ├── destroy.yml
│   ├── setup_victim.yml
│   ├── setup_controller.yml
│   ├── setup_application.yml
│   ├── setup_pki.yml
│   ├── setup_logging.yml
│   ├── setup_firewall.yml
│   ├── audit.yml
│   ├── remediation.yml
│   ├── re_audit.yml
│   ├── evidence.yml
│   ├── manual_remediation.yml
│   └── verify_application.yml
├── roles/
│   ├── common/
│   ├── member1/ ... member4/
│   ├── provision/
│   ├── setup_controller/
│   ├── setup_victim/
│   ├── setup_application/
│   ├── setup_firewall/
│   ├── setup_pki/
│   ├── setup_pki_client/
│   └── setup_logging/
├── scripts/
│   ├── bootstrap.sh
│   ├── cis_commands.sh
│   ├── cis_controller_commands.sh
│   ├── dashboard.py
│   ├── demo-setup.sh
│   ├── demo-verify.sh
│   ├── init_manual_results.py
│   ├── manual.py
│   └── network_info.sh
├── tests/
└── reports/
```

`group_vars/aws.yml`, `inventory/hosts.ini`, file Manual kết quả, log và code Development riêng là dữ liệu local, không phải source cần commit. `setup_controller` phân phối tập con code CIS/Setup lên Controller và sinh Inventory, không yêu cầu clone GitHub trực tiếp trên EC2.

## 4. Yêu cầu môi trường

| Thành phần | Phiên bản / yêu cầu |
|---|---|
| Local | Ubuntu 22.04 LTS (WSL2, VM, dual boot hoặc native) |
| Local Python | 3.10 |
| EC2 | Ubuntu 24.04 LTS |
| Ansible Core | 2.17.14 |
| amazon.aws | 9.5.2 |
| boto3 / botocore | 1.44.12 / 1.44.12 |
| AWS CLI | Cài sẵn và truy cập được bằng lệnh `aws` |
| SSH | OpenSSH, xác minh host key |

Các phiên bản được giữ để đồng nhất môi trường lab; Ansible Core 2.17 là nhánh cũ không còn được hỗ trợ. Không tự nâng phiên bản trong quá trình kiểm thử chung. Không dùng project lab này nguyên trạng cho production.

## 5. Cài đặt và Bootstrap

Nếu chưa có Ubuntu, có thể cài WSL2 từ PowerShell Administrator:

```powershell
wsl --install -d Ubuntu-22.04
wsl -l -v
```

Trong Ubuntu:

```bash
sudo apt update
sudo apt install -y python3 python3-pip python3-venv git openssh-client curl ca-certificates tar tree nano
```

Cài AWS CLI theo hướng dẫn chính thức nếu máy quản lý AWS chưa có: <https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html>.

Sau khi repo được tạo và cấp quyền, clone vào filesystem Linux:

```bash
mkdir -p ~/projects
cd ~/projects
git clone https://github.com/siinn1706/NT542.git cis-benchmark-unified
cd cis-benchmark-unified
mkdir -p ~/.venvs
bash scripts/bootstrap.sh
source ~/.venvs/ansible/bin/activate
source scripts/cis_commands.sh
```

Bootstrap kiểm tra dependency, tạo/tái sử dụng venv, cài Python requirements và Ansible collection, kiểm tra môi trường và 8 Manual template. Bootstrap chưa được kiểm thử từ một bản clone sạch. Có thể đặt `CIS_VENV` trước khi bootstrap/source helper để dùng venv riêng; mặc định `~/.venvs/ansible`.

```bash
ansible --version
ansible-galaxy collection list amazon.aws
PAGER=cat ansible-config dump --only-changed
```

## 6. Cấu hình local

### 6.1. AWS Credentials (người quản lý hạ tầng)

Start Learner Lab, lấy credentials của phiên hiện tại qua AWS Details. Lưu bên ngoài repository:

```bash
mkdir -p ~/.aws
chmod 700 ~/.aws
nano ~/.aws/credentials
chmod 600 ~/.aws/credentials
```

```ini
[default]
aws_access_key_id = YOUR_ACCESS_KEY
aws_secret_access_key = YOUR_SECRET_KEY
aws_session_token = YOUR_SESSION_TOKEN
```

Nếu shell đang giữ credentials cũ, bỏ các biến đó trước khi kiểm tra:

```bash
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_SECURITY_TOKEN
aws sts get-caller-identity
aws ec2 describe-instances --region us-east-1 \
  --query 'Reservations[].Instances[].[Tags[?Key==`Name`]|[0].Value,State.Name,PublicIpAddress,PrivateIpAddress]' \
  --output table
```

STS thành công không đảm bảo có quyền EC2. Không chia sẻ credentials giữa các thành viên.

### 6.2. SSH key

Người quản lý dùng key phù hợp với EC2 key pair `vockey`, lưu tại `~/.ssh/cis-benchmark.pem` theo cấu hình hiện tại. Không tạo key mới rồi mặc định có thể dùng cho EC2 cũ.

```bash
chmod 700 ~/.ssh
chmod 600 ~/.ssh/cis-benchmark.pem
```

Controller có key riêng `~/.ssh/cis-controller` để kết nối Victim, được role `setup_controller` thiết lập. Không tải private key này về máy thành viên. Kiểm tra host key qua nguồn tin cậy, không tắt host key checking.

Khuyến nghị cấp public key riêng cho từng thành viên, không phân phối chung private key. Cấu hình quyền thành viên cần được trưởng nhóm hoàn tất trước khi sử dụng.

### 6.3. AWS variables và Inventory

```bash
cp -n group_vars/aws.yml.example group_vars/aws.yml
chmod 600 group_vars/aws.yml
nano group_vars/aws.yml
```

Điền VPC ID, Subnet ID, VPC CIDR, AZ phù hợp, region, key pair và các tham số hạ tầng. Mặc định tên `cis-controller`, `cis-victim`, project tag `cis-benchmark`; `network_info.sh` hiện sử dụng cố định các tên này và `us-east-1`. Nếu thay tên/region, phải đồng bộ helper trước khi dùng.

Khi Provision, Inventory local được sinh tự động. Khi dùng hạ tầng đã tồn tại, có thể dùng Inventory local đã xác minh hoặc điền các placeholder private IP trong mẫu:

```bash
cp -n inventory/hosts.ini.example inventory/hosts.ini
chmod 600 inventory/hosts.ini
nano inventory/hosts.ini
```

Inventory local dùng public IP để quản lý EC2; Inventory Controller dùng private IP của Victim. Không copy Inventory local sang Controller để chạy CIS.

Với hạ tầng đã chạy, load helper và cập nhật IP:

```bash
source scripts/cis_commands.sh
source scripts/network_info.sh
ansible-inventory -i inventory/hosts.ini --graph
ansible -i inventory/hosts.ini controller -m debug -a 'var=ansible_host'
ansible -i inventory/hosts.ini controller -m ping
```

Kiểm tra private IP/instance ID với AWS trước khi dùng Inventory cũ. Inventory sinh từ Provision có public IP dự phòng, vì vậy phải cập nhật biến IP mỗi phiên; không dựa vào IP cũ. Không yêu cầu WSL kết nối trực tiếp vào Victim đã harden.

## 7. Quản lý hạ tầng AWS

> [!WARNING]
> Các thao tác Provision, cập nhật SG, Setup và Destroy do người quản lý thực hiện. Không chạy Provision lên project đang có Victim đã harden: code có thể tái sử dụng EC2 cùng tên/tag và gọi các role Setup. Fresh Deployment phải được cô lập, xác minh target, tài nguyên và chi phí trước khi thực hiện.

### 7.1. Provision (quy trình cần kiểm thử trên môi trường sạch)

Từ local, cấu hình AWS variables, credentials và key trước. Chuẩn bị Inventory cho môi trường mới theo hướng dẫn của người quản lý; xác minh lựa chọn VPC/subnet/AMI và không dùng nhầm tài nguyên Development.

```bash
export MY_PUBLIC_IP=$(curl -4fsS --max-time 10 https://api.ipify.org)
echo "$MY_PUBLIC_IP"
ansible-playbook playbooks/provision.yml
```

Provision xác thực quyền, chọn AMI Ubuntu 24.04, cấu hình Security Group, tạo/tái sử dụng EC2, sinh Inventory, chờ SSH, gọi `setup_victim.yml` và `setup_controller.yml`, kiểm tra ping/sudo. Cần xác minh SSH host key khi kết nối EC2 mới. Provision **không** tự chạy Setup Application, PKI, Logging, Firewall hay CIS remediation.

Các entrypoint Setup hạ tầng độc lập (local, chỉ chạy sau khi xác nhận đích phù hợp): `playbooks/setup_victim.yml` và `playbooks/setup_controller.yml`. Setup Controller phân phối code, sinh cấu hình Ansible/Inventory và thiết lập SSH tới Victim. Chưa có quy trình cập nhật source thường xuyên cho cả nhóm được kiểm thử; không dùng lại Setup Controller một cách tùy tiện để cập nhật code trên hệ thống đã harden.

### 7.2. Cập nhật Security Group

Với hạ tầng hiện có:

```bash
source scripts/cis_commands.sh
cis-refresh
cis-connect
```

`cis-refresh` kiểm tra STS, lấy Public IP hiện tại và gọi `update_security_group.yml`; không tự kiểm tra ping Controller. `cis-connect` SSH vào Controller. SG sử dụng `purge_rules: false`, giữ rule cũ khi thêm rule mới. SSH từ local dùng CIDR được cho phép; TCP 22 và 6514 nội bộ giữa EC2 cùng SG. Không mở SSH cho toàn Internet. Public IP cũ phải được rà soát và thu hồi có kiểm soát để không ảnh hưởng thành viên đang làm việc.

### 7.3. Destroy

`playbooks/destroy.yml` là chức năng phá hủy tài nguyên độc lập, không nằm trong workflow Audit/Remediation. Chỉ người quản lý được chạy sau khi xác minh danh sách tài nguyên, backup và được cả nhóm đồng ý. Không chạy để khôi phục kết nối, dừng phiên làm việc hay giải quyết lỗi credentials.

## 8. Setup ứng dụng và logging

> [!WARNING]
> Đây là runbook dự kiến cho Victim/Controller sạch. Các role đã qua kiểm tra cú pháp và đóng gói nhưng chưa qua Fresh Deployment Test. Không chạy khối lệnh này trên Victim Test hoặc Controller đang phục vụ Development. Trước mỗi bước kiểm tra target, backup, quyền SSH và kết quả bước trước. Các biến `*_approved` mặc định false; chỉ bật khi thực sự phê duyệt thao tác tương ứng.

### 8.1. Chuẩn bị Controller

SSH vào Controller đã được provision và kiểm tra, sau đó:

```bash
cd ~/projects/cis-benchmark-unified
source ~/.venvs/ansible/bin/activate
source scripts/cis_controller_commands.sh
ansible-inventory -i inventory/hosts.ini --graph
ansible -i inventory/hosts.ini victim -m ping
ansible -i inventory/hosts.ini victim -b -m command -a whoami
```

Đặt `CIS_TARGET` và `CIS_TARGET_IP` theo đúng tên inventory/private IP đã kiểm chứng; ví dụ với Victim chính:

```bash
export CIS_TARGET=cis-victim
export CIS_TARGET_IP=REPLACE_WITH_VERIFIED_PRIVATE_IP
```

Không dùng giá trị placeholder hoặc IP của Victim Test cho Final. Kiểm tra biến `member4_tls_target`, `member4_tls_peer`, `member4_tls_port` và `member2_sshd_listen_address` trong Inventory Controller. Nhóm `victim` chỉ được chứa một host.

### 8.2. Application

```bash
ansible-playbook -i inventory/hosts.ini playbooks/setup_application.yml \
  -e cis_application_setup_approved=true
```

Role dự kiến cài Docker, cấu hình `ip-forward: false` cho Docker daemon, tạo Nginx container `cis-nginx` dùng host network, restart `unless-stopped`, log driver journald và HTTP localhost 8080. Image `nginx:stable-alpine` là tag có thể thay đổi; cần ghi image digest thực tế khi kiểm thử Final.

### 8.3. PKI và Logging Receiver

```bash
ansible-playbook -i inventory/hosts.ini playbooks/setup_pki.yml \
  -e cis_pki_setup_approved=true
```

```bash
ansible-playbook -i inventory/hosts.ini playbooks/setup_logging.yml \
  -e cis_logging_setup_approved=true
```

PKI tạo CA/server certificate trên Controller và client key trên Victim, ký CSR trên Controller. Logging cấu hình TLS receiver trên Controller, chuẩn bị quyền/AppArmor trên Victim. Các playbook này có nhiều play (localhost và victim), không dùng `--limit` chỉ Victim vì có thể bỏ qua bước localhost.

CA/key lab được lưu local dưới `/etc/cis-log-pki` và `/etc/rsyslog-tls`; không commit. TLS receiver dùng TCP 6514, kiểm tra tên peer; log nhận tại `/var/log/cis-remote/nginx.log`. Sau remediation 6.1.2.9, Victim gửi toàn bộ log (`*.*`), không chỉ log Nginx, nên file này chứa cả log hệ thống; tên file được giữ để không phải cấu hình lại Controller đang chạy. Forwarder CIS trên Victim được cấu hình trong remediation Member 4, không phải Setup Logging Receiver. Cần kiểm thử vòng đời cert/khóa nếu thay máy hoặc IP; không tự tái sử dụng PKI cũ.

### 8.4. Firewall

Xác minh DNS resolver thực tế của Victim, controller private IP và SSH trước. Thay `VERIFIED_DNS_IPV4` trong lệnh bằng địa chỉ DNS đã kiểm tra. Không sao chép IP từ máy khác.

```bash
ansible-playbook -i inventory/hosts.ini playbooks/setup_firewall.yml \
  -e cis_firewall_setup_approved=true \
  -e cis_ufw_dns_server=VERIFIED_DNS_IPV4
```

Role chuẩn bị rule cho SSH từ Controller, TLS tới Controller, DNS, HTTP/HTTPS, NTP và DHCP. Mặc định không bật UFW nếu chưa phê duyệt. Khi đã xác nhận rule và đường quản trị private, người quản lý có thể chạy lại với thêm `-e cis_ufw_enable_approved=true`. Role có cơ chế rollback timer trong nhánh kích hoạt; vẫn cần kiểm tra trên môi trường sạch và có phương án truy cập khẩn cấp. Chính sách outgoing deny/reject là chỉ tiêu Member 2, không mặc định đã đạt sau Setup.

### 8.5. Initial Verification

```bash
cis-verify initial
```

Kiểm tra SSH/sudo, Docker, Internet, HTTP, local journal và TLS handshake. Bỏ kiểm tra marker nhận log từ xa ở giai đoạn initial vì forwarder có thể chưa được remediation. Nếu bất kỳ bước Setup/Verification nào thất bại, dừng, đọc log và sửa lỗi trước Audit.

### Website minh họa trên máy đã có Nginx

Trên Controller, dùng inventory đã kiểm tra với đúng một máy đích. Lệnh sau bật thêm WordPress và MariaDB trên loopback. Cần Docker, đủ bộ nhớ và đĩa. Bước khởi tạo chỉ chạy khi thấy trình cài đặt WordPress và sau khi thử phục hồi bản sao MariaDB thành công.

```bash
ansible-playbook -i inventory/hosts.ini playbooks/setup_application.yml --limit "$CIS_TARGET" \
  -e '{"cis_application_setup_approved":true,"cis_application_require_private_host":true,"cis_demo_stack_enabled":true,"cis_demo_generate_secrets":true,"cis_demo_strict_preflight":true}'
```

Xem Nginx tại 127.0.0.1 cổng 8080 và WordPress cổng 8081 qua phiên SSH chuyển tiếp cổng từ Controller tới Victim. Giữ cổng 13306 của DB trên loopback. Tài khoản khởi tạo nt542admin có mật khẩu ngẫu nhiên chỉ root đọc được tại /etc/cis-demo/wp-admin-password trên Victim. Không đưa tệp này vào repo. Lưu bản sao tại /var/backups/cis-demo và xem các lựa chọn khôi phục bằng `sudo /etc/cis-demo/bin/db-backup-restore.sh --help`. Không xóa volume khi dừng demo.

## 9. Workflow CIS

```mermaid
flowchart TD
    A[Setup / Initial Verification] --> B[Audit]
    B --> C[Remediation Automated]
    C --> D[Manual Assessment / xử lý thủ công]
    D --> E[Re-audit]
    E --> F[Final Application Verification]
    F --> G[Final report]
```

Các lệnh sau chạy trên **Controller**, không chạy từ WSL. Load đúng `scripts/cis_controller_commands.sh`, cấu hình `CIS_TARGET` / `CIS_TARGET_IP` và xác minh inventory. Helper kiểm tra nhóm victim đúng một host, private IP khớp và địa chỉ TLS target thuộc máy đang chạy.

### 9.1. Audit

```bash
mkdir -p reports/run
(
    set -o pipefail
    cis-audit all 2>&1 | tee reports/run/audit.log
)
```

Kiểm tra Summary và từng rule; không dựa riêng vào exit code hoặc nhãn PASS ở bước khởi tạo. Nếu có ERROR, xử lý lỗi trước khi remediation. Manual chưa đánh giá phải là PENDING.

### 9.2. Remediation

```bash
(
    set -o pipefail
    cis-remediate all 2>&1 | tee reports/run/remediation.log
)
```

Thứ tự toàn nhóm: Member 1 → Member 3 → Member 4 → Member 2. Rule đã PASS dự kiến SKIP. Với rule FAIL cần review thay đổi, điều kiện phụ thuộc, backup và phê duyệt các rule có tác động đến SSH, Firewall hoặc TLS.

Các biến phê duyệt của helper (mặc định false):

| Biến môi trường | Cho phép remediation |
|---|---|
| `CIS_APPROVE_TLS=true` | rsyslog forwarding dùng gtls (Member 4) |
| `CIS_APPROVE_UFW=true` | UFW outgoing default (Member 2) |
| `CIS_APPROVE_SSH=true` | SSH ListenAddress (Member 2) |

Khi biến phê duyệt chưa bật mà rule đang FAIL, remediation không chạy script và ghi `SKIPPED` với lý do `not_approved`; lượt chạy không bị tính là lỗi và rule vẫn FAIL ở Re-audit. Chỉ bật cho lệnh đã được review. Ví dụ cú pháp chạy Member 4 với phê duyệt TLS cho phiên lệnh đó: `CIS_APPROVE_TLS=true cis-remediate member4`. Không bật đồng loạt nếu chưa xác minh điều kiện an toàn. Không chạy nhiều Remediation đồng thời trên một Victim.

### 9.3. Re-audit và Final Verification

Sau khi xử lý các rule và cập nhật Manual Assessment có minh chứng:

```bash
(
    set -o pipefail
    cis-reaudit all 2>&1 | tee reports/run/re_audit.log
)
```

```bash
(
    set -o pipefail
    cis-verify final 2>&1 | tee reports/run/verification.log
)
```

Final Verification kiểm tra SSH/sudo, Docker, Nginx HTTP 200, container Internet, journald, TLS và marker log thực sự đến Controller. So sánh Audit/Re-audit theo kết quả rule và Summary, không chỉ so sánh exit code.

Mục tiêu Final là 28/28 PASS **có bằng chứng**, không sửa báo cáo hoặc gán PASS để đạt số liệu. Nếu tạo drift có chủ đích trong lab để demo nhánh FAIL → FIXED, ghi rõ là drift thử nghiệm, không dùng dữ liệu đó như trạng thái mặc định của AMI.

## 10. Manual Assessment

Dùng helper để tạo mẫu YAML cho từng máy. Danh sách ID lấy từ mẫu. Việc điền PASS trực tiếp vào YAML không có giá trị khi thiếu minh chứng. Trên Controller đã kích hoạt venv, đặt đúng CIS_TARGET và CIS_TARGET_IP như mục 9. Mỗi lần thu thập phải dùng một mã mới.

```bash
export CIS_EVIDENCE_RUN="review-$(date -u +%Y%m%dT%H%M%SZ)"
ansible-playbook -i inventory/hosts.ini playbooks/evidence.yml --limit "$CIS_TARGET" \
  -e "evidence_run=$CIS_EVIDENCE_RUN" -e "evidence_ip=$CIS_TARGET_IP"
ls "reports/$CIS_TARGET/$CIS_EVIDENCE_RUN"
```

Đọc từng tệp .txt, đối chiếu với yêu cầu hệ thống và ghi nhận xét. Chỉ chạy lệnh sau khi đã đặt RULE_ID, DECISION (PASS hoặc FAIL) và REASON có căn cứ. Tệp quyết định được tạo một lần, liên kết với SHA-256 của minh chứng. Khi đổi máy, đổi IP, thay nội dung hoặc bỏ biến CIS_EVIDENCE_RUN, mục chưa có bằng chứng phù hợp trở về PENDING. Không tái sử dụng mã lượt khi dựng lại EC2.

```bash
python scripts/manual.py "$CIS_TARGET" "$CIS_TARGET_IP" "$CIS_EVIDENCE_RUN" \
  --rule "$RULE_ID" --status "$DECISION" --reason "$REASON"
cis-reaudit all
```

Hai mục thủ công 1.1.1.11 và 6.1.1.1.5 có thay đổi host riêng, tách khỏi `cis-remediate` và cần phê duyệt rõ. 1.1.1.11 chặn bằng `install /bin/false` và `blacklist` đúng các module mà collector báo là không dùng và chưa nạp, ghi vào `/etc/modprobe.d/60-cis-unused-fs.conf`. Module đang dùng hoặc đang nạp không bị đụng tới; module nạp sẵn nhưng không dùng sẽ trả mã 1 để xử lý tay. 6.1.1.1.5 ghi drop-in `/etc/systemd/journald.conf.d/60-cis-rotation.conf` (mặc định SystemMaxUse=1G, SystemKeepFree=2G, RuntimeMaxUse=200M, RuntimeKeepFree=500M, MaxFileSec=1month; đổi qua biến `CIS_JOURNAL_*`) rồi kiểm tra giá trị hiệu lực theo `systemd-analyze cat-config`. Cả hai đều sao lưu vào `/var/backups/cis-<id>.*` và tự phục hồi khi kiểm tra sau sửa không đạt. Xem trước bằng dry-run, rồi thu lại minh chứng với mã lượt mới trước khi ghi quyết định.

```bash
ansible-playbook -i inventory/hosts.ini playbooks/manual_remediation.yml --limit "$CIS_TARGET" \
  -e cis_manual_fix_approved=true -e cis_manual_fix_dry_run=true
ansible-playbook -i inventory/hosts.ini playbooks/manual_remediation.yml --limit "$CIS_TARGET" \
  -e cis_manual_fix_approved=true
```

Đặt CIS_REPORT_JSON và CIS_LOG_FILE thành đường dẫn riêng cho từng lệnh để giữ dữ liệu. Audit trả lỗi khi thiếu kết quả hoặc lỗi thực thi. FAIL chính sách vẫn có thể là một lượt audit hoàn chỉnh. Remediation trả lỗi khi có FAILED hoặc ERROR. Dùng `CIS_MEMBER3_DRY_RUN=true cis-remediate member3` để xem trước phần tài khoản. Không áp dụng tùy chọn đó cho nhóm khác.

Tạo báo cáo riêng từ hai log đầy đủ của cùng một máy. Các tệp log dịch vụ phải thuộc đúng lượt so sánh.

```bash
python scripts/dashboard.py reports/before.log reports/after.log reports/dashboard.html \
  --initial reports/initial.log --final reports/final.log
```

## 11. Hướng dẫn thành viên

| Thành viên | Thư mục phụ trách |
|---|---|
| Member 1 | `roles/member1/` |
| Member 2 | `roles/member2/` |
| Member 3 | `roles/member3/` |
| Member 4 | `roles/member4/` |

Mỗi người clone repository, phát triển trên branch cá nhân, kiểm tra cú pháp và gửi pull request. Không cần AWS Credentials chỉ để sửa code hoặc thực hiện CIS trên Controller đã được cấp quyền. Khi chạy test phần cá nhân, sử dụng source phiên bản đã được điều phối trên Controller:

```bash
cis-audit member1
cis-remediate member1
cis-reaudit member1
```

Thay `member1` bằng `member2`, `member3` hoặc `member4`. Remediation chỉ chạy sau khi xem kết quả Audit và được điều phối; các biến phê duyệt xem mục 9. Member 2 và 4 phải phối hợp khi sửa firewall/TLS. Không tự ghi đè source trên Controller, không dùng chung key bí mật hoặc tự đổi target. Cơ chế đồng bộ source, quyền riêng và thử nghiệm từ clone cá nhân vẫn cần được nhóm xác nhận.

## 12. Git Workflow

Repo công khai chỉ chứa mã nguồn, mẫu cấu hình và danh mục tiêu chí. Dữ liệu thực nghiệm được lưu riêng.

Sau khi repo và `main` đã tồn tại, ví dụ Member 1:

```bash
git switch main
git pull --ff-only origin main
git switch -c member1
```

Nếu branch đã tồn tại, dùng `git switch member1` hoặc checkout branch remote tương ứng. Sau khi sửa code:

```bash
git status
git add roles/member1/
git diff --cached
git commit -m "feat(member1): update CIS rules"
git push -u origin member1
```

Tạo pull request vào `main`, review và chạy test trước merge. Không push trực tiếp lên `main` nếu chưa thống nhất. Cập nhật branch cá nhân bằng `git fetch origin` rồi `git merge origin/main` khi working tree sạch.

Trưởng nhóm kiểm soát phiên bản triển khai lên Controller, ghi commit ID với kết quả test. Git push không đồng nghĩa source trên Controller tự cập nhật.

## 13. Quy ước phát triển và bảo mật

- Role của mỗi member chứa defaults, tasks, script audit/remediation, Manual template. Giữ nguyên rule ID và chuẩn kết quả của `common`/`cis_report.py`.
- Audit không sửa cấu hình mục tiêu; helper có thể tạo file Manual local. Không biến CIS FAIL thành lỗi dừng toàn bộ Audit. ERROR phải được điều tra.
- Remediation kiểm tra trước khi sửa, kiểm tra lại sau khi sửa và SKIP nếu đã đạt. Không bỏ qua cơ chế approval/rollback để chạy cho nhanh.
- `PASS`: đạt yêu cầu; `FAIL`: chưa đạt; `ERROR`: không xác định được; `PENDING`: chưa kiểm tra Manual; `SKIP`: không cần remediation; `FIXED`: remediation báo đã khắc phục, cần Re-audit xác nhận.
- Không commit credentials, private key, TLS key/cert workspace, Inventory thật, AWS vars local, Manual kết quả, báo cáo, backup, venv, PDF benchmark hoặc archive/helper Development riêng. `.gitignore` không thay thế việc kiểm tra staged files; không chứa secret ngay cả trong lịch sử Git.
- Không dùng `host_key_checking=False` hoặc vô hiệu hóa AWS SSL verification để bỏ qua lỗi.

Kiểm tra cú pháp trước khi gửi thay đổi (cần đúng môi trường và cấu hình local nếu playbook yêu cầu):

```bash
for file in playbooks/*.yml; do
    ansible-playbook "$file" --syntax-check || break
done
```

```bash
bash -n scripts/cis_commands.sh
bash -n scripts/cis_controller_commands.sh
bash -n scripts/bootstrap.sh
python scripts/init_manual_results.py --check
```

Kiểm tra `bash -n` cho các script CIS đã sửa. Syntax Check không thay thế runtime test.

## 14. Kết quả kiểm thử

### Kết quả lịch sử của nguồn ban đầu · Unified Smoke Test — 14/12/2026 (giờ Việt Nam)

Thực hiện trên Victim Test đã harden, source hợp nhất được đóng gói và giải nén riêng trên Controller; không ghi đè Development.

| Chỉ số | Audit | Re-audit |
|---|---:|---:|
| Total | 28 | 28 |
| Automated | 20 | 20 |
| Manual | 8 | 8 |
| PASS | 20 | 20 |
| FAIL | 0 | 0 |
| ERROR | 0 | 0 |
| PENDING | 8 | 8 |
| Compliance (PASS / 28) | 71.43% | 71.43% |

Remediation: 20 SKIP, không có FIXED/ERROR được báo cáo. Kết quả trước/sau không đổi; file Manual mới được bảo toàn.

Application Verification: SSH/sudo, Docker runtime, Nginx HTTP 200, container Internet, journald, TLS và remote logging đều PASS. Ansible recap: `ok=15 changed=0 unreachable=0 failed=0 skipped=0 rescued=0 ignored=0`.

Bốn file log Smoke Test được lưu local tại `reports/smoke/`: `audit.log`, `remediation.log`, `re_audit.log`, `verification.log`. Không commit log gốc. Development trước hợp nhất cũng đã kiểm tra 20 Automated PASS; 2 Manual PASS thuộc Development, không chuyển sang Smoke Test.

**Giới hạn:** Smoke Test xác nhận workflow CIS, target guard, Manual initialization, nhánh SKIP và ứng dụng trên máy đã harden. Chưa xác nhận tất cả nhánh FAIL → FIXED, bootstrap từ clone sạch, Provision/Setup tích hợp, toàn bộ tám Manual rule hay quy trình bốn thành viên. Không tuyên bố 100% CIS compliance.

## 15. Khôi phục phiên AWS

1. Start AWS Academy Learner Lab; kiểm tra Controller và Victim còn tồn tại, Running, đúng instance ID/private IP. Public IP có thể đổi.
2. Cập nhật cả ba trường AWS credentials nếu hết hạn hoặc bị thu hồi; kiểm tra quyền EC2 thực tế.
3. Từ local, tại project hợp nhất:

```bash
cd ~/projects/cis-benchmark-unified
source ~/.venvs/ansible/bin/activate
source scripts/cis_commands.sh
cis-refresh
cis-connect
```

4. Trên Controller, vào đúng project đang kiểm thử (thư mục Smoke riêng nếu chưa triển khai project chính), load helper, xác minh target/IP và kiểm tra ping Victim qua Inventory Controller. Ví dụ đường dẫn chính thức sau khi Setup Controller thành công: `~/projects/cis-benchmark-unified`.
5. Có thể kiểm tra ứng dụng bằng `cis-verify final` trên hệ thống đã hoàn tất CIS. Không chạy lại Provision hoặc Setup chỉ vì Lab đã End/Start.

Trước khi End Lab, thông báo cả nhóm, lưu log và source. Không Terminate EC2 hoặc chạy Destroy nếu cần tiếp tục phiên sau. Kiểm tra tài nguyên tồn tại và mức sử dụng credit theo quy định lab.

## 16. Troubleshooting

| Hiện tượng | Xử lý |
|---|---|
| `ExpiredToken`, `voc-cancel-cred`, EC2 `UnauthorizedOperation` | Kiểm tra Lab Running, cập nhật credentials mới, bỏ biến credentials cũ, thử `aws ec2 describe-instances`. Nếu vẫn Explicit Deny, liên hệ quản trị Lab. |
| `ModuleNotFoundError: boto3` | Activate đúng `~/.venvs/ansible` hoặc venv đã đặt `CIS_VENV`. |
| `MY_PUBLIC_IP` không hợp lệ | Kiểm tra mạng/VPN, `curl -4fsS https://api.ipify.org`, source lại `network_info.sh`. |
| SSH timeout | Kiểm tra EC2 Running, IP mới, SG và IP nguồn SSH thực tế. Với Victim đã harden, kết nối qua Controller/private IP. |
| SSH host key thay đổi | Xác minh instance ID và fingerprint qua nguồn tin cậy trước khi sửa known_hosts. |
| SSL certificate verify failed | Kiểm tra CA hệ thống, `AWS_CA_BUNDLE` và cấu hình AWS; không tắt SSL verification. |
| Helper yêu cầu `CIS_TARGET` / `CIS_TARGET_IP` | Đặt đúng tên và private IP của Victim trong Inventory Controller. |
| `Command must run on the EC2 Controller` | Kiểm tra đang ở đúng Controller và TLS target khớp local IP. Không bỏ qua guard. |
| File Manual không tồn tại | Dùng helper mới để khởi tạo file riêng theo target/IP; kiểm tra template. |
| `Total: 0` hoặc có ERROR | Kiểm tra inventory, role selection, callback, task registration và log. Không coi exit code 0 là đủ. |
| Terminal ở trình phân trang | Nhấn `q`, hoặc dùng `PAGER=cat`. |
| WSL báo `python3.12: not found` ở task `delegate_to: localhost` | PATH của WSL chứa thư mục Windows (ví dụ pyenv-win) nên Ansible dò nhầm Python. Bỏ các mục `/mnt/...` khỏi PATH trước khi chạy: `export PATH=$(echo "$PATH" \| tr ':' '\n' \| grep -v '^/mnt/' \| paste -sd:)`. |
| EC2 vừa tạo chuyển ngay sang `shutting-down` (`User initiated shutdown`) | Learner Lab chỉ cho chạy tối đa 9 EC2 cùng lúc. Dừng hoặc xóa máy không dùng rồi chạy lại Provision. |

## 17. Khôi phục SSH thủ công

### 17.1. Phạm vi áp dụng

Chỉ dùng khi helper ở mục 15 không khôi phục được. Kiến trúc kết nối giữ như mục 2: Local chỉ SSH vào Controller qua public IP, Controller SSH vào Victim qua private IP. Sử dụng khi:

- Public IP của máy Local thay đổi.
- SSH đến EC2 Controller bị timeout.
- Provision thất bại tại task Wait until SSH is available.
- Controller chưa được thiết lập hoặc chưa nhận source code.
- Controller không thể kết nối Victim qua Private IP.

### 17.2. Kiểm tra AWS Credentials

Kiểm tra credentials như mục 6.1, sau đó lấy instance ID và IP của các máy đang chạy:

Thực hiện trên Local WSL:

```bash
aws ec2 describe-instances \
    --region us-east-1 \
    --filters Name=instance-state-name,Values=running \
    --query 'Reservations[].Instances[].{Name:Tags[?Key==`Name`]|[0].Value,ID:InstanceId,PublicIP:PublicIpAddress,PrivateIP:PrivateIpAddress}' \
    --output table
```

Xác minh đúng Project, Instance ID và địa chỉ IP
trước khi tiếp tục.

### 17.3. Khôi phục Public IP và Security Group

Khi `cis-refresh` (mục 7.2) không hoạt động, lấy public IP hiện tại:

```bash
export MY_PUBLIC_IP=$(curl -4fsS --max-time 10 https://api.ipify.org)
echo "$MY_PUBLIC_IP"
```

Xác định Security Group của Controller trên AWS Console.

Nếu Public IP mới chưa được cấp quyền SSH:

```bash
read -rp "Security Group ID: " SG_ID

aws ec2 authorize-security-group-ingress \
    --region us-east-1 \
    --group-id "$SG_ID" \
    --protocol tcp \
    --port 22 \
    --cidr "${MY_PUBLIC_IP}/32"
```

Nếu rule đã tồn tại, không cần thêm lại.

Không mở TCP 22 cho 0.0.0.0/0.
Không xóa các rule đang được thành viên khác sử dụng.

### 17.4. SSH thủ công vào Controller

Trên Local WSL:

```bash
read -rp "Controller Public IP: " CONTROLLER_PUBLIC_IP

export CONTROLLER_PUBLIC_IP

nc -vz -w 5 "$CONTROLLER_PUBLIC_IP" 22

ssh -i ~/.ssh/cis-benchmark.pem \
    -o IdentitiesOnly=yes \
    -o ConnectTimeout=10 \
    ubuntu@"$CONTROLLER_PUBLIC_IP"
```

Xác minh EC2 Controller:

```bash
hostname
ip -br -4 addr
whoami
sudo -n whoami
```

Nếu SSH host key thay đổi, xác minh Instance ID
và fingerprint trước khi cập nhật known_hosts.

Không vô hiệu hóa SSH host key checking.

### 17.5. Kiểm tra kết nối Controller đến Victim

Thực hiện trên Controller:

```bash
read -rp "Victim Private IP: " VICTIM_PRIVATE_IP

export VICTIM_PRIVATE_IP

nc -vz -w 5 "$VICTIM_PRIVATE_IP" 22

ssh -i ~/.ssh/cis-controller \
    -o IdentitiesOnly=yes \
    ubuntu@"$VICTIM_PRIVATE_IP"
```

Trên Victim:

```bash
hostname
ip -br -4 addr
sudo -n whoami
exit
```

Nếu TCP 22 không kết nối được, kiểm tra Security Group,
trạng thái SSH service, UFW và Private IP.

### 17.6. Khôi phục SSH Key trong Fresh Deployment

Chỉ thực hiện khi Controller mới chưa có SSH Key
và quá trình Setup Controller bị gián đoạn.

Ưu tiên cơ chế tạo SSH Key riêng của role setup_controller.

Nếu sử dụng phương án SSH Key chung của nhóm,
có thể chuyển key từ Local WSL sang Controller.

Trên Local WSL:

```bash
ssh -i ~/.ssh/cis-benchmark.pem \
    ubuntu@"$CONTROLLER_PUBLIC_IP" \
    'mkdir -p ~/.ssh && chmod 700 ~/.ssh && test ! -e ~/.ssh/cis-controller' \
&& scp -i ~/.ssh/cis-benchmark.pem \
    ~/.ssh/cis-benchmark.pem \
    ubuntu@"$CONTROLLER_PUBLIC_IP":/home/ubuntu/.ssh/cis-controller
```

Trên Controller:

```bash
chmod 600 ~/.ssh/cis-controller

ssh-keygen -y -f ~/.ssh/cis-controller \
    > ~/.ssh/cis-controller.pub
```

Kiểm tra SSH đến Victim qua Private IP.

Không ghi đè SSH Key đang hoạt động.
Không commit hoặc đưa Private Key lên GitHub.
Việc sử dụng key chung làm tăng phạm vi ảnh hưởng
nếu Private Key bị lộ.

### 17.7. Phân phối source code thủ công

Chỉ thực hiện nếu Provision đã tạo EC2 nhưng chưa
hoàn thành quá trình phân phối source code.

Trên Local WSL, tại repository đã clone:

```bash
git status --short
git rev-parse HEAD

mkdir -p ~/backups

git archive \
    --format=tar.gz \
    --output="$HOME/backups/cis-source.tar.gz" \
    HEAD

scp -i ~/.ssh/cis-benchmark.pem \
    ~/backups/cis-source.tar.gz \
    ubuntu@"$CONTROLLER_PUBLIC_IP":/home/ubuntu/
```

git archive HEAD chỉ đóng gói source đã commit.
Các thay đổi chưa commit không được đưa vào archive.
Kiểm tra không có credentials hoặc Private Key
trong các file đã được Git theo dõi.

### 17.8. Thiết lập Controller thủ công

Chỉ thực hiện trên Controller mới chưa hoàn thành Setup.

```bash
sudo apt update

sudo apt install -y \
    python3 python3-pip python3-venv \
    git openssh-client ca-certificates

mkdir -p ~/.venvs

python3 -m venv ~/.venvs/ansible

source ~/.venvs/ansible/bin/activate

pip install ansible-core==2.17.14
```

Giải nén source vào thư mục project mới:

```bash
mkdir -p ~/projects/cis-benchmark-unified

tar -xzf ~/cis-source.tar.gz \
    -C ~/projects/cis-benchmark-unified

cd ~/projects/cis-benchmark-unified

ansible --version
```

Không giải nén đè lên project đang hoạt động.

### 17.9. Tạo Inventory Controller thủ công

Chỉ thực hiện khi Inventory chưa được tạo đúng.

```bash
read -rp "Victim Name: " VICTIM_NAME
read -rp "Victim Private IP: " VICTIM_PRIVATE_IP
read -rp "Controller Name: " CONTROLLER_NAME
read -rp "Controller Private IP: " CONTROLLER_PRIVATE_IP
```

Sao lưu Inventory hiện có trước khi chỉnh sửa.

```bash
mkdir -p inventory

cp -a inventory/hosts.ini \
    "inventory/hosts.ini.backup.$(date +%s)"
```

Nếu file chưa tồn tại thì bỏ qua lệnh cp.

```bash
cat > inventory/hosts.ini <<INVENTORY
[local]
localhost ansible_connection=local

[victim]
${VICTIM_NAME} ansible_host=${VICTIM_PRIVATE_IP} private_ip=${VICTIM_PRIVATE_IP}

[victim:vars]
ansible_user=ubuntu
ansible_ssh_private_key_file=~/.ssh/cis-controller
ansible_python_interpreter=/usr/bin/python3
member2_sshd_listen_address=${VICTIM_PRIVATE_IP}
member2_sshd_listen_port=22
member4_tls_target=${CONTROLLER_PRIVATE_IP}
member4_tls_port=6514
member4_tls_peer=${CONTROLLER_NAME}
INVENTORY

chmod 600 inventory/hosts.ini
```

### 17.10. Xác minh khả năng quản trị bằng Ansible

Trên Controller:

```bash
cd ~/projects/cis-benchmark-unified

source ~/.venvs/ansible/bin/activate

ansible-inventory --graph

ansible victim -m ping

ansible victim -b -m command -a "whoami"
```

Kết quả kỳ vọng:

- Inventory chứa đúng Victim.
- Ansible trả về pong.
- Lệnh whoami với become trả về root.

### 17.11. Tiếp tục workflow sau khi khôi phục

```bash
source scripts/cis_controller_commands.sh
export CIS_TARGET="$VICTIM_NAME"
export CIS_TARGET_IP="$VICTIM_PRIVATE_IP"
```

Chạy `cis-verify initial` nếu Victim chưa Remediation, `cis-verify final` nếu đã Remediation, rồi tiếp tục từ checkpoint gần nhất như bước 5 mục 15. Các thao tác khôi phục thủ công phải được ghi nhận
riêng trong báo cáo, không được mô tả là các task
Provision đã tự động thực hiện thành công.

### Tài liệu tham khảo

- CIS Benchmark: <https://www.cisecurity.org/cis-benchmarks> (sử dụng đúng bản Ubuntu 24.04 LTS v2.0.0 của đồ án).
- Ansible: <https://docs.ansible.com/>
- AWS CLI: <https://docs.aws.amazon.com/cli/>
- Docker: <https://docs.docker.com/>
- Rsyslog: <https://www.rsyslog.com/doc/>
