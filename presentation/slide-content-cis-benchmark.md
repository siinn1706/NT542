# Nội dung slide: Tự động hóa CIS Ubuntu 24.04 bằng Ansible trên AWS

Bản nháp nội dung, chưa phải slide. Mỗi slide gồm: ý chính, hình gợi ý, lời nói và nguồn số liệu.
Phân công theo thành viên chỉ mang tính hình thức khi trình bày với giảng viên; nội dung dưới đây tổ chức theo nhóm chủ đề, không theo người làm.

Toàn bộ số liệu trong file đã có bằng chứng; log, video và ảnh minh chứng nằm trong repo ở `evidence/2026-12-14/` (PR #5).

Nguồn đã đọc: `repo/README.md`, `repo/controls.csv`, `repo/roles/`, `repo/playbooks/`, `repo/callback_plugins/cis_report.py`,
`repo/scripts/dashboard.py`, `scripts/team-audit-*.txt`, `scripts/figures/`, `vulnmon/docs/vulnmon-lab-app.md`, git log của `repo`,
template `Downloads/[NT542.R12] - ThuyetTrinh_Nhom9.pptx` (17 slide) và `Downloads/[NT542.R12] - BaoCaoTienDo_Nhom9.pdf` (báo cáo tiến độ, 55 trang).

---

## Template slide (file pptx của nhóm)

File `[NT542.R12] - ThuyetTrinh_Nhom9.pptx` là template: 17 slide 16:9, nền kem, chữ đen, điểm nhấn màu cam san hô,
footer "NT542 — Nhóm 9 — CIS Ubuntu Benchmark" kèm số trang, nhãn mục ở góc trên dạng "0X / Tên phần".
Chữ trong template là nội dung mẫu, không phải số liệu của nhóm; chỉ giữ lại tên giảng viên, họ tên và MSSV ở slide 2.

Các kiểu bố cục có sẵn và slide nội dung nên dùng kiểu đó:

| Bố cục trong template | Số slide mẫu | Dùng cho slide nội dung |
|---|---|---|
| Trang bìa có hình minh họa | 1 | Slide 1 |
| Bảng thành viên có hình quả địa cầu | 2 | Slide 1 (phần thành viên) |
| Mục lục 6 ô đánh số | 3 | Mục lục |
| Hai cột tiêu đề lớn, ô ghi chú màu cam ở đáy | 4 | Slide 2, Slide 7 |
| Ba bước đánh số ngang | 5 | Slide 5 (quy trình), Slide 8 |
| Bảng nhiều cột | 6, 10 | Slide 3, Slide 11, Slide 12 |
| Danh sách đánh số kèm hình bên trái | 7 | Slide 4, Slide 9 |
| Hai khung code | 8 | Slide 6, Slide 12 (cấu hình gtls) |
| Danh sách dài một dòng mỗi mục | 9 | Slide 10 (vulnmon), Slide 13 |
| Năm ô số lớn | 12 | Slide 11 (con số tổng kết) |
| Khung code bên trái, bốn bước bên phải | 14 | Slide 12 hoặc Slide 15 (demo) |
| Năm dòng kết luận | 15 | Kết luận |
| Hai cột Hạn chế và Hướng phát triển | 16 | Slide 14 |
| Cảm ơn và tài liệu tham khảo | 17 | Slide cuối |

Template chưa có bố cục cho sơ đồ kiến trúc; Slide 4 cần vẽ sơ đồ thay cho hình minh họa ở bố cục slide 7.

---

## Báo cáo tiến độ (giai đoạn 1) và câu chuyện của bài trình bày

Báo cáo tiến độ ghi giai đoạn 1 từ 25/10 đến 8/11/2026, trưởng nhóm là Nguyễn Văn Lộc. Ở giai đoạn này cả nhóm làm trên một EC2 dùng chung
(ip-172-31-20-122, Ubuntu 24.04.5, kernel 7.0.0-1014-aws). Mỗi người tự viết script Bash, một số mục còn sửa bằng lệnh gõ tay.
Bảng phân công trong báo cáo khớp với `controls.csv` của repo.

Mục "Hạn chế và hướng phát triển" (trang 53, 54) của báo cáo ghi:
- Hạn chế: chỉ chạy trên một máy dùng chung; mỗi người viết script một kiểu, đầu ra và mã thoát chưa thống nhất, còn bước gõ tay;
  giả lập vi phạm còn ít; log server dùng chứng chỉ tự ký, IP public đổi sau mỗi lần lab.
- Hướng phát triển: gộp script thành bộ công cụ chung, xuất báo cáo CSV hoặc HTML; chuyển sang Ansible; đối chiếu với usg hoặc OpenSCAP;
  mở rộng thêm khuyến nghị và phiên bản Ubuntu.

Repo hiện tại (giai đoạn 2) đã làm được ba hướng đầu tiên trong danh sách:

| Hạn chế ở giai đoạn 1 | Giai đoạn 2 đã xử lý thế nào |
|---|---|
| Một máy EC2 dùng chung | Tách Controller và Victim, dựng bằng `provision.yml` |
| Mỗi người một kiểu script, một kiểu đầu ra | Bốn role `member1` đến `member4`, chung một chuẩn trạng thái, gom kết quả bằng `cis_report.py` |
| Còn bước gõ tay | `cis-audit`, `cis-remediate`, `cis-reaudit`, `cis-verify` chạy cả 28 mục bằng một lệnh |
| Báo cáo rời rạc | `dashboard.py` xuất HTML so sánh trước và sau |
| Giả lập vi phạm ít | App vulnmon tạo 17 lỗi thật, cài và gỡ được |
| Log server tự ký, cấu hình lại bằng tay | `setup_pki` và `setup_logging` tự tạo CA và receiver TLS trên Controller |
| Chưa so với usg hoặc OpenSCAP | Chưa làm, giữ ở hướng phát triển |

Đề xuất câu chuyện cho bài trình bày: giai đoạn 1 làm tay và kết quả của từng người (tóm tắt nhanh), giai đoạn 2 hợp nhất bằng Ansible
(phần chính), demo, rồi kết luận.

Kết quả giai đoạn 1 có trong báo cáo, dùng được cho slide từng thành viên:

| Nhóm chủ đề | Số liệu có trong báo cáo |
|---|---|
| Baseline | Chặn cramfs, freevxfs, hfs; thư mục khóa APT 755 root:root; fs.protected_symlinks = 1. Không có bảng tổng hợp PASS/FAIL. |
| Network | Gỡ FTP (cổng 21), mask RPCBind (cổng 111); IPv6 đang bật; ba tham số forwarding = 0; UFW deny outgoing; SSH ListenAddress IP nội bộ. Không có bảng tổng hợp PASS/FAIL. |
| File/Account | Bảng 6: 7.1.1, 7.1.2, 7.1.3, 5.4.3.1 từ PASS, giả lập FAIL, sửa về PASS; 5.4.3.2 FAIL thành PASS (TMOUT=900); 1.1.1.11 chặn 61 module; 7.1.13 rà 20 tệp SUID/SGID, phát hiện và xử lý 1 tệp lạ. |
| Logging | Bảng 9: 4 mục đạt sẵn, 3 mục sửa (6.1.1.1.5, 6.1.2.8, 6.1.2.9), cuối cùng 7/7 PASS; sự cố AppArmor chặn rsyslog đọc chứng chỉ. |

Tình trạng 8 mục thủ công theo báo cáo giai đoạn 1:

| Mục | Nhóm chủ đề | Tình trạng trong báo cáo |
|---|---|---|
| 1.2.2.1 | Baseline | **Không có trong báo cáo** |
| 6.2.3.30 | Baseline | **Không có trong báo cáo** |
| 2.1.4 | Network | Đã rà cổng, gỡ FTP và RPCBind |
| 3.1.1 | Network | Đã xác định IPv6 đang bật |
| 1.1.1.11 | File/Account | PASS, 61 module bị chặn |
| 7.1.13 | File/Account | Vẫn MANUAL, đã rà 20 tệp hợp lệ |
| 6.1.1.1.4 | Logging | PASS |
| 6.1.1.1.5 | Logging | FAIL rồi PASS |

Các kết quả này là của giai đoạn 1, trên máy cũ. Với Victim của giai đoạn 2, mục thủ công phải thu lại bằng chứng qua `evidence.yml`
và ghi quyết định bằng `manual.py`, nếu không thì vẫn là PENDING.

---

## Slide 1. Tiêu đề

- Tên đề tài: Tự động hóa Audit, Remediation và Re-audit theo CIS Ubuntu Linux 24.04 LTS Benchmark v2.0.0 bằng Ansible
- Môn NT542.R12 Lập trình kịch bản tự động hóa cho quản trị và bảo mật mạng, nhóm 9, giảng viên Văn Thiên Luân.
- Thành viên: Nguyễn Văn Lộc 23520863, Nguyễn Trường Quang 23521289, Nguyễn Văn Nam 24521120, Hoàng Xuân Minh Trí 24521829 (lấy từ slide 2 của template).
- Hình: logo trường, không cần hình kỹ thuật.

## Slide 2. Vấn đề và mục tiêu

- Mở bằng giai đoạn 1: làm tay trên một máy dùng chung, script mỗi người một kiểu (theo báo cáo tiến độ).

- Máy Ubuntu cài mặc định chưa đạt nhiều khuyến nghị bảo mật của CIS.
- Kiểm tra và sửa tay từng mục thì chậm, dễ sót, khó lặp lại trên máy khác.
- Mục tiêu: một quy trình Ansible chạy được nhiều lần, gồm kiểm tra (Audit), khắc phục (Remediation), kiểm tra lại (Re-audit), có báo cáo và minh chứng.
- Mục tiêu cuối: 28/28 mục PASS, mỗi PASS có bằng chứng, không gán PASS để đẹp số liệu.
- Lời nói: nhấn mạnh "có bằng chứng" vì đây là nguyên tắc xuyên suốt cả project.

## Slide 3. Phạm vi: 28 mục CIS chia cho bốn người

| Thành viên | Nhóm chức năng | 5 mục tự động | 2 mục thủ công |
|---|---|---|---|
| Lộc (Member 1) | Baseline | 1.1.1.1, 1.1.1.2, 1.1.1.3, 1.2.1.4, 1.5.2 | 1.2.2.1, 6.2.3.30 |
| Quang (Member 2) | Mạng, truy cập từ xa | 3.3.1.1, 3.3.1.2, 3.3.1.3, 4.1.4, 5.1.24 | 2.1.4, 3.1.1 |
| Nam (Member 3) | File, tài khoản | 5.4.3.1, 5.4.3.2, 7.1.1, 7.1.2, 7.1.3 | 7.1.13, 1.1.1.11 |
| Trí (Member 4) | Nhật ký (logging) | 6.1.1.1.1, 6.1.2.1, 6.1.2.2, 6.1.2.8, 6.1.2.9 | 6.1.1.1.4, 6.1.1.1.5 |

- Tổng 28 mục: 20 tự động, 8 thủ công; theo mức: 20 mục L1, 8 mục L2 (theo `controls.csv`).
- Không phải toàn bộ CIS Benchmark, chỉ 28 mục được phân công.
- Hình: bảng trên, tô màu theo người.

## Slide 4. Kiến trúc hệ thống

- Máy Local (WSL Ubuntu): quản lý AWS, giữ source, đẩy code lên Controller.
- EC2 Controller: chạy Ansible, nhận log qua TLS.
- EC2 Victim: máy được kiểm tra CIS, chạy Docker và Nginx (HTTP chỉ ở `127.0.0.1:8080`).
- Kết nối: Local SSH vào Controller bằng IP public; Controller SSH vào Victim bằng IP private; Victim gửi syslog TLS về Controller ở cổng TCP 6514.
- Hạ tầng: 2 EC2 Ubuntu 24.04, `t3.small`, ổ 20 GiB gp3, region `us-east-1`, AWS Academy Learner Lab.
- Hình: vẽ lại sơ đồ mermaid ở mục 2 của README thành 4 khối (GitHub, Local, Controller, Victim) với 3 mũi tên SSH, SSH private, TLS 6514.
- Lời nói: Victim sau khi harden không cho máy Local SSH thẳng vào, mọi thao tác đi qua Controller.

## Slide 5. Quy trình làm việc

- Chuỗi bước: Setup và kiểm tra ban đầu, Audit, Remediation tự động, đánh giá thủ công, Re-audit, kiểm tra ứng dụng lần cuối, báo cáo.
- Lệnh tương ứng trên Controller: `cis-audit all`, `cis-remediate all`, `cis-reaudit all`, `cis-verify final`.
- Thứ tự sửa của cả nhóm: Member 1, Member 3, Member 4, rồi Member 2 (Member 2 sửa firewall và SSH nên để cuối để không tự khóa đường quản trị).
- Hình: flowchart ngang 7 bước.

## Slide 6. Cấu trúc code

- 15 playbook: hạ tầng (`provision`, `update_security_group`, `destroy`), setup (`setup_victim`, `setup_controller`, `setup_application`, `setup_pki`, `setup_logging`, `setup_firewall`), CIS (`audit`, `remediation`, `re_audit`, `evidence`, `manual_remediation`, `verify_application`).
- 13 role: `common`, `member1` đến `member4`, `provision`, `setup_*` (7 role).
- Mỗi rule có script audit và script remediation riêng (ví dụ `roles/member4/files/audit/6.1.2.9.sh`).
- Callback plugin `cis_report.py` (987 dòng) gom kết quả thành bảng PASS/FAIL và kiểm tra tính hợp lệ của báo cáo.
- `dashboard.py` so sánh hai log trước và sau thành trang HTML.
- Hình: cây thư mục rút gọn.

## Slide 7. Trạng thái kết quả và nguyên tắc an toàn

- Sáu trạng thái: PASS (đạt), FAIL (chưa đạt), ERROR (không xác định được), PENDING (mục thủ công chưa đánh giá), SKIP (đã đạt, không cần sửa), FIXED (đã sửa, chờ Re-audit xác nhận).
- Audit chỉ đọc, không sửa máy. Remediation kiểm tra trước, sửa, kiểm tra lại; đã đạt thì SKIP.
- Các thay đổi có thể làm mất kết nối cần cờ phê duyệt riêng, mặc định tắt: `CIS_APPROVE_TLS` (6.1.2.9), `CIS_APPROVE_UFW` (4.1.4), `CIS_APPROVE_SSH` (5.1.24). Chưa phê duyệt thì ghi SKIPPED với lý do `not_approved`.
- Có sao lưu và tự phục hồi khi kiểm tra sau sửa không đạt (ví dụ mục 1.1.1.11 và 6.1.1.1.5).
- Hình: bảng 6 trạng thái có màu.

## Slide 8. Mục thủ công có minh chứng

- `evidence.yml` thu bằng chứng từ Victim theo một mã lượt chạy (`CIS_EVIDENCE_RUN`).
- Người đánh giá đọc file bằng chứng rồi ghi quyết định bằng `scripts/manual.py` (PASS hoặc FAIL kèm lý do).
- Quyết định gắn với mã SHA-256 của bằng chứng; đổi máy, đổi IP hay đổi nội dung thì mục đó tự quay về PENDING.
- Lời nói: chống việc điền PASS tay không có căn cứ.

## Slide 9. Ứng dụng chạy trên Victim và hệ thống log

- Docker, container Nginx `cis-nginx`, HTTP 200 ở cổng 8080 trên loopback; tùy chọn thêm WordPress và MariaDB để minh họa.
- PKI riêng của lab: CA và chứng chỉ server trên Controller, khóa client trên Victim.
- rsyslog trên Victim gửi toàn bộ log (`*.*`) qua gtls tới Controller, Controller lưu ở `/var/log/cis-remote/nginx.log`.
- Kiểm tra cuối (`verify_application.yml`): SSH và sudo, Docker, Nginx HTTP 200, container ra được Internet, journald, TLS và dấu log thật sự đến Controller.
- Lời nói: chứng minh harden xong ứng dụng vẫn chạy.

## Slide 10. App vulnmon: tạo vi phạm thật để có cái mà sửa

- Lý do: nhiều mục CIS đạt sẵn trên Ubuntu mặc định, nên Remediation chỉ toàn SKIP và không chứng minh được gì.
- vulnmon là agent viết bằng Rust, chạy như service systemd, HTTP API ở cổng 8088, cố ý cài 17 lỗ hổng V01 đến V17.
- 15 lỗ hổng ánh xạ vào các mã CIS của nhóm (ví dụ V05 nạp module cramfs, freevxfs, hfs; V12 làm `/etc/group` thành 0664; V16 gửi log qua UDP không mã hóa).
- 2 lỗ hổng ngoài 28 mục để demo khai thác: V01 đọc `/etc/shadow` qua API, V09 leo root qua file SUID `vulnmon-ctl`.
- Có `install.sh` (chọn từng lỗ hổng), `check.sh` (báo VULN hoặc OK), `uninstall.sh` (khôi phục).
- Đã cài lên Victim EC2 ngày 14/12/2026 và dùng trong video demo (Slide 15); sau demo đã gỡ bằng `uninstall.sh`.

## Slide 11. Kết quả toàn nhóm (chạy thật trên EC2 mới, 14/12/2026)

Cặp máy mới dựng bằng `provision.yml`, Victim là Ubuntu 24.04 sạch đã cài Docker và Nginx. Log gốc ở `D:\NT542\evidence\run-2026-12-14\`.

| Chỉ số | Audit (trước) | Re-audit (sau) |
|---|---:|---:|
| Tổng | 28 | 28 |
| PASS | 9 | 20 |
| FAIL | 11 | 0 |
| ERROR | 0 | 0 |
| PENDING (thủ công) | 8 | 8 (sau đánh giá thủ công: 0) |
| Tỉ lệ PASS / 28 | 32,14% | 71,43% (sau đánh giá thủ công: 100%) |

11 mục FAIL ban đầu và cách được sửa:

| Lượt Remediation | Mục được sửa (FIXED) | Ghi chú |
|---|---|---|
| Không bật cờ phê duyệt | 1.1.1.1, 1.1.1.2, 1.1.1.3, 3.3.1.1, 3.3.1.2, 3.3.1.3, 5.4.3.2, 6.1.2.8 (8 mục) | 3 mục 4.1.4, 5.1.24, 6.1.2.9 bị giữ lại với lý do `not_approved` |
| `CIS_APPROVE_TLS=true` cho Member 4 | 6.1.2.9 | Forward gtls tới Controller 172.31.43.54:6514 |
| `CIS_APPROVE_UFW`, `CIS_APPROVE_SSH` cho Member 2 | 4.1.4, 5.1.24 | Làm cuối để không tự khóa đường SSH |

- Các mục đạt sẵn trên Ubuntu mặc định (9 mục): 1.2.1.4, 1.5.2, 5.4.3.1, 7.1.1, 7.1.2, 7.1.3, 6.1.1.1.1, 6.1.2.1, 6.1.2.2.
- 3.3.1.x FAIL vì giá trị đang chạy là 1 trong khi không có file cấu hình nào đặt (`Persistent=N/A`). Nguyên nhân (đã kiểm bằng `dpkg.log` và journal của Docker trên Victim): lúc 09:14:23 role `setup_application` cài `docker.io`, và gói tự khởi động dockerd lúc 09:14:27 với mặc định bật IP forwarding, nên kernel chuyển `ip_forward` thành 1. Đến 09:14:33 role mới ghi `/etc/docker/daemon.json` với `ip-forward: false` rồi khởi động lại Docker; Docker chỉ ngừng bật forwarding chứ không đặt lại về 0, nên giá trị 1 còn nguyên cho tới khi remediation 3.3.1.x ghi cấu hình bền vững bằng 0. Sau lần khởi động lại máy, Docker log "IPv4 forwarding is disabled", xác nhận cấu hình mới có hiệu lực.
- Kiểm tra ứng dụng sau harden (`verification.log`): Ansible `ok=25 changed=0 unreachable=0 failed=0`.
- 8 mục thủ công (xử lý cùng ngày, log ở `D:\NT542\evidence\manual\`):

| Mục | Minh chứng lần 1 | Xử lý | Quyết định cuối |
|---|---|---|---|
| 1.2.2.1 | 4 gói noble-security chưa cài (gcc-14-base, libstdc++6, libgcc-s1, libarchive13t64) | `apt-get upgrade` | PASS, 0 gói chờ |
| 6.2.3.30 | Rule đang chạy khớp rule trên đĩa, `augenrules --check`: No change | Không cần | PASS |
| 2.1.4 | Chỉ sshd (IP private), nginx, resolved, chronyd (loopback), DHCP | Không cần | PASS |
| 3.1.1 | IPv6 bật, chỉ có địa chỉ link-local | Không cần (đã xác định) | PASS |
| 1.1.1.11 | 61 module filesystem không dùng vẫn nạp được | `manual_remediation.yml` chặn 61 module | PASS |
| 7.1.13 | 20 file SUID/SGID, đều thuộc gói, không bị sửa | Không cần | PASS |
| 6.1.1.1.4 | Thư mục 2755, file 640 root:systemd-journal | Không cần | PASS |
| 6.1.1.1.5 | Chưa cấu hình xoay vòng | `manual_remediation.yml` ghi `60-cis-rotation.conf` | PASS |

- Mỗi quyết định ghi bằng `manual.py`, gắn SHA-256 của file minh chứng lượt `review-20261214T121843Z`.
- **Re-audit cuối: 28/28 PASS, 0 FAIL, 0 PENDING**; `cis-verify final` vẫn `failed=0`. Lưu ý trên slide: 100% là của 28 mục được chọn, không phải toàn bộ CIS Benchmark.
- Hình gợi ý: biểu đồ cột 9 thành 20 PASS, 11 thành 0 FAIL; dùng bố cục năm ô số lớn của template (9, 11, 11 FIXED, 20, 0).

## Slide 12. Ví dụ chi tiết một nhóm chủ đề: Logging (6.1)

Kết quả kiểm tra thật trên máy thử chung (ip-172-31-20-122, Ubuntu 24.04.5, ngày 08/11/2026):

| Mục | Trước | Sau lần sửa 1 | Cuối |
|---|---|---|---|
| 6.1.1.1.1 journald đang chạy | PASS | PASS | PASS |
| 6.1.1.1.4 quyền file journal (thủ công) | PASS | PASS | PASS |
| 6.1.1.1.5 xoay vòng journal (thủ công) | FAIL | PASS | PASS |
| 6.1.2.1 đã cài rsyslog | PASS | PASS | PASS |
| 6.1.2.2 rsyslog bật và chạy | PASS | PASS | PASS |
| 6.1.2.8 đã cài rsyslog-gnutls | FAIL | PASS | PASS |
| 6.1.2.9 gửi log qua gtls | FAIL | FAIL | PASS |

- Trước: 4/7 đạt. Cuối: 7/7 đạt.
- 6.1.1.1.5: ghi drop-in `/etc/systemd/journald.conf.d/60-cis-rotation.conf` (SystemMaxUse=1G, SystemKeepFree=2G, RuntimeMaxUse=200M, RuntimeKeepFree=500M, MaxFileSec=1month).
- 6.1.2.9 khó nhất: cần PKI, kiểm tra quyền khóa, tên peer, bắt tay TLS, và cờ phê duyệt `CIS_APPROVE_TLS` vì cấu hình sai có thể làm mất log.
- Hình có sẵn: `scripts/figures/hinh-6-1-before.png`, `hinh-6-1-after.png`, `hinh-6-1-final.png`.
- Ba nhóm chủ đề còn lại (Baseline, Network, File/Account) làm slide tương tự, lấy số liệu từ log chạy thật ở Slide 11 và báo cáo tiến độ.

| Nhóm chủ đề | FAIL ở Audit trên máy mới (sau đó FIXED) | Mục thủ công đã xử lý |
|---|---|---|
| Baseline | 1.1.1.1, 1.1.1.2, 1.1.1.3 | 1.2.2.1 (cài 4 bản vá), 6.2.3.30 |
| Network | 3.3.1.1, 3.3.1.2, 3.3.1.3, 4.1.4, 5.1.24 | 2.1.4, 3.1.1 |
| File/Account | 5.4.3.2 | 1.1.1.11 (chặn 61 module), 7.1.13 |
| Logging | 6.1.2.8, 6.1.2.9 | 6.1.1.1.4, 6.1.1.1.5 (ghi cấu hình xoay vòng) |

## Slide 13. Kiểm thử code

- 49 hàm test Python trong `tests/` (`test_cis_reporting.py`, `baseline_test.py`, `logging_test.py`) và các test shell cho Member 2, Member 3.
- Kiểm tra cú pháp tất cả playbook bằng `ansible-playbook --syntax-check`, script bằng `bash -n`.
- Quy trình Git: mỗi người một branch, merge vào `main` qua pull request (đã có 3 PR được merge).

## Slide 14. Giới hạn và hướng phát triển

- Smoke Test chỉ xác nhận nhánh SKIP trên máy đã harden; chưa chứng minh hết các nhánh FAIL thành FIXED.
- Chưa thử bootstrap từ bản clone sạch; quy trình bốn người cùng truy cập Controller chưa kiểm thử.
- Ansible Core 2.17 là nhánh cũ, giữ nguyên để đồng nhất môi trường lab.
- Không tuyên bố 100% CIS compliance, chỉ 28 mục được chọn.
- Hướng phát triển: mở rộng thêm mục CIS, chạy định kỳ để phát hiện drift, đưa vào CI.

## Slide 15. Demo và hỏi đáp

- Hình thức: demo bằng video quay sẵn, phát trong lúc báo cáo; không chạy lệnh trực tiếp trên lab. Thời lượng không giới hạn, đoạn máy chạy lâu có thể tua.
- Video dùng: `D:\NT542\evidence\demo3\demo.mp4` (quay 14/12/2026 lúc 19:46, dài 1 phút 46 giây, nhúng vào slide 16 dưới dạng video, bấm để phát); bản gốc `demo.cast`, bản `demo.gif` và log Audit, Remediation, Re-audit, Verification cùng thư mục.
- Nội dung video: Victim đã harden và đã có quyết định thủ công; cài vulnmon với 8 lỗ hổng (V03, V04, V05, V06, V10, V11, V12, V15), rồi Audit, Remediation, Re-audit, kiểm tra ứng dụng.

| Mốc | Bước | Kết quả trong video | Điều cần nói |
|---|---|---|---|
| 0:00 | `manual.py` | 8 mục thủ công PASS | Mỗi quyết định gắn SHA-256 của file minh chứng |
| 0:02 | Cài vulnmon, `check.sh` | Các lỗ hổng báo VULN | Tạo 8 vi phạm thật trên máy đã harden |
| 0:04 | `cis-audit all` | 19 PASS, 9 FAIL (67,86%) | FAIL ở 3.3.1.x, 5.4.3.x, 7.1.3, 6.1.2.2, 1.2.1.4, 1.5.2 |
| 0:31 | `cis-remediate all` | 8 FIXED, 0 ERROR | Mỗi mục có sao lưu và tự kiểm lại; 3.3.1.2 tự đạt sau khi sửa 3.3.1.1 |
| 1:03 | `cis-reaudit all` | **28 PASS, 0 FAIL (100%)** | 100% là của 28 mục được chọn, không phải toàn bộ CIS Benchmark |
| 1:29 | `cis-verify final` | `failed=0`, Nginx HTTP 200 | Harden không làm hỏng dịch vụ |

- Ảnh chụp terminal cho 8 mục thủ công: `D:\NT542\evidence\manual\review-20261214T121843Z\screenshots\` (mỗi mục một ảnh, lệnh chạy thật trên Victim lúc 19:40; thêm `decisions.png` trên Controller). Dùng cho slide thủ công hoặc khi thầy hỏi minh chứng.
- V05 (module cramfs, freevxfs, hfs) báo OK ngay khi cài vì cấu hình chặn module từ lần harden trước vẫn còn; đây là dấu hiệu tốt, không phải lỗi.
- Câu chuyện đáng kể: lần quay đầu tiên, demo phát hiện lỗi thật ở remediation 3.3.1.1 và 3.3.1.2 (kernel ghép cặp `ip_forward` và `conf.all.forwarding`, nên sửa một khóa thì khóa kia kéo giá trị về 1, script rollback và báo ERROR). Đã sửa (PR #4), thêm test T7b, các lần quay sau đạt. Log lần lỗi ở `D:\NT542\evidence\demo\`. Có thể dùng làm một slide "bài học" về giá trị của việc tạo vi phạm thật.
- Sau khi quay đã gỡ vulnmon; Victim Re-audit lại 0 FAIL.

---

## Phần không đưa vào (chờ quyết định)

- Bài MongoDB replica set bằng Ansible (`docs/mongodb-replicaset-ansible-aws.md`): bài tập riêng, không thuộc đồ án CIS.
- Hai ảnh ns-3 ở thư mục gốc (`Screenshot 2026-10-27 ...`): không liên quan đề tài CIS.
- File `Thống kê nội dung CIS - Trí.xlsx`: danh sách 333 dòng mục CIS kèm thời gian thực hiện, có thể dùng nếu cần một slide về khối lượng khảo sát.
