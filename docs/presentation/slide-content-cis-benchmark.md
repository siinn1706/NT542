# Nội dung slide: Tự động hóa CIS Ubuntu 24.04 bằng Ansible trên AWS

Nội dung của bản slide cuối (32 slide) trong `presentation/[NT542.R12] - ThuyetTrinh_Nhom9.pptx`. Mỗi slide gồm: phần, nội dung trên slide, hình và nguồn, lời nói (trùng với ghi chú trong pptx).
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

Bố cục trong template và các slide dùng bố cục đó trong bản cuối:

| Bố cục | Slide |
|---|---|
| Trang bìa có hình minh họa | 1 |
| Bảng thành viên | 2 |
| Mục lục 6 ô đánh số | 3 |
| Hai cột tiêu đề lớn, ô ghi chú màu cam ở đáy | 4, 31 |
| Bảng nhiều cột | 5, 18 |
| Hình bên trái, bốn dòng đánh số bên phải | 6, 8, 12, 14, 17, 26 |
| Ba bước đánh số ngang | 7 |
| Hai khung code | 9 |
| Danh sách dài một dòng mỗi mục | 10 |
| Khung code bên trái, bốn bước bên phải | 11 |
| Hai cột chữ | 13 |
| Năm ô số lớn | 15 |
| Nền trống, chèn ảnh chụp terminal | 16, 23, 24, 25, 30 |
| Hai cột, ba dòng đánh số mỗi cột | 19, 20, 21, 22, 29 |
| Năm dòng kết luận | 27 |
| Hai cột Hạn chế và Hướng phát triển | 28 |
| Cảm ơn và tài liệu tham khảo | 32 |

Sơ đồ kiến trúc, luồng và đường đi của log được vẽ riêng, lưu ở `evidence/2026-12-14/diagrams/`.

---|---|---|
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

Câu chuyện của bài trình bày: giai đoạn 1 làm tay (tóm tắt nhanh), giai đoạn 2 hợp nhất bằng Ansible (phần chính), kết quả, kết luận,
và demo đặt cuối cùng để nếu bị ngắt giờ thì phần kết luận đã được trình bày.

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

## Thứ tự và gợi ý chia người nói

Sáu phần: 01 Bối cảnh (slide 4, 5), 02 Kiến trúc và quy trình (6 đến 9), 03 An toàn và kiểm chứng (10 đến 14), 04 Kết quả (15 đến 26), 05 Kết luận (27, 28), 06 Demo (29 đến 31). Slide 32 là cảm ơn và hỏi đáp.

| Người nói | Slide |
|---|---|
| Nguyễn Văn Lộc | 1 đến 9, và 19 |
| Nguyễn Trường Quang | 10 đến 14, 20, và phần demo 29 đến 31 |
| Nguyễn Văn Nam | 15 đến 18, 21, 23, 25 |
| Hoàng Xuân Minh Trí | 22, 24, 26, kết luận 27, 28 và slide 32 |

Phần chia người nói chỉ là gợi ý; mỗi người nên nói slide của chính mình ở phần 04 (slide 19 đến 22).

---

## Slide 1. Tiêu đề

Nội dung trên slide:

- Ansible trên Ubuntu 24.04 LTS
- Giảng viên: Văn Thiên Luân
- Thực hiện: Nhóm 9

Lời nói: Chào thầy và các bạn. Nhóm 9 trình bày đề tài tự động hóa kiểm tra và khắc phục theo CIS Ubuntu Linux 24.04 LTS Benchmark v2.0.0 bằng Ansible, chạy trên hai máy EC2 của AWS Academy.

## Slide 2. Thành viên

Nội dung trên slide:

- Giảng viên hướng dẫn: Văn Thiên Luân.
- 01 Nguyễn Văn Lộc, 23520863.
- 02 Nguyễn Trường Quang, 23521289.
- 03 Nguyễn Văn Nam, 24521120.
- 04 Hoàng Xuân Minh Trí, 24521829.

Lời nói: Nhóm gồm bốn thành viên, mỗi bạn phụ trách bảy khuyến nghị thuộc một nhóm chủ đề.

## Slide 3. Nội dung trình bày

Nội dung trên slide:

- 01 · Bối cảnh: Giai đoạn 1, mục tiêu, phạm vi 28 mục
- 02 · Kiến trúc & quy trình: Controller, Victim, lệnh Ansible
- 03 · An toàn & kiểm chứng: Phê duyệt, mục thủ công, SSH, log TLS
- 04 · Kết quả: 28/28 PASS, từng thành viên, khởi động lại
- 05 · Kết luận: Kết quả đạt được, hạn chế, hướng phát triển
- 06 · Demo: vulnmon tạo lỗi thật, video, bài học

Lời nói: Bài gồm sáu phần: bối cảnh, kiến trúc và quy trình, an toàn và kiểm chứng, kết quả, kết luận, và cuối cùng là demo bằng lỗi thật.

## Slide 4. Từ làm tay sang tự động hóa

Phần: 01 / Bối cảnh

Nội dung trên slide:

- Giai đoạn 1: Cả nhóm làm trên một EC2 dùng chung, sửa bằng script Bash riêng và lệnh gõ tay.
- Giai đoạn 2: Tách Controller và Victim, dựng toàn bộ bằng Ansible (provision.yml).
- Mục tiêu: 28/28 mục PASS, mỗi PASS có minh chứng, không gán PASS để đẹp số liệu.
- Mỗi người một kiểu đầu ra và mã thoát.
- Log server dùng chứng chỉ tự ký, cấu hình lại bằng tay mỗi lần lab.
- Bốn role chung một chuẩn trạng thái.
- Một lệnh chạy cả 28 mục, có báo cáo.

Lời nói: Giai đoạn 1, theo báo cáo tiến độ, mỗi bạn tự viết script và sửa tay trên một máy dùng chung. Giai đoạn 2 gom lại thành một dự án Ansible: tách máy điều khiển và máy được kiểm tra, chung một chuẩn kết quả, một lệnh cho cả 28 mục. Nguyên tắc xuyên suốt: mọi PASS đều phải có bằng chứng.

## Slide 5. Phạm vi: 28 khuyến nghị, 20 tự động, 8 thủ công

Phần: 01 / Bối cảnh

Nội dung trên slide:

| Thành viên | Nhóm chủ đề | Tự động (5)  ·  Thủ công (2) |
|---|---|---|
| Nguyễn Văn Lộc | System Baseline | 1.1.1.1, 1.1.1.2, 1.1.1.3, 1.2.1.4, 1.5.2  ·  1.2.2.1, 6.2.3.30 |
| Nguyễn Trường Quang | Network & Remote Access | 3.3.1.1, 3.3.1.2, 3.3.1.3, 4.1.4, 5.1.24  ·  2.1.4, 3.1.1 |
| Nguyễn Văn Nam | File Permissions & Account | 5.4.3.1, 5.4.3.2, 7.1.1, 7.1.2, 7.1.3  ·  7.1.13, 1.1.1.11 |
| Hoàng Xuân Minh Trí | Logging | 6.1.1.1.1, 6.1.2.1, 6.1.2.2, 6.1.2.8, 6.1.2.9  ·  6.1.1.1.4, 6.1.1.1.5 |


Lời nói: 28 mục chia đều cho bốn người, mỗi người năm mục tự động và hai mục thủ công. Theo mức: 20 mục Level 1 và 8 mục Level 2. Đây là 28 mục được phân công, không phải toàn bộ CIS Benchmark.

## Slide 6. Kiến trúc: Controller điều khiển, Victim được kiểm tra

Phần: 02 / Kiến trúc & quy trình

Nội dung trên slide:

- 01: Local (WSL): quản lý AWS, SSH vào Controller bằng IP public.
- 02: Controller: chạy Ansible, SSH vào Victim bằng IP private.
- 03: Victim: Ubuntu 24.04 được kiểm tra, chạy Docker và Nginx.
- 04: Victim gửi syslog qua TLS về Controller, cổng TCP 6514.

Hình và nguồn: `evidence/2026-12-14/diagrams/architecture.png`

Lời nói: Hạ tầng gồm hai EC2 Ubuntu 24.04 loại t3.small, ổ 20 GiB, region us-east-1, trên AWS Academy Learner Lab. Máy local chỉ SSH vào Controller. Sau khi harden, Victim không cho máy ngoài SSH thẳng vào, mọi thao tác đi qua Controller. Victim gửi toàn bộ log qua TLS về Controller.

## Slide 7. Quy trình: Audit, Remediation, Re-audit

Phần: 02 / Kiến trúc & quy trình

Nội dung trên slide:

- Mọi lệnh chạy trên Controller, mỗi lệnh xử lý cả 28 mục trên Victim.
- 01 Audit: cis-audit all chỉ đọc, ghi PASS, FAIL hoặc PENDING.
- 02 Remediation: cis-remediate all kiểm tra trước, sao lưu, sửa, tự kiểm lại.
- 03 Re-audit: cis-reaudit all, rồi cis-verify final kiểm tra ứng dụng.
- 2 EC2 (Controller và Victim): t3.small, Ubuntu 24.04 LTS, ổ 20 GiB gp3, us-east-1; Ansible Core 2.17; Learner Lab, SSH bằng khóa.
- Sửa firewall và SSH sau cùng để không tự khóa SSH.

Lời nói: Quy trình gồm Audit chỉ đọc, Remediation tự động, đánh giá thủ công cho tám mục Manual, Re-audit và kiểm tra ứng dụng lần cuối. Thứ tự sửa là Member 1, 3, 4 rồi mới đến Member 2, vì Member 2 đụng tới tường lửa và SSH.

## Slide 8. Luồng chi tiết: nhánh tự động và nhánh thủ công

Phần: 02 / Kiến trúc & quy trình

Nội dung trên slide:

- 01: Kiểm tra đúng máy: tên và IP phải khớp CIS_TARGET, CIS_TARGET_IP, sai là dừng trước khi chạy playbook.
- 02: Nhánh tự động (20 mục): script audit chỉ đọc, remediation sao lưu, sửa rồi tự kiểm lại.
- 03: Nhánh thủ công (8 mục): evidence.yml thu minh chứng, người duyệt ghi quyết định bằng manual.py.
- 04: Re-audit ghép hai nhánh; cis-verify kiểm tra ứng dụng và log sau cùng.

Hình và nguồn: `evidence/2026-12-14/diagrams/flow.png`

Lời nói: Sơ đồ này đi sâu hơn quy trình ba bước. Trước mọi lệnh, trình bao kiểm tra đúng tên máy và IP. Sau đó có hai nhánh: 20 mục tự động do script quyết định, 8 mục thủ công do người duyệt quyết định dựa trên minh chứng. Re-audit gộp cả hai, và cuối cùng cis-verify kiểm tra ứng dụng còn chạy, log còn về tới Controller.

## Slide 9. Cấu trúc code và lệnh điều khiển

Phần: 02 / Kiến trúc & quy trình

Nội dung trên slide:

- Khung trái, cấu trúc repo (github.com/siinn1706/NT542): 15 playbook, 13 role; `playbooks/` (hạ tầng, setup, CIS), `roles/member1..4/` (audit và remediation), `roles/common/` (chuẩn trạng thái), `callback_plugins/cis_report.py`, `scripts/manual.py`, `dashboard.py`.
- Khung phải, lệnh trên Controller: `export CIS_TARGET=cis-victim`, `cis-audit all`, `cis-remediate all`, `CIS_APPROVE_TLS=true cis-remediate member4`, `cis-reaudit all`, `cis-verify final`; log lưu trong `reports/`.
- Mỗi mục CIS có một script audit chỉ đọc và một script remediation riêng.
- cis_report.py gom kết quả thành bảng PASS/FAIL; dashboard.py xuất HTML trước và sau.

Lời nói: Repo có 15 playbook chia ba nhóm: hạ tầng, cài đặt và CIS. Mỗi thành viên là một role, mỗi mục có script audit và remediation riêng. Plugin cis_report gom kết quả và kiểm tra báo cáo hợp lệ. Các lệnh cis-audit, cis-remediate, cis-reaudit, cis-verify là hàm shell bọc ansible-playbook.

## Slide 10. Sáu trạng thái và cờ phê duyệt

Phần: 03 / An toàn & kiểm chứng

Nội dung trên slide:

- Audit chỉ đọc; Remediation chỉ sửa khi cần và kiểm tra lại ngay sau khi sửa.
- PASS (audit): mục đạt yêu cầu.
- FAIL (audit): chưa đạt, cần Remediation.
- ERROR (audit): không xác định được trạng thái.
- PENDING (manual): mục thủ công chưa có quyết định.
- SKIP (remediation): đã đạt sẵn, không cần sửa.
- FIXED (remediation): đã sửa, chờ Re-audit xác nhận.
- APPROVE (CIS_APPROVE_*): đổi TLS, UFW, SSH cần cờ riêng, mặc định tắt.

Lời nói: Kết quả chỉ có sáu trạng thái. Ba thay đổi có thể cắt đường quản trị hoặc mất log cần cờ phê duyệt riêng: CIS_APPROVE_TLS cho 6.1.2.9, CIS_APPROVE_UFW cho 4.1.4, CIS_APPROVE_SSH cho 5.1.24. Chưa bật cờ thì mục đó được ghi là chưa phê duyệt, không bị sửa.

## Slide 11. Mục thủ công: quyết định gắn với minh chứng

Phần: 03 / An toàn & kiểm chứng

Nội dung trên slide:

- Khung trái: tệp quyết định `reports/cis-victim/review-20261214T121843Z/6.1.1.1.5.json` với các trường id, status PASS, ip 172.31.37.96, run, sha256, reason, reviewed_at 2026-12-14T12:21:16Z.
- Đổi máy, đổi IP hay sửa file minh chứng thì SHA-256 không khớp, mục tự quay về PENDING.
- 01: evidence.yml thu minh chứng từ Victim theo một mã lượt chạy.
- 02: Người đánh giá đọc minh chứng, sửa nếu chưa đạt.
- 03: manual.py ghi PASS hoặc FAIL kèm lý do, gắn SHA-256.
- 04: Re-audit đọc quyết định; thiếu minh chứng thì vẫn PENDING.

Lời nói: Tám mục Manual không thể kết luận bằng script. Nhóm thu minh chứng bằng evidence.yml, đọc từng file, sửa ba mục chưa đạt, rồi ghi quyết định bằng manual.py. Mỗi quyết định gắn mã SHA-256 của file minh chứng, nên không thể điền PASS tay mà không có căn cứ.

## Slide 12. Ca 5.1.24: đổi SSH mà không tự khóa mình

Phần: 03 / An toàn & kiểm chứng

Nội dung trên slide:

- 01: Chỉ chạy khi có CIS_APPROVE_SSH=true; lượt đầu không có cờ nên ghi SKIPPED, chưa sửa.
- 02: Trước khi ghi: sao lưu cấu hình, đặt hẹn giờ cis-5-1-24-rollback 5 phút trên chính Victim.
- 03: Sau khi ghi: Controller mở phiên SSH mới (-S none), thử sudo, DNS, HTTP, TLS: SSH_CONFIRM_RC=0.
- 04: Kết quả: sshd chỉ nghe 172.31.37.96:22, UFW chặn đi ra mặc định, vẫn giữ sau khởi động lại.
- Trên: ba mục có cờ được FIXED. Dưới: socket SSH và UFW sau khởi động lại.

Hình và nguồn: `evidence/2026-12-14/report-screenshots/approve.png`, `evidence/2026-12-14/report-screenshots/ssh.png`

Lời nói: Đây là thay đổi nguy hiểm nhất vì có thể cắt đường quản trị. Nhóm làm ba lớp bảo vệ: phải bật cờ mới chạy, trước khi ghi có hẹn giờ hoàn nguyên chạy ngay trên Victim, và sau khi ghi phải mở được một phiên SSH hoàn toàn mới. Phiên mới thành công thì mới hủy hẹn giờ. Nếu mất kết nối, sau 5 phút Victim tự khôi phục cấu hình cũ.

## Slide 13. Ứng dụng trên Victim và log qua TLS

Phần: 03 / An toàn & kiểm chứng

Nội dung trên slide:

- Harden xong, ứng dụng vẫn phải chạy và log vẫn phải về tới Controller.
- Ứng dụng: Docker và container Nginx cis-nginx; HTTP 200 ở 127.0.0.1:8080, không mở ra ngoài; kiểm tra SSH, sudo, Docker, Internet từ container. Kết quả cis-verify final: ok=25, failed=0.
- Log qua TLS (6.1.2.8, 6.1.2.9): setup_pki tạo CA, chứng chỉ server và client; rsyslog gửi *.* qua gtls tới Controller:6514; Controller lưu tại /var/log/cis-remote/.
- Ghi chú: Docker tự bật IP forwarding khi mới cài, nên máy sạch FAIL ở 3.3.1.x.

Lời nói: Victim chạy Docker và Nginx để chứng minh harden không làm hỏng dịch vụ. Bước kiểm tra cuối gửi một dấu log và xác nhận nó tới được Controller qua TLS. Một phát hiện: khi role cài Docker, dockerd khởi động với mặc định bật IP forwarding trước khi cấu hình ip-forward false được ghi, nên máy vừa dựng đã FAIL ở 3.3.1.x. Remediation ghi cấu hình bền vững về 0.

## Slide 14. Đường đi của log: từ Nginx tới Controller

Phần: 03 / An toàn & kiểm chứng

Nội dung trên slide:

- 01: Container cis-nginx ghi log vào journald với thẻ cis-nginx.
- 02: rsyslog trên Victim gửi qua omfwd, driver gtls, xác thực x509/name với tên cis-controller.
- 03: Controller nhận ở imtcp :6514, ruleset cis_remote_logging ghi /var/log/cis-remote/nginx.log.
- 04: cis-verify gửi một mã ngẫu nhiên qua HTTP, rồi tìm đúng mã đó ở đầu nhận: nếu thấy là PASS.

Hình và nguồn: `evidence/2026-12-14/diagrams/logpath.png`

Lời nói: Kiểm tra cổng mở chưa đủ để nói log về được. Nhóm kiểm tra bằng một mã ngẫu nhiên: gửi request có mã cis-verify tới Nginx, chờ mã đó đi qua journald, rsyslog, TLS, rồi tìm thấy trong tệp nhận trên Controller. Thấy đúng mã mới tính là đạt.

## Slide 15. Kết quả trên cặp EC2 mới (14/12/2026)

Phần: 04 / Kết quả

Nội dung trên slide:

- Victim Ubuntu 24.04 sạch: Audit, Remediation, đánh giá thủ công, Re-audit.
- 9 PASS ban đầu (Audit lần đầu, 32,14%).
- 11 FAIL ban đầu (3 mục cần cờ phê duyệt).
- 11 FIXED (Remediation: 8 mục không cần cờ, 3 mục có cờ).
- 8 mục thủ công (manual.py: có minh chứng, gắn SHA-256).
- 28 PASS cuối (Re-audit: 0 FAIL, 0 PENDING, failed=0).

Lời nói: Trên cặp máy mới dựng ngày 14/12: Audit lần đầu 9 PASS, 11 FAIL, 8 PENDING. Remediation sửa cả 11 mục, trong đó 3 mục cần cờ phê duyệt. Tám mục thủ công được đánh giá có minh chứng. Re-audit cuối 28/28 PASS và kiểm tra ứng dụng failed bằng 0. 100% ở đây là của 28 mục được chọn, không phải toàn bộ CIS Benchmark.

## Slide 16. Audit và Re-audit: ảnh chụp thật trên Controller

Phần: 04 / Kết quả

Nội dung trên slide:

- Audit 09:26 UTC: 9 PASS, 11 FAIL, 0 ERROR, 8 PENDING (32,14%).
- Re-audit 09:28: 20 PASS, 8 PENDING, tự động đạt 20/20.
- Re-audit 12:21 sau khi duyệt thủ công: 28/28 (100%).

Hình và nguồn: `evidence/2026-12-14/report-screenshots/audit.png`, `evidence/2026-12-14/report-screenshots/reaudit.png`, `evidence/2026-12-14/report-screenshots/final.png`

Lời nói: Ảnh trái là lượt Audit đầu tiên trên máy mới dựng, liệt kê 11 mục FAIL. Ảnh phải trên là Re-audit ngay sau Remediation: toàn bộ 20 mục tự động đạt, 8 mục thủ công vẫn chờ. Ảnh phải dưới là Re-audit sau khi duyệt đủ 8 mục thủ công: 28/28.

## Slide 17. Lượt thủ công đầu: phát hiện 3 mục chưa đạt

Phần: 04 / Kết quả

Nội dung trên slide:

- 01: 1.2.2.1: còn 4 bản vá bảo mật chờ cài; apt upgrade xong mô phỏng báo 0 gói.
- 02: 1.1.1.11: 61 module filesystem không dùng vẫn nạp được; chặn cả 61 trong 60-cis-unused-fs.conf.
- 03: 6.1.1.1.5: SystemMaxUse, MaxFileSec còn bị comment; thêm 60-cis-rotation.conf.
- 04: Thu lại minh chứng, ghi 8 quyết định PASS; Re-audit 12:21 UTC đạt 28/28.
- Trên: lượt minh chứng đầu. Dưới: áp dụng sửa và cập nhật gói.

Hình và nguồn: `evidence/2026-12-14/report-screenshots/round1.png`, `evidence/2026-12-14/report-screenshots/manualfix.png`

Lời nói: Nếu chỉ đọc lướt rồi gán PASS cho tám mục thủ công thì đã bỏ sót ba vấn đề thật. Lượt minh chứng đầu cho thấy còn bốn bản vá, 61 module chưa bị chặn và journald chưa có cấu hình xoay vòng. Nhóm sửa bằng playbook có cờ phê duyệt, thu lại minh chứng, rồi mới ghi quyết định.

## Slide 18. Kết quả theo nhóm chủ đề

Phần: 04 / Kết quả

Nội dung trên slide:

| Nhóm chủ đề | FAIL ban đầu, đã sửa (FIXED) | Mục thủ công đã đánh giá |
|---|---|---|
| System Baseline | 1.1.1.1, 1.1.1.2, 1.1.1.3 | 1.2.2.1 (cài 4 bản vá), 6.2.3.30 |
| Network & Remote Access | 3.3.1.1, 3.3.1.2, 3.3.1.3, 4.1.4, 5.1.24 | 2.1.4, 3.1.1 |
| File Permissions & Account | 5.4.3.2 | 1.1.1.11 (chặn 61 module), 7.1.13 |
| Logging | 6.1.2.8, 6.1.2.9 | 6.1.1.1.4, 6.1.1.1.5 (cấu hình xoay vòng) |
| Tổng | 11 FAIL thành 0 FAIL | 8/8 PASS có minh chứng |


Lời nói: Bảng này chia kết quả theo bốn nhóm chủ đề. Network có nhiều mục FAIL nhất vì Docker bật IP forwarding và UFW, SSH cần phê duyệt riêng. Ba mục thủ công cần sửa thật: cài 4 bản vá bảo mật, chặn 61 module filesystem không dùng, và cấu hình xoay vòng journald.

## Slide 19. Nguyễn Văn Lộc: System Baseline

Phần: 04 / Kết quả

Nội dung trên slide:

- Tự động 01: 1.1.1.1 đến 1.1.1.3: cramfs, freevxfs, hfs có trên đĩa nhưng chưa bị chặn, FAIL; sửa bằng blacklist và install /bin/false.
- Tự động 02: 1.2.1.4 (thư mục khóa APT 0755, root) và 1.5.2 (protected_symlinks = 1): đạt sẵn.
- Tự động 03: Script phân biệt module vắng, tích hợp sẵn và đang dùng, không gỡ nhầm module hệ thống cần.
- Thủ công 01: 1.2.2.1: lượt đầu còn 4 bản vá bảo mật; cài xong apt-get -s upgrade báo 0 gói.
- Thủ công 02: 6.2.3.30: augenrules --check báo No change, luật trên đĩa và luật đang chạy khớp nhau.
- Thủ công 03: Mỗi quyết định gắn SHA-256 của tệp minh chứng, sửa tệp là về PENDING.

Lời nói: Phần của Lộc: bên trái là năm mục tự động, bên phải là hai mục thủ công. Mỗi dòng nói trạng thái ban đầu, cách sửa và kết quả.

## Slide 20. Nguyễn Trường Quang: Network & Remote Access

Phần: 04 / Kết quả

Nội dung trên slide:

- Tự động 01: 3.3.1.1 đến 3.3.1.3: Docker bật ip_forward khi mới cài, FAIL; sửa giá trị đang chạy và giá trị lưu bền về 0.
- Tự động 02: 4.1.4: UFW đi ra từ allow sang deny, cần CIS_APPROVE_UFW; vẫn mở DNS, HTTP, HTTPS, NTP, TLS 6514.
- Tự động 03: 5.1.24: SSH từ 0.0.0.0:22 về 172.31.37.96:22, có hẹn giờ hoàn nguyên 5 phút.
- Thủ công 01: 2.1.4: chỉ sshd trên IP riêng; Nginx, containerd, chrony, resolved nằm trên loopback.
- Thủ công 02: 3.1.1: IPv6 bật nhưng chỉ có ::1 và fe80, không có địa chỉ toàn cục.
- Thủ công 03: Nhóm network được sửa cuối cùng vì đụng tới đường SSH và tường lửa.

Lời nói: Phần của Quang: bên trái là năm mục tự động, bên phải là hai mục thủ công. Mỗi dòng nói trạng thái ban đầu, cách sửa và kết quả.

## Slide 21. Nguyễn Văn Nam: File Permissions & Account

Phần: 04 / Kết quả

Nội dung trên slide:

- Tự động 01: 5.4.3.2: chưa đặt TMOUT, FAIL; ghi /etc/profile.d/50-tmout.sh với TMOUT=900, readonly, export.
- Tự động 02: 5.4.3.1 (không có nologin trong /etc/shells), 7.1.1 đến 7.1.3 (passwd, passwd-, group 0644 root): đạt sẵn.
- Tự động 03: Kiểm quyền bằng mặt nạ 07133, sao lưu cả metadata trước khi sửa.
- Thủ công 01: 7.1.13: 20 tệp SUID, SGID, cả 20 thuộc gói phần mềm, 0 bị sửa, 0 vô chủ.
- Thủ công 02: 1.1.1.11: 61 module không dùng vẫn nạp được; chặn cả 61, giữ ext4, overlay, vfat, squashfs.
- Thủ công 03: manual_remediation.yml chỉ chạy với cờ phê duyệt và có bản sao để hoàn nguyên.

Lời nói: Phần của Nam: bên trái là năm mục tự động, bên phải là hai mục thủ công. Mỗi dòng nói trạng thái ban đầu, cách sửa và kết quả.

## Slide 22. Hoàng Xuân Minh Trí: Logging

Phần: 04 / Kết quả

Nội dung trên slide:

- Tự động 01: 6.1.1.1.1, 6.1.2.1, 6.1.2.2: journald chạy, rsyslog đã cài, bật và đang chạy: đạt sẵn.
- Tự động 02: 6.1.2.8: thiếu gói rsyslog-gnutls, FAIL; Remediation cài gói.
- Tự động 03: 6.1.2.9: forward gtls tới 172.31.43.54:6514, x509/name, cần CIS_APPROVE_TLS.
- Thủ công 01: 6.1.1.1.4: tệp journal 0640, thư mục 2755 có setgid, ACL cho nhóm adm đọc.
- Thủ công 02: 6.1.1.1.5: lượt đầu chưa có cấu hình xoay vòng; thêm SystemMaxUse=1G, MaxFileSec=1month.
- Thủ công 03: Kiểm tra cuối: mã cis-verify xuất hiện trong /var/log/cis-remote/nginx.log.

Lời nói: Phần của Trí: bên trái là năm mục tự động, bên phải là hai mục thủ công. Mỗi dòng nói trạng thái ban đầu, cách sửa và kết quả.

## Slide 23. Diễn biến qua sáu mốc trong ngày 14/12

Phần: 04 / Kết quả

Nội dung trên slide:

- Cùng mẫu số 28 ở mọi mốc; không mốc nào có ERROR.
- dashboard.py: lượt đầu 9/28, sau khởi động lại 28/28.
- 01  Lượt chính: 9, rồi 20, rồi 28 PASS. 02  Demo vulnmon: 19 PASS, 9 FAIL, sửa về 28. 03  Sau khởi động lại vẫn 28/28.

Hình và nguồn: `evidence/2026-12-14/report-screenshots/chart.png`, `evidence/2026-12-14/report-screenshots/dashboard.png`

Lời nói: Biểu đồ gom sáu lần đánh giá trong ngày. Ba mốc đầu là lượt chính trên máy sạch. Hai mốc giữa là lượt demo với lỗi cố ý. Mốc cuối là sau khi Learner Lab mở lại và máy khởi động lại. Trang dashboard bên phải do dashboard.py tạo từ chính các nhật ký đó.

## Slide 24. Sau khởi động lại: cấu hình vẫn giữ, ứng dụng vẫn chạy

Phần: 04 / Kết quả

Nội dung trên slide:

- Victim khởi động lúc 15:22:10 UTC; Re-audit 15:26 vẫn 28/28.
- SSH chỉ nghe 172.31.37.96:22; UFW chặn vào và ra mặc định.
- cis-verify: ok=25, failed=0, HTTP 200, TLS hai chiều PASS.
- Controller: rsyslog nghe 172.31.43.54:6514, nhận đúng mã cis-verify.

Hình và nguồn: `evidence/2026-12-14/report-screenshots/reboot.png`, `evidence/2026-12-14/report-screenshots/ssh.png`, `evidence/2026-12-14/report-screenshots/verify.png`, `evidence/2026-12-14/report-screenshots/receiver.png`

Lời nói: Sửa xong mà khởi động lại bị trả về như cũ thì không có giá trị. Khi phiên lab mở lại, hai máy khởi động từ trạng thái dừng. Re-audit vẫn 28/28, IP forwarding vẫn 0, SSH vẫn chỉ nghe IP riêng, Nginx trả HTTP 200 và log vẫn về Controller qua TLS.

## Slide 25. Minh chứng thủ công: ảnh chụp terminal

Phần: 04 / Kết quả

Nội dung trên slide:

- 6.1.1.1.5: cấu hình xoay vòng journald đang có hiệu lực.
- 1.1.1.11: 61 module không dùng đã bị chặn, không còn module nạp được.
- 2.1.4: chỉ các dịch vụ đã duyệt đang lắng nghe.
- 1.2.2.1: không còn bản cập nhật bảo mật nào chờ cài.
- manual.py trả về 8/8 mục PASS, khớp mã băm minh chứng.

Hình và nguồn: `evidence/2026-12-14/manual/review-20261214T121843Z/screenshots/6.1.1.1.5.png`, `evidence/2026-12-14/manual/review-20261214T121843Z/screenshots/1.1.1.11.png`, `evidence/2026-12-14/manual/review-20261214T121843Z/screenshots/2.1.4.png`, `evidence/2026-12-14/manual/review-20261214T121843Z/screenshots/1.2.2.1.png`, `evidence/2026-12-14/manual/review-20261214T121843Z/screenshots/decisions.png`

Lời nói: Mỗi mục thủ công có một ảnh chụp phiên terminal chạy lệnh thật trên Victim, cùng file minh chứng gốc và file quyết định trong repo, thư mục evidence/2026-12-14/manual.

## Slide 26. Kiểm thử mã nguồn: chạy lại tại commit 3c57918

Phần: 04 / Kết quả

Nội dung trên slide:

- 01: unittest: 49 bài đạt (12 cấu hình nền, 22 nhật ký, 15 hệ thống báo cáo).
- 02: account_test.sh: 195 kiểm tra đạt, gồm bit quyền, liên kết, sao lưu, chế độ xem trước.
- 03: baseline_scripts_test.sh: 10 script đúng cú pháp, 12 bài đạt.
- 04: network_member2_test.sh: 72 kiểm tra đạt, gồm T7b cho khóa forwarding ghép cặp.
- Chạy trong WSL, không đụng tới EC2.

Hình và nguồn: `evidence/2026-12-14/report-screenshots/tests.png`

Lời nói: Ngoài chạy trên máy thật, nhóm có bộ kiểm thử dùng thư mục tạm và lệnh giả lập, nên thử được cả nhánh lỗi mà không làm hỏng EC2. Bài T7b được thêm sau khi demo phát hiện lỗi khóa ghép cặp, để lỗi đó không quay lại.

## Slide 27. Kết quả đạt được

Phần: 05 / Kết luận

Nội dung trên slide:

- 01: Một quy trình Ansible chạy cả 28 mục: Audit, Remediation, Re-audit, kiểm tra ứng dụng.
- 02: Trên cặp EC2 mới: từ 9 PASS lên 28/28 PASS, ứng dụng vẫn chạy (failed=0).
- 03: Mục thủ công có minh chứng gắn SHA-256, không gán PASS bằng tay.
- 04: vulnmon tạo lỗi thật; demo bắt được và sửa một bug remediation (PR #4).
- 05: Kiểm thử: test Python và shell cho các role, syntax-check mọi playbook.

Lời nói: Tóm lại, nhóm đã chuyển các khuyến nghị CIS được giao thành một quy trình Ansible chạy lại được, có cơ chế an toàn, có minh chứng, và đã chứng minh trên máy thật lẫn trên vi phạm được tạo cố ý.

## Slide 28. Hạn chế và hướng phát triển

Phần: 05 / Kết luận

Nội dung trên slide:

- Hạn chế 01, lab tạm thời: IP public đổi sau mỗi lần start Learner Lab.
- Hạn chế 02, smoke test chưa đủ nhánh: chủ yếu xác nhận nhánh SKIP trên máy đã harden.
- Hạn chế 03, chưa thử từ bản clone sạch: bốn người cùng dùng Controller chưa kiểm thử.
- Hạn chế 04, chỉ 28 mục: không tuyên bố tuân thủ toàn bộ CIS Benchmark.
- Hướng phát triển 01, mở rộng phạm vi: thêm khuyến nghị và phiên bản Ubuntu khác.
- Hướng phát triển 02, chạy định kỳ: phát hiện cấu hình bị trôi theo thời gian.
- Hướng phát triển 03, đưa vào CI: chạy test và syntax-check ở mỗi pull request.
- Hướng phát triển 04, đối chiếu công cụ có sẵn: so với Ubuntu Security Guide, OpenSCAP.

Lời nói: Hạn chế: lab là môi trường tạm, smoke test chưa phủ hết các nhánh, chưa thử dựng lại từ bản clone sạch, và phạm vi chỉ là 28 mục. Hướng phát triển: mở rộng thêm khuyến nghị, chạy định kỳ để phát hiện cấu hình bị trôi, đưa kiểm thử vào CI và đối chiếu với USG hoặc OpenSCAP.

## Slide 29. vulnmon: tạo vi phạm thật để có cái mà sửa

Phần: 06 / Demo

Nội dung trên slide:

- Vì sao cần 01: Ubuntu mặc định đạt sẵn nhiều mục, Remediation chỉ toàn SKIP.
- Vì sao cần 02: agent Rust, service systemd.
- Vì sao cần 03: 17 lỗ hổng V01 đến V17, 15 lỗ hổng ánh xạ vào mục CIS.
- Cách dùng 01: install.sh chọn lỗ hổng.
- Cách dùng 02: ví dụ HOLES="V03 V10 V12"; check.sh báo VULN hoặc OK.
- Cách dùng 03: uninstall.sh khôi phục máy từ file trạng thái.

Lời nói: Trên máy sạch nhiều mục đạt sẵn, nên Remediation không có gì để sửa và không chứng minh được gì. vulnmon là agent viết bằng Rust, cố ý cài 17 lỗ hổng, ví dụ V05 nạp module cramfs, V12 đổi quyền /etc/group thành 0664. Có thể chọn từng lỗ hổng khi cài, kiểm tra bằng check.sh và gỡ sạch bằng uninstall.sh.

## Slide 30. Demo: tạo lỗi thật, sửa tự động, 28/28 PASS

Phần: 06 / Demo

Nội dung trên slide:

- 0:00  8 mục thủ công đã có quyết định. 0:02  Cài 8 lỗ hổng vulnmon lên Victim. 0:04  Audit: 19 PASS, 9 FAIL. 0:31  Remediation: 8 FIXED, 0 ERROR. 1:03  Re-audit: 28/28 PASS. 1:29  Kiểm tra ứng dụng: failed=0.

Hình và nguồn: `evidence/2026-12-14/demo3/demo.mp4`

| Mốc | Bước | Kết quả trong video | Điều cần nói |
|---|---|---|---|
| 0:00 | `manual.py` | 8 mục thủ công PASS | Mỗi quyết định gắn SHA-256 của file minh chứng |
| 0:02 | Cài vulnmon, `check.sh` | Các lỗ hổng báo VULN | Tạo 8 vi phạm thật trên máy đã harden |
| 0:04 | `cis-audit all` | 19 PASS, 9 FAIL (67,86%) | FAIL ở 3.3.1.x, 5.4.3.x, 7.1.3, 6.1.2.2, 1.2.1.4, 1.5.2 |
| 0:31 | `cis-remediate all` | 8 FIXED, 0 ERROR | Mỗi mục có sao lưu và tự kiểm lại; 3.3.1.2 tự đạt sau khi sửa 3.3.1.1 |
| 1:03 | `cis-reaudit all` | **28 PASS, 0 FAIL (100%)** | 100% là của 28 mục được chọn, không phải toàn bộ CIS Benchmark |
| 1:29 | `cis-verify final` | `failed=0`, Nginx HTTP 200 | Harden không làm hỏng dịch vụ |

Lời nói: Video quay thật trên Learner Lab ngày 14/12, dài 1 phút 46 giây; bấm vào video để phát, có thể tua đoạn máy chạy. Victim đã harden được cài tám lỗ hổng bằng vulnmon, Audit phát hiện 9 FAIL, Remediation sửa 8 mục và mục 3.3.1.2 tự đạt theo 3.3.1.1, Re-audit ra 28/28 PASS, kiểm tra ứng dụng vẫn đạt. Sau khi quay, vulnmon đã được gỡ.

## Slide 31. Bài học: demo bằng lỗi thật bắt được bug

Phần: 06 / Demo

Nội dung trên slide:

- Hiện tượng: Lần quay đầu, Remediation 3.3.1.1 và 3.3.1.2 báo ERROR, Re-audit còn 2 FAIL.
- Nguyên nhân: Kernel giữ ip_forward và conf.all.forwarding luôn bằng nhau.
- Bài học: máy sạch không lộ lỗi này, phải tạo vi phạm thật mới thấy.
- vulnmon đặt cả hai khóa forwarding bằng 1.
- Script chỉ comment khóa của mình, giá trị bị kéo về 1, script rollback.
- Script comment luôn khóa ghép cặp.
- Thêm test T7b: 72/72 đạt, merge PR #4.

Lời nói: Lần quay demo đầu tiên, remediation 3.3.1.1 và 3.3.1.2 báo lỗi. Nguyên nhân: kernel đồng bộ hai khóa ip_forward và conf.all.forwarding, nên khi chỉ comment một dòng, dòng còn lại kéo giá trị về 1 và script tự rollback. Nhóm sửa để comment cả khóa ghép cặp, thêm test mô phỏng hành vi kernel, rồi quay lại demo thành công.

## Slide 32. Cảm ơn và tài liệu tham khảo

Nội dung trên slide:

- TÀI LIỆU THAM KHẢO: CIS, CIS Ubuntu Linux 24.04 LTS Benchmark v2.0.0
- Ansible Documentation: ansible-core 2.17
- rsyslog documentation: TLS-secured syslog
- freedesktop.org: journald.conf, sysctl.d
- Docker documentation: dockerd ip-forward
- AWS Academy Learner Lab: Mã nguồn và minh chứng: github.com/siinn1706/NT542

Lời nói: Phần trình bày của nhóm đến đây là hết. Nhóm sẵn sàng nhận câu hỏi.

---

## Phần không đưa vào (chờ quyết định)

- Bài MongoDB replica set bằng Ansible (`docs/mongodb-replicaset-ansible-aws.md`): bài tập riêng, không thuộc đồ án CIS.
- Hai ảnh ns-3 ở thư mục gốc (`Screenshot 2026-10-27 ...`): không liên quan đề tài CIS.
- File `Thống kê nội dung CIS - Trí.xlsx`: danh sách 333 dòng mục CIS kèm thời gian thực hiện, có thể dùng nếu cần một slide về khối lượng khảo sát.
