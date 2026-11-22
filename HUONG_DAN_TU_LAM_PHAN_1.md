# CẨM NANG HƯỚNG DẪN TỰ LÀM: PHẦN 1 (THÁNG THỨ NHẤT - TUẦN 1 ĐẾN TUẦN 4)
> **Đề tài NCKH:** Phát hiện URL Phishing dựa trên học máy (Active Learning & Homograph Attack)  
> **Thời gian:** 16/11/2026 – 13/12/2026  
> **Người thực hiện:** Minh  
> **Người phối hợp:** Linh  
> **Người kiểm tra chéo (Cross-check):** Tâm (T13, T14), Trang (T14, T06)  
> **Người nghiệm thu nội bộ:** Phương (Trưởng nhóm)  
> **Giảng viên hướng dẫn duyệt mốc M1, M2:** Thầy Hùng  

---

## MỤC LỤC
1. [Tổng quan mục tiêu Phần 1](#1-tổng-quan-mục-tiêu-phần-1)
2. [Cấu trúc mã nguồn đã dựng sẵn](#2-cấu-trúc-mã-nguồn-đã-dựng-sẵn)
3. [Nhiệm vụ 1 (Tuần 1): Audit Dữ liệu Homograph (T13)](#3-nhiệm-vụ-1-tuần-1-audit-dữ-liệu-homograph-t13)
4. [Nhiệm vụ 2 (Tuần 2–3): Trích xuất Đặc trưng Unicode & UTS #39 (T14)](#4-nhiệm-vụ-2-tuần-23-trích-xuất-đặc-trưng-unicode--uts-39-t14)
5. [Nhiệm vụ 3 (Tuần 4): Phân tách Dữ liệu Adversarial theo source_domain](#5-nhiệm-vụ-3-tuần-4-phân-tách-dữ-liệu-adversarial-theo-source_domain)
6. [Quy trình nộp việc & Nghiệm thu chuẩn nhóm (Mô hình hoạt động)](#6-quy-trình-nộp-việc--nghiệm-thu-chuẩn-nhóm-mô-hình-hoạt-động)
7. [Lệnh chạy kiểm thử tự động 1-click](#7-lệnh-chạy-kiểm-thử-tự-động-1-click)

---

## 1. TỔNG QUAN MỤC TIÊU PHẦN 1

Trong tháng đầu tiên (16/11 – 13/12/2026), cả nhóm tập trung vào **Dữ liệu và Nền tảng** để hướng tới 2 mốc nghiệm thu lớn:
* **Mốc M1 (29/11/2026):** Chốt dataset chuẩn thời gian; repo chạy được pipeline end-to-end; có báo cáo audit homograph.
* **Mốc M2 (20/12/2026):** Benchmark v1 + kiểm tra rò rỉ đạt; baseline LR/RF; biểu đồ suy giảm H1; duyệt giao thức đánh giá T24.

**Vai trò riêng của Minh trong Phần 1:**
1. **Tuần 1 (hạn 22/11 - HÔM NAY):** Hoàn thành Audit bộ dữ liệu Homograph (`T13`), phát hiện rò rỉ dữ liệu.
2. **Tuần 2 (hạn 28/11):** Xây dựng module đặc trưng Unicode v0 (`T14`).
3. **Tuần 3 (hạn 04/12):** Hoàn thiện module đặc trưng Unicode v1 + bộ Unit Test 20 URL benchmark theo UTS #39 Confusables.
4. **Tuần 4 (hạn 13/12):** Tách tập dữ liệu Adversarial theo `source_domain` không trùng lặp và chạy baseline lexical-only.

---

## 2. CẤU TRÚC MÃ NGUỒN ĐÃ DỰNG SẴN

Thư mục làm việc `m:\CV_phishing` đã được khởi tạo chuẩn hóa theo đúng cam kết trong Kế hoạch:

```text
m:\CV_phishing\
├── configs/
│   └── config.yaml                 # Cấu hình seed (42, 123,...), đường dẫn, tham số
├── data/
│   ├── raw/                        # Chứa dữ liệu gốc (không sửa đổi, có gitkeep)
│   ├── processed/                  # Dữ liệu sau khi trích xuất đặc trưng
│   └── splits/                     # Tập train/test sau khi chia theo domain
├── reports/
│   └── homograph_audit_report.md   # Báo cáo Audit nhiệm vụ T13 nộp cho Phương & Tâm
├── scripts/
│   └── run_phase1.ps1              # Script tự động chạy kiểm thử 1-click toàn bộ Phần 1
├── src/
│   ├── data/
│   │   ├── audit_homograph.py      # Công cụ audit dataset & phát hiện rò rỉ (T13)
│   │   └── split_homograph.py      # Công cụ chia tập dữ liệu theo source_domain
│   └── features/
│       └── unicode_features.py     # Module trích xuất đặc trưng Unicode UTS #39 (T14)
├── tests/
│   └── test_unicode_features.py    # Bộ Unit Test 20 URL benchmark UTS #39
├── requirements.txt                # Thư viện phụ thuộc
├── .gitignore                      # Không commit dữ liệu lớn lên Git
└── HUONG_DAN_TU_LAM_PHAN_1.md      # Tài liệu này
```

---

## 3. NHIỆM VỤ 1 (TUẦN 1): AUDIT DỮ LIỆU HOMOGRAPH (T13)

### 3.1. Bản chất vấn đề & Vì sao phải Audit?
Khi làm đề tài về URL Phishing, đặc biệt là tấn công Homograph:
1. **Tỉ lệ dữ liệu nhân tạo (`is_synthetic`):** Nhiều bộ dữ liệu homograph trên mạng được sinh tự động bằng thuật toán hoán đổi ký tự (synthetic) chứ không phải URL do hacker đăng ký thực tế. Dữ liệu nhân tạo thường làm mô hình học máy đạt điểm cao bất thường (lạc quan hóa). Kế hoạch yêu cầu Minh phải kiểm tra và sau này báo cáo riêng rẽ hiệu năng giữa nhóm thật và nhóm sinh.
2. **Nguy cơ rò rỉ dữ liệu (Data Leakage):** Nhiều tập dữ liệu có sẵn các cột như:
   * `edit_dist_to_source` (khoảng cách Levenshtein tới domain gốc).
   * `visual_sim_score` (điểm tương đồng thị giác).
   * `generation_method` (phương pháp hoán đổi ký tự).  
   *Nếu để các cột này làm đặc trưng huấn luyện, mô hình sẽ "học vẹt" và đạt F1-score 100% ảo. Bắt buộc phải loại bỏ hoàn toàn các cột này.*
3. **Trùng lặp tên miền gốc (`source_domain`):** Nếu một domain như `google.com` có URL biến thể nằm ở cả tập Train và tập Test, mô hình sẽ nhớ mặt tên miền chứ không học được đặc trưng tổng quát.

### 3.2. Cách tự chạy công cụ Audit
Bạn mở Terminal (PowerShell) tại thư mục `m:\CV_phishing` và chạy:

```powershell
# Chạy audit trên bộ dữ liệu kiểm thử chuẩn
& "C:\Users\ADMIN\AppData\Local\Programs\Python\Python312\python.exe" src/data/audit_homograph.py --sample

# Hoặc khi có file CSV dữ liệu thật từ Linh gửi:
& "C:\Users\ADMIN\AppData\Local\Programs\Python\Python312\python.exe" src/data/audit_homograph.py --csv "data/raw/homograph_raw.csv" --out "reports/homograph_audit_report.md"
```

### 3.3. Kết quả bàn giao
Công cụ sẽ tự động xuất file báo cáo tại [homograph_audit_report.md](file:///m:/CV_phishing/reports/homograph_audit_report.md). Bạn gửi file này cho **Tâm** kiểm tra chéo và báo cho **Phương** nghiệm thu Tuần 1.

---

## 4. NHIỆM VỤ 2 (TUẦN 2–3): TRÍCH XUẤT ĐẶC TRƯNG UNICODE & UTS #39 (T14)

### 4.1. Bản chất kỹ thuật của Tấn công Homograph
Kẻ tấn công thay thế các ký tự Latinh (ASCII) bằng các ký tự phi Latinh có hình dạng giống hệt từ các bảng chữ cái khác (Cyrillic, Greek):
* Chữ `а` tiếng Nga (Cyrillic `\u0430`) trông y hệt chữ `a` tiếng Anh (Latin `\u0061`).
* Chữ `о` tiếng Nga (Cyrillic `\u043E`) trông y hệt chữ `o` tiếng Anh (Latin `\u006F`).
* Chữ `ν` tiếng Hy Lạp trông giống chữ `v` tiếng Anh.
* Kỹ thuật **Punycode**: Trình duyệt sẽ mã hóa tên miền quốc tế IDN thành dạng `xn--...` (ví dụ `аpple.com` biến thành `xn--pple-43d.com`).

### 4.2. Các đặc trưng đã được lập trình trong `src/features/unicode_features.py`
1. `unicode_has_punycode`: Phát hiện tiền tố `xn--`.
2. `unicode_is_mixed_script`: Phát hiện việc trộn lẫn nhiều bảng chữ cái trong cùng một hostname (ví dụ vừa Latin vừa Cyrillic).
3. `unicode_confusable_replacements`: Đếm số ký tự tương đồng thị giác theo bảng chuẩn **Unicode Technical Standard #39 (UTS #39 Confusables)**.
4. `unicode_is_skeleton_transformed`: Cờ báo hiệu domain có bị thay đổi khi chuẩn hóa về Skeleton hay không.
5. `unicode_has_zero_width`: Phát hiện các ký tự tàng hình (Zero Width Space `\u200b`, Zero Width Joiner, Bidi overrides).

### 4.3. Cách tự kiểm thử trên 20 URL Benchmark
Kế hoạch yêu cầu kiểm thử độc lập trên 20 URL (10 URL lành tính thuần Latin và 10 URL tấn công homograph/punycode). Bạn chạy:

```powershell
& "C:\Users\ADMIN\AppData\Local\Programs\Python\Python312\python.exe" tests/test_unicode_features.py
```
> Tiêu chí đạt: Toàn bộ **20/20 URL** phải hiển thị `PASSED [V]`.

---

## 5. NHIỆM VỤ 3 (TUẦN 4): PHÂN TÁCH DỮ LIỆU ADVERSARIAL THEO SOURCE_DOMAIN

### 5.1. Quy tắc chia tập không rò rỉ (Group-based Split)
Tệp `src/data/split_homograph.py` đã cài đặt thuật toán chia tập theo group `source_domain`:
* Tất cả các biến thể homograph của `paypal.com` sẽ **hoặc** nằm toàn bộ trong `train.csv`, **hoặc** nằm toàn bộ trong `test.csv`.
* Số lượng `source_domain` trùng lặp giữa Train và Test bắt buộc phải bằng **0**.

### 5.2. Cách chạy
```powershell
& "C:\Users\ADMIN\AppData\Local\Programs\Python\Python312\python.exe" src/data/split_homograph.py
```

---

## 6. QUY TRÌNH NỘP VIỆC & NGHIỆM THU CHUẨN NHÓM (MÔ HÌNH HOẠT ĐỘNG)

Theo tài liệu **MÔ HÌNH HOẠT ĐỘNG** của nhóm:
1. **Quản lý trạng thái:**
   * Vào bảng công việc (Trello / Notion / GitHub Projects).
   * Kéo thẻ `T13` từ `In Progress` sang `Review/Testing`.
   * Đính kèm link file [reports/homograph_audit_report.md](file:///m:/CV_phishing/reports/homograph_audit_report.md).
   * Gắn thẻ `@Tâm` để nhờ kiểm tra chéo và `@Phương` để chờ nghiệm thu.
2. **Quy tắc thứ Năm (Thursday Rule):**
   * Mọi Pull Request (PR) liên quan đến code `unicode_features.py` hoặc `audit_homograph.py` phải tạo trước **23:59 ngày thứ Năm hàng tuần**.
   * Nhánh làm việc quy ước: `feature/t13-audit-homograph` hoặc `feature/t14-unicode-features`.
3. **Tiêu chuẩn hoàn thành (`Done`):**
   * Chỉ khi người check chéo (Tâm) xác nhận chạy lại script thành công và Lead (Phương) phê duyệt thì công việc mới được chuyển sang `Done`.

---

## 7. LỆNH CHẠY KIỂM THỬ TỰ ĐỘNG 1-CLICK

Để chạy kiểm thử nhanh toàn bộ kết quả của Phần 1 chỉ bằng 1 câu lệnh duy nhất:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/run_phase1.ps1
```

Script này sẽ tự động:
1. Chạy audit dữ liệu homograph và xuất báo cáo markdown.
2. Chạy 20 benchmark unit tests đặc trưng Unicode.
3. Báo cáo trạng thái hoàn thành tổng thể.
