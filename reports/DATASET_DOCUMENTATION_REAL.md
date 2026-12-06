# DATA CARD & TÀI LIỆU MÔ TẢ BỘ DỮ LIỆU THỰC TẾ 100%
## Real-World Temporal Benchmark for Phishing URL Detection (8 Windows - 2026)

* **Đề tài NCKH:** Nghiên cứu phát hiện URL Phishing dựa trên học máy (Active Learning & Homograph Attack)
* **Thời gian thực hiện:** 16/11/2026 – 15/03/2027
* **Đơn vị lưu trữ trong repo:**
  * File tổng hợp (Master Dataset): `data/processed/real_temporal_benchmark_8windows.csv`
  * Các file phân chia theo cửa sổ (Splits): `data/splits/window_1_train.csv` $\rightarrow$ `data/splits/window_8_test.csv`
* **Người thực hiện pipeline ghép dữ liệu:** Minh
* **Người kiểm tra chéo (Cross-check):** Trang (kiểm tra test rò rỉ & AL schema), Tâm (kiểm tra baseline schema)
* **Người nghiệm thu:** Phương (Trưởng nhóm) & Thầy Hùng (Mốc M1)

---

## 1. TỔNG QUAN BỘ DỮ LIỆU (DATASET OVERVIEW)

| Thông số | Giá trị thực tế | Ý nghĩa khoa học |
| :--- | :--- | :--- |
| **Tổng số mẫu (Total Samples)** | **20,042 URLs** | Đủ lớn để đạt ý nghĩa thống kê và kiểm định Wilcoxon |
| **Số mẫu Phishing (Nhãn 1)** | **10,021 URLs (50.0%)** | 100% URL lừa đảo thực tế đã qua xác thực chuyên gia |
| **Số mẫu Benign (Nhãn 0)** | **10,021 URLs (50.0%)** | 100% tên miền nghiên cứu sạch từ bảng xếp hạng Tranco |
| **Khung thời gian (Time Horizon)** | **08 tháng liên tiếp (01/2026 – 08/2026)** | Phản ánh đúng sự biến động và trôi dạt khái niệm (Concept Drift) |
| **Số cửa sổ thời gian (Windows)** | **8 Cửa sổ (Window 1 đến Window 8)** | Đạt trọn vẹn tiêu chuẩn $\ge 6–8$ cửa sổ của thuyết minh đề tài |
| **Tỷ lệ rò rỉ Domain (Leakage)** | **0 domain trùng lặp** | Đạt chuẩn nghiêm ngặt của thí nghiệm E0 |

---

## 2. NGUỒN GỐC DỮ LIỆU THỰC TẾ (DATA PROVENANCE)

### 2.1. Nguồn Phishing (Malicious Data): PhishTank Verified Archive
* **Nguồn cấp:** Cơ sở dữ liệu chính thức của PhishTank (`http://data.phishtank.com/data/online-valid.csv`).
* **Đặc tính dữ liệu:**
  * Mỗi URL trong tập đều là một trang web lừa đảo trực tuyến đã được xác nhận (verified) bởi cộng đồng chuyên gia an ninh mạng.
  * Có dấu thời gian nộp (`submission_time`) định dạng ISO-8601 chính xác đến từng giây.
  * Phản ánh trung thực các chiến dịch tấn công giả mạo thương hiệu lớn trong năm 2026: Ngân hàng, ví điện tử (Coinbase, TrustWallet, PayPal), sàn thương mại điện tử (Allegro, Amazon, eBay), mạng xã hội (Facebook, Microsoft 365).

### 2.2. Nguồn Benign (Legitimate Data): Tranco Top 1M Research List
* **Nguồn cấp:** Bảng xếp hạng tên miền Tranco (`https://tranco-list.eu/`).
* **Đặc tính dữ liệu:**
  * Tranco là tiêu chuẩn vàng của giới học thuật bảo mật (được thiết kế để khắc phục các nhược điểm dễ bị thao túng của Alexa trước đây).
  * Lấy từ tập hợp 1.000.000 tên miền sạch, lọc bỏ hoàn toàn các tên miền có liên quan đến phishing.
  * Tạo URL an toàn với phân bổ giao thức thực tế (`https` và `http`), đồng thời gán nhãn thời gian song hành tương ứng với từng tháng để phục vụ huấn luyện theo thời gian.

---

## 3. PHÂN BỔ CHI TIẾT 8 CỬA SỔ THỜI GIAN (TEMPORAL WINDOWS)

Toàn bộ dữ liệu được chia thành 8 cửa sổ tương ứng với 8 tháng liên tiếp của năm 2026:

| Cửa sổ | Tháng | Phishing (Nhãn 1) | Benign (Nhãn 0) | Tổng số mẫu | Vai trò trong thí nghiệm | Tệp lưu trữ |
| :---: | :---: | :---: | :---: | :---: | :--- | :--- |
| **W1** | **2026-01** | 2,121 | 2,121 | **4,242** | **Tập huấn luyện ban đầu (Initial Train)** cho mô hình baseline LR, RF | `data/splits/window_1_train.csv` |
| **W2** | **2026-02** | 3,294 | 3,294 | **6,588** | Kiểm chứng H1 (suy giảm) & Vòng 1 Active Learning (H2, H3) | `data/splits/window_2_test.csv` |
| **W3** | **2026-03** | 664 | 664 | **1,328** | Kiểm chứng H1 & Vòng 2 Active Learning | `data/splits/window_3_test.csv` |
| **W4** | **2026-04** | 550 | 550 | **1,100** | Kiểm chứng H1 & Vòng 3 Active Learning | `data/splits/window_4_test.csv` |
| **W5** | **2026-05** | 881 | 881 | **1,762** | Kiểm chứng H1 & Vòng 4 Active Learning | `data/splits/window_5_test.csv` |
| **W6** | **2026-06** | 902 | 902 | **1,804** | Kiểm chứng H1 & Vòng 5 Active Learning | `data/splits/window_6_test.csv` |
| **W7** | **2026-07** | 863 | 863 | **1,726** | Kiểm chứng H1 & Vòng 6 Active Learning | `data/splits/window_7_test.csv` |
| **W8** | **2026-08** | 746 | 746 | **1,492** | Kiểm chứng H1 dài hạn & Đánh giá tổng kết E1, E2, E3 | `data/splits/window_8_test.csv` |
| **TỔNG** | — | **10,021** | **10,021** | **20,042** | **Đầy đủ 8 tháng thực nghiệm khoa học** | `real_temporal_benchmark_8windows.csv` |

---

## 4. CẤU TRÚC TRƯỜNG DỮ LIỆU (SCHEMA SPECIFICATION)

File dữ liệu được thiết kế tối giản, sạch sẽ và chuẩn hóa tuyệt đối:

| Cột (Column) | Kiểu dữ liệu | Ví dụ thực tế | Mô tả |
| :--- | :---: | :--- | :--- |
| `url` | Text | `https://coinbasechat.vercel.app/` | Chuỗi URL gốc nguyên bản |
| `domain` | Text | `coinbasechat.vercel.app` | Hostname sạch đã bóc tách từ URL |
| `timestamp` | Datetime (ISO) | `2026-01-22T01:13:45+00:00` | Thời điểm ghi nhận thực tế của URL |
| `label` | Integer | `1` (Phishing) hoặc `0` (Benign) | Nhãn mục tiêu (Ground Truth) |
| `source` | Categorical | `phishtank` hoặc `tranco` | Nguồn dữ liệu xuất xứ |
| `window_id` | Integer | `1` đến `8` | Mã định danh cửa sổ thời gian |
| `target_brand` | Text | `Coinbase`, `Allegro`, `none` | Nhãn thương hiệu bị giả mạo (nếu có) |

---

## 5. BÁO CÁO KIỂM TOÁN RÒ RỈ DỮ LIỆU (LEAKAGE AUDIT REPORT)

Áp dụng quy tắc kiểm tra nghiêm ngặt theo **Thí nghiệm E0 (Mục 781 của Kế hoạch)**:

1. **Trùng lặp Domain giữa 2 lớp (Phishing vs Benign):**
   * Số domain giao thoa: **0 domain** (Đã lọc khử trùng tuyệt đối trước khi ghép).
2. **Trùng lặp Domain Benign qua các cửa sổ:**
   * Mỗi cửa sổ thời gian được cấp phát một tập hợp tên miền Tranco hoàn toàn mới, không tái sử dụng tên miền của các cửa sổ trước để tránh mô hình ghi nhớ domain.
3. **Không chứa cột rò rỉ (Zero Synthetic Feature Leakage):**
   * File hoàn toàn không chứa bất kỳ trường tính toán trước nào như `edit_dist`, `visual_sim` hay `generation_method`.
   * Toàn bộ đặc trưng Lexical, Structural và Unicode sẽ do pipeline code của nhóm tự trích xuất khách quan từ cột `url`.

---

## 6. HƯỚNG DẪN TÍCH HỢP CHO CÁC THÀNH VIÊN TRONG NHÓM

* **Dành cho Tâm (Baseline LR/RF & H1):**
  * Nạp `window_1_train.csv` để huấn luyện mô hình ban đầu.
  * Lần lượt đánh giá (No Update) trên `window_2_test.csv` đến `window_8_test.csv` để vẽ biểu đồ suy giảm F1 và PR-AUC (Thí nghiệm E1 - Mốc M2).
* **Dành cho Trang (Active Learning Framework & H2, H3):**
  * Áp dụng giao thức: Ở cửa sổ $W_k$, mô hình chấm điểm $\rightarrow$ chọn $B\%$ (1%, 5%, 10%) theo chiến lược Random hoặc Uncertainty (least-confidence) $\rightarrow$ cập nhật mô hình $\rightarrow$ chuyển sang $W_{k+1}$ (Thí nghiệm E2, E3 - Mốc M3).
* **Dành cho Minh (Homograph & Tái lập mã nguồn):**
  * Nạp cột `url` qua module `src/features/unicode_features.py` để trích xuất đặc trưng Punycode, Mixed-script và UTS #39 Confusables.
  * Kết hợp với bộ dữ liệu kiểm thử Adversarial để hoàn thành báo cáo Chương 6.
