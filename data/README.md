# TÀI LIỆU DỮ LIỆU & BÁO CÁO NGUỒN GỐC (DATA SPECIFICATION & PROVENANCE)
## Hệ thống Dữ liệu Nghiên cứu Hoàn chỉnh: Benchmark Thời gian & Phishing Đồng hình

Thư mục `data/` chứa đầy đủ 2 bộ dữ liệu cốt lõi theo đúng đề cương Thuyết minh NCKH:
1. **Bộ Dữ liệu 1 (Lõi bắt buộc O1–O3, H1–H3):** `real_temporal_benchmark_8windows.csv` (20,042 URL) - Benchmark theo thời gian & Active Learning.
2. **Bộ Dữ liệu 2 (Bổ trợ O4, H4):** `homograph_clean_benchmark.csv` (100,000 URL) - Chuyên biệt về Tấn công Đồng hình (Homograph & Adversarial Attack).

---

## BỘ DỮ LIỆU 1: BENCHMARK THEO THỜI GIAN (H1, H2, H3)
* **Tệp dữ liệu:** `data/real_temporal_benchmark_8windows.csv` (20,042 dòng)
* **Phân chia theo cửa sổ:** `data/splits/window_1_train.csv` $\rightarrow$ `data/splits/window_8_test.csv`
* **Nguồn gốc:**
  * **Phishing (Nhãn 1):** PhishTank Verified Online Database (`submission_time` thực tế từ 01/2026 đến 08/2026).
  * **Benign (Nhãn 0):** Tranco Top 1M Legitimate Research Domains (song hành theo từng tháng, 0 trùng lặp domain).
* **Mục đích:**
  * Kiểm chứng **Giả thuyết H1 (Concept Drift):** Hiệu năng suy giảm theo thời gian khi không cập nhật mô hình.
  * Kiểm chứng **Giả thuyết H2, H3 (Active Learning):** So sánh hiệu quả giữa Uncertainty Sampling và Random Sampling dưới các mức ngân sách 1%, 5%, 10%.

---

## BỘ DỮ LIỆU 2: PHISHING ĐỒNG HÌNH & ADVERSARIAL (H4)
* **Tệp dữ liệu sạch:** `data/homograph_clean_benchmark.csv` (100,000 dòng)
* **Phân chia Train / Test:** `data/splits/homograph_train.csv` (70,071 mẫu) và `data/splits/homograph_test.csv` (29,929 mẫu).
* **Nguồn gốc:** Kho dữ liệu chuyên sâu Adversarial Homograph Detection (Ali Shan).

### Vì sao Phishing đồng hình bắt buộc phải có một bộ dữ liệu chuyên biệt?
1. **Tỉ lệ ngoài đời thực cực kỳ hiếm (< 0.1%):**
   * Trong 43,000 URL thực tế tải về từ PhishTank, số lượng URL chứa Punycode (`xn--`) chỉ có **25 URL** và ký tự phi ASCII chỉ có **8 URL**. 
   * Nếu chỉ dựa vào dữ liệu feed thông thường, mô hình sẽ không có đủ dữ liệu để học, và việc kiểm thử khả năng phòng thủ trước các cuộc tấn công tinh vi sẽ hoàn toàn mất tính khả thi.
2. **Độ phức tạp kỹ thuật cao:**
   * Tấn công đồng hình không chỉ là thay đổi một chữ cái thông thường, mà sử dụng:
     * Ký tự tương đồng thị giác theo chuẩn **Unicode UTS #39 Confusables** (Cyrillic `а, о, е, р`, Greek `ο, ν`).
     * Trộn bảng chữ cái (Mixed-script).
     * Ký tự tàng hình (Zero-width injection: `U+200B`, `U+200C`).
     * Đảo chiều hiển thị (BiDi override: `U+202E`).
     * Ký tự cú pháp tương đồng (dấu chấm fullwidth `。`, gạch chéo phân số `⁄`).
3. **Đã làm sạch rò rỉ dữ liệu (Sanitized Zero-Leakage):**
   * Tệp gốc có sẵn các cột nội bộ tính sẵn như `edit_dist_to_source`, `visual_sim_score`, `generation_method`.
   * **Chúng tôi đã chạy script lọc bỏ hoàn toàn 3 cột rò rỉ này**, bảo đảm mô hình phải tự trích xuất đặc trưng thuần túy từ chuỗi URL bằng module `src/features/unicode_features.py`.
   * Chia tập Train / Test theo cơ chế **Group-based Split trên `source_domain`** để đảm bảo cùng 1 domain không bao giờ xuất hiện ở cả 2 tập (trùng lặp domain = 0).

---

## BẢNG SO SÁNH 2 BỘ DỮ LIỆU TRONG DỰ ÁN

| Tiêu chí | Bộ 1: Temporal Benchmark | Bộ 2: Homograph Benchmark |
| :--- | :--- | :--- |
| **Tệp lưu trữ** | `data/real_temporal_benchmark_8windows.csv` | `data/homograph_clean_benchmark.csv` |
| **Số lượng mẫu** | 20,042 URLs | 100,000 URLs |
| **Phân bổ nhãn** | 50% Phishing : 50% Benign | 50% Homograph Attack : 50% Benign |
| **Dấu thời gian (Timestamp)** | **CÓ** (8 tháng liên tiếp trong 2026) | Không có (Dùng cho kiểm thử không phụ thuộc thời gian) |
| **Trọng tâm kiểm chứng** | H1 (Concept Drift), H2 & H3 (Active Learning) | H4 (Hiệu quả đặc trưng Unicode vs Lexical-only) |
| **Thí nghiệm tương ứng** | E0, E1, E2, E3, E7 | E4, E5, E6 (Ablation Study) |
| **Thành viên chủ trì** | Tâm (Baseline), Trang (Active Learning) | **Minh (Unicode, UTS #39, Reproducibility)** |
