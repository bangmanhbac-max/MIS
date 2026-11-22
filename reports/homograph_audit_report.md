# BÁO CÁO AUDIT DỮ LIỆU HOMOGRAPH (NHIỆM VỤ T13)
* **Đề tài:** NCKH Phishing URL Detection (16/11/2026 – 15/03/2027)
* **Người thực hiện chính:** Minh
* **Người phối hợp:** Linh
* **Người kiểm tra chéo (Cross-check):** Tâm
* **Người nghiệm thu:** Phương
* **Hạn nộp sản phẩm:** 22/11/2026 (Cuối Tuần 1)
* **Mốc nghiệm thu liên quan:** M1 (29/11/2026)

---

## 1. TỔNG QUAN TẬP DỮ LIỆU
* **Tổng số mẫu:** 1,000 mẫu
* **Số trường thông tin (Columns):** 7 cột
* **Danh sách cột hiện có:** `url, source_domain, label, is_synthetic, edit_dist_to_source, visual_sim_score, generation_method`
* **Số lượng `source_domain` độc nhất:** 8 domains

---

## 2. KẾT QUẢ KIỂM TRA 4 TIÊU CHÍ BẮT BUỘC

### Tiêu chí 1: Tỉ lệ dữ liệu nhân tạo (`is_synthetic`)
* **Dữ liệu nhân tạo (Synthetic):** 600 mẫu (60.00%)
* **Dữ liệu tự nhiên/thực tế (Real-world):** 400 mẫu (40.00%)
* **Nhận định & Khuyến nghị:** 
  > [!IMPORTANT]
  > Tỉ lệ dữ liệu do bot sinh tự động chiếm 60.00%. Theo nguyên tắc chung của đề tài (Mục 868 của Kế hoạch), kết quả đánh giá trên dữ liệu sinh tự động có thể lạc quan hơn thực tế. Khi chạy thí nghiệm **E4**, **E5**, Minh bắt buộc phải phân tách và báo cáo riêng hiệu năng theo nhóm `is_synthetic = 0` và `is_synthetic = 1` trong **Chương 6**.

### Tiêu chí 2: Ý nghĩa nhãn (`label`)
* **Phân bố nhãn:**
  * Nhãn `1`: 600 mẫu (60.00%)
  * Nhãn `0`: 400 mẫu (40.00%)
* **Nhận định:**
  Nhãn `1` đại diện cho các URL Homograph giả mạo / độc hại. Nhãn `0` đại diện cho URL gốc / lành tính. Phân bố nhãn rõ ràng, không bị lẫn nhãn rác.

### Tiêu chí 3: Cảnh báo Rò rỉ Dữ liệu (Data Leakage)
* **Trạng thái:** **NGHIÊM TRỌNG (CẦN LOẠI BỎ TRƯỚC TRAIN)**
* **Các cột nội bộ của bộ sinh được phát hiện:** `['edit_dist_to_source', 'visual_sim_score', 'generation_method']`
* **Hành động xử lý bắt buộc:**
  > [!CAUTION]
  > Các cột `edit_dist_to_source`, `visual_sim_score`, `generation_method` chứa thông tin nhãn trực tiếp từ công cụ sinh mã độc. Nếu để các cột này trong pipeline trích xuất đặc trưng, mô hình sẽ đạt điểm F1 ảo (100%), vi phạm nghiêm trọng tính khoa học.
  > **Quy tắc:** Bắt buộc drop toàn bộ các cột này trong script tiền xử lý trước khi đưa vào huấn luyện mô hình baseline LR/RF (E4).

### Tiêu chí 4: Trùng lặp `source_domain` & Kế hoạch Chia tập Train / Test
* **Phân bố top 5 `source_domain`:**
  * `apple.com`: 300 mẫu
  * `google.com`: 100 mẫu
  * `paypal.com`: 100 mẫu
  * `microsoft.com`: 100 mẫu
  * `amazon.com`: 100 mẫu
* **Khuyến nghị phân chia dữ liệu (Tuần 4):**
  File Adversarial không có sẵn cột train/val/test. Minh sẽ thực hiện chia tập theo cơ chế **Group-based Split trên `source_domain`**. Tuyệt đối không để cùng một `source_domain` xuất hiện đồng thời ở cả tập Train và tập Test.

---

## 3. KẾT LUẬN & ĐỀ XUẤT NGHIỆM THU T13
1. Bộ dữ liệu Homograph đã được audit đầy đủ, nắm rõ bản chất cấu trúc và các rủi ro kỹ thuật.
2. Đã lập danh sách loại trừ các cột rò rỉ dữ liệu.
3. Đề nghị Lead **Phương** và người check chéo **Tâm** ký duyệt nghiệm thu nhiệm vụ `T13` cho Tuần 1.
