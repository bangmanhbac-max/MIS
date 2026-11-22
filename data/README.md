# TÀI LIỆU MÔ TẢ DỮ LIỆU & BÁO CÁO NGUỒN GỐC (DATA PROVENANCE & SPECIFICATION)
## Bộ dữ liệu Thời gian Thực tế Đạt chuẩn NCKH (Real-World Temporal Benchmark - 8 Windows 2026)

* **Tên tệp dữ liệu:** `real_temporal_benchmark_8windows.csv`
* **Vị trí lưu trữ:** `data/real_temporal_benchmark_8windows.csv`
* **Quy mô:** **20,042 dòng** (10,021 Phishing : 10,021 Benign)
* **Khung thời gian:** 8 tháng liên tiếp trong năm 2026 (01/2026 – 08/2026)
* **Đề tài:** Nghiên cứu phát hiện URL Phishing dựa trên học máy (Active Learning & Homograph Attack)

---

## 1. NGUỒN GỐC CỦA CÁC BỘ DỮ LIỆU THÀNH PHẦN (DATA PROVENANCE)

Bộ dữ liệu này được xây dựng từ việc kết hợp 2 nguồn dữ liệu mở, uy tín và được cộng đồng an ninh thông tin quốc tế công nhận:

### 1.1. Nguồn URL độc hại (Phishing - Nhãn 1): PhishTank Verified Database
* **Tổ chức quản lý:** OpenDNS / Cisco Talos Intelligence.
* **Đường dẫn thu thập:** `http://data.phishtank.com/data/online-valid.csv` (Bản dump trực tiếp).
* **Bản chất dữ liệu:**
  * Toàn bộ các URL đều là các trang web lừa đảo trực tuyến đang hoạt động và đã được cộng đồng chuyên gia an ninh mạng bỏ phiếu thẩm định (verified).
  * Chứa dấu thời gian nộp bài (`submission_time`) chính xác theo chuẩn ISO-8601 (`YYYY-MM-DDTHH:MM:SS+00:00`).
  * Phản ánh trung thực các cuộc tấn công mạo danh thương hiệu trong năm 2026: Dịch vụ tài chính / ví tiền số (Coinbase, TrustWallet, PayPal), sàn thương mại điện tử (Allegro, Amazon, eBay), dịch vụ đám mây & công nghệ (Microsoft 365, Facebook, Apple).

### 1.2. Nguồn URL an toàn (Benign - Nhãn 0): Tranco Top 1M Research List
* **Tổ chức nghiên cứu:** Dự án học thuật quốc tế (được công bố tại hội nghị bảo mật hàng đầu *ACM SIGCOMM / NDSS*).
* **Đường dẫn thu thập:** `https://tranco-list.eu/`
* **Bản chất dữ liệu:**
  * Tranco là bảng xếp hạng tên miền chuẩn mực vàng trong nghiên cứu học thuật, được tạo ra nhằm khắc phục các điểm yếu dễ bị hacker thao túng của Alexa trước đây.
  * Lấy từ 1.000.000 tên miền sạch có độ tin cậy cao nhất trên toàn cầu.
  * Được lọc sạch toàn bộ các tên miền có bất kỳ dấu hiệu trùng lặp nào với danh sách phishing.

---

## 2. VÌ SAO BẮT BUỘC PHẢI GHÉP (DATA MERGING RATIONALE)?

Trong thực tế nghiên cứu an toàn thông tin, **không tồn tại một tệp dữ liệu đơn lẻ nào trên mạng thỏa mãn đầy đủ cả 2 yêu cầu: vừa có URL phishing thực tế theo thời gian, vừa có URL an toàn song hành**. Cụ thể:

1. **PhishTank chỉ lưu trữ URL lừa đảo:**
   * PhishTank là kho dữ liệu chỉ chứa các URL bị báo cáo là phishing. Nó **hoàn toàn không có URL lành tính (benign)**. Một mô hình học máy nếu chỉ học nhãn 1 mà không có nhãn 0 thì không thể huấn luyện bài toán phân loại nhị phân (Binary Classification).
2. **Tranco chỉ cung cấp tên miền an toàn:**
   * Tranco chỉ liệt kê các tên miền uy tín nhất internet. Nó **không cung cấp URL lừa đảo**.
3. **Các bộ dữ liệu đóng gói sẵn trên Kaggle / UCI / Mendeley đều bị lỗi thời gian:**
   * Các bộ dữ liệu phổ biến như *UCI Phishing (11k)*, *Kaggle Phishing (651k)* đều đã bị xáo trộn ngẫu nhiên (random shuffle) và **bị xóa sạch cột ngày tháng (timestamp)**. Nếu sử dụng các bộ dữ liệu này, nhóm hoàn toàn không thể thực hiện thí nghiệm **H1 (suy giảm theo thời gian)** và **Active Learning theo cửa sổ (H2, H3)**.
4. **Tránh nguy cơ "Lạc hậu thời gian" (Temporal Mismatch):**
   * Nếu lấy URL phishing của năm 2026 ghép với URL an toàn cũ từ năm 2018 (như nhiều đồ án thường làm sai), mô hình sẽ chỉ học sự khác biệt giữa hai thời kỳ công nghệ chứ không học được bản chất lừa đảo. 
   * **Do đó, việc ghép PhishTank (2026) với Tranco tương ứng cùng năm 2026 là giải pháp khoa học duy nhất khả thi.**

---

## 3. MỘT BỘ DỮ LIỆU TIÊU CHUẨN CẦN NHỮNG GÌ? (5 TIÊU CHUẨN VÀNG)

Để một bộ dữ liệu đạt chuẩn nghiệm thu khoa học (vượt qua vòng phản biện của Thầy hướng dẫn và hội đồng thẩm định), nó bắt buộc phải thỏa mãn 5 tiêu chuẩn sau:

### Tiêu chuẩn 1: Dấu thời gian thực tế (Temporal Validity)
* Phải có ngày, tháng, năm ghi nhận cụ thể cho từng URL để chia được thành **6 đến 8 cửa sổ thời gian liên tiếp (Temporal Windows)**.
* Cho phép mô hình huấn luyện ở cửa sổ $W_1$ (Tháng 1), sau đó kiểm tra độ trôi dạt khái niệm (Concept Drift) ở các cửa sổ tương lai $W_2, W_3, \dots, W_8$ (Tháng 2 đến Tháng 8).

### Tiêu chuẩn 2: Tính song hành về thời gian (Contemporaneous Sampling)
* Cả hai lớp Phishing (1) và Benign (0) phải được thu thập trong cùng một giai đoạn lịch sử để tránh thiên lệch phân phối (distributional bias).

### Tiêu chuẩn 3: Tuyệt đối không rò rỉ tên miền (Zero Domain Leakage - Chuẩn E0)
* **Số domain trùng nhau giữa lớp Phishing và Benign phải bằng 0.**
* Các domain an toàn ở tập Train ($W_1$) không được lặp lại ở các tập Test ($W_2 \dots W_8$). Nếu để trùng domain, mô hình chỉ "học thuộc lòng" tên miền thay vì học đặc trưng cấu trúc URL.

### Tiêu chuẩn 4: Cấu trúc trường thông tin tối giản & Khách quan
* Bộ dữ liệu thô **chỉ được chứa các thông tin nguyên bản**, không được chèn trước các cột tính toán của công cụ sinh (như `edit_dist_to_source`, `visual_sim_score`, `generation_method`). Các cột này sẽ gây rò rỉ đáp án, làm biến dạng kết quả F1 ảo.
* Toàn bộ đặc trưng Lexical, Structural và Unicode phải do code của nhóm tự trích xuất từ chuỗi `url`.

### Tiêu chuẩn 5: Tỷ lệ lớp cân bằng & Thực tế
* Tỷ lệ 50% Benign : 50% Phishing trong mỗi cửa sổ thời gian tạo điều kiện lý tưởng để so sánh công bằng giữa các chiến lược chọn mẫu Active Learning (*Random vs Uncertainty Sampling*).

---

## 4. CHI TIẾT CẤU TRÚC BỘ DỮ LIỆU ĐÃ GHÉP

### 4.1. Bảng phân bổ 8 Cửa sổ Thời gian (Window Distribution)

| Cửa sổ (Window) | Thời gian (Month) | Phishing (Nhãn 1) | Benign (Nhãn 0) | Tổng số mẫu | Tỷ lệ nhãn | Tệp phân tách tương ứng |
| :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Window 1** | **2026-01** | 2,121 | 2,121 | **4,242** | 50% / 50% | `data/splits/window_1_train.csv` |
| **Window 2** | **2026-02** | 3,294 | 3,294 | **6,588** | 50% / 50% | `data/splits/window_2_test.csv` |
| **Window 3** | **2026-03** | 664 | 664 | **1,328** | 50% / 50% | `data/splits/window_3_test.csv` |
| **Window 4** | **2026-04** | 550 | 550 | **1,100** | 50% / 50% | `data/splits/window_4_test.csv` |
| **Window 5** | **2026-05** | 881 | 881 | **1,762** | 50% / 50% | `data/splits/window_5_test.csv` |
| **Window 6** | **2026-06** | 902 | 902 | **1,804** | 50% / 50% | `data/splits/window_6_test.csv` |
| **Window 7** | **2026-07** | 863 | 863 | **1,726** | 50% / 50% | `data/splits/window_7_test.csv` |
| **Window 8** | **2026-08** | 746 | 746 | **1,492** | 50% / 50% | `data/splits/window_8_test.csv` |
| **TỔNG CỘNG** | **8 Tháng** | **10,021** | **10,021** | **20,042** | **50% / 50%** | `real_temporal_benchmark_8windows.csv` |

### 4.2. Cấu trúc trường dữ liệu (Schema Definition)

| Tên trường (Field) | Kiểu dữ liệu | Ví dụ thực tế | Ý nghĩa |
| :--- | :---: | :--- | :--- |
| `url` | Text | `https://trustwallet.com-2fa.vip/` | Chuỗi URL gốc đầy đủ |
| `domain` | Text | `trustwallet.com-2fa.vip` | Tên miền (Hostname) đã bóc tách |
| `timestamp` | Datetime (ISO) | `2026-01-22T01:09:51+00:00` | Thời điểm phát hiện / xác thực thực tế |
| `label` | Integer | `1` (Phishing) hoặc `0` (Benign) | Nhãn mục tiêu phân loại |
| `source` | Categorical | `phishtank` hoặc `tranco` | Nguồn dữ liệu xuất xứ |
| `window_id` | Integer | `1` đến `8` | Số thứ tự cửa sổ thời gian |
| `target_brand` | Text | `Other`, `Allegro`, `none` | Tên thương hiệu bị giả mạo |

---

## 5. KẾT LUẬN & KIỂM ĐỊNH TOÀN VẸN (SANITY CHECK)

* **Số domain trùng lặp giữa Phishing và Benign:** **$0$ domain**.
* **Khả năng tái lập (Reproducibility):** Pipeline tạo ra tệp này được lưu trữ tại `src/data/build_real_temporal_dataset.py`, cho phép tái tạo lại toàn bộ dữ liệu chỉ bằng 1 câu lệnh với seed cố định `42`.
* Bộ dữ liệu sẵn sàng phục vụ cho việc huấn luyện mô hình Baseline (Tâm), thử nghiệm Active Learning (Trang) và kiểm thử đặc trưng Unicode (Minh) theo đúng các mốc `M1` $\rightarrow$ `M6` của đề tài.
