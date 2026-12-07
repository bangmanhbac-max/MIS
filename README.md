# UniGuard-ACL: Unicode-Guided Active-Continual Learning for Phishing URL Detection

[![Python 3.12](https://img.shields.io/badge/Python-3.12-blue.svg)](https://www.python.org/)
[![LightGBM](https://img.shields.io/badge/Backbone-LightGBM%20%7C%20RF%20%7C%20LR-brightgreen.svg)](https://lightgbm.readthedocs.io/)
[![Unicode UTS #39](https://img.shields.io/badge/Security-Unicode%20UTS%20%2339-orange.svg)](https://www.unicode.org/reports/tr39/)
[![Leakage-Free](https://img.shields.io/badge/Benchmark-Zero%20Domain%20Overlap-success.svg)](data/README.md)

> **Hệ thống Phòng thủ 3 Tầng (3-Tier Defense)** phát hiện URL Lừa đảo trên Dòng dữ liệu Thực tế (*Concept Drift*) & Tấn công Đồng hình Toàn cầu (*IDN Homograph* — phủ 100% Unicode UTS #39 + thuần ASCII + Thị giác máy tính OpenCV) với **Biểu diễn Kép 66 đặc trưng (Dual-View)**, **Gán nhãn giả Cổng Kép (Dual-Gated Pseudo-Labeling)** và **Bộ nhớ Ký ức Phân tầng (Stratified Replay Buffer)**.

---

## 📌 Tổng quan & Động lực Nghiên cứu

Trong vận hành an ninh mạng thực tế (**URL-only Phishing Detection** — phân loại trực tiếp từ chuỗi URL không cần tải HTML), các mô hình học máy truyền thống thường thất bại trước **3 thách thức đồng thời**:

1. **Trôi dạt Khái niệm theo Thời gian (*Concept Drift*)**: Kẻ tấn công liên tục thay đổi cấu trúc tên miền và chiến dịch lừa đảo qua từng tháng, khiến các mô hình huấn luyện tĩnh suy giảm hiệu năng rõ rệt.
2. **Nút thắt Chi phí Gán nhãn (*Labeling Bottleneck*)**: Không thể gán nhãn thủ công 100% lưu lượng URL khổng lồ mỗi ngày. Học chủ động (*Active Learning*) chỉ cho phép hỏi chuyên gia với ngân sách rất nhỏ (ví dụ `B ∈ {1%, 5%, 10%}`), trong khi gán nhãn giả thông thường (*Pseudo-labeling*) lại dễ tự đầu độc (*Confirmation Bias*) khi phân phối dữ liệu thay đổi.
3. **Tấn công Đồng hình & "Quên Biến cố Hiếm" (*IDN Homographs & Rare-Threat Amnesia*)**: Hacker sử dụng ký tự tiếng Nga (`о` Cyrillic), Hy Lạp (`ο`), Armenia (`հ`), mã Punycode (`xn--`), hoặc ký tự tàng hình Zero-width (`\u200B`) để giả mạo thương hiệu. Ngoài đời thực, dạng tấn công này chiếm tỷ lệ rất nhỏ (< 0.1%), khiến các bộ lọc truyền thống bị "mù" và các mô hình cập nhật liên tục kiểu cửa sổ trượt (*Sliding Window*) nhanh chóng **quên sạch cách phát hiện tấn công đồng hình (*Catastrophic Forgetting*)**.

**UniGuard-ACL** được thiết kế để giải quyết trọn vẹn cả 3 lỗ hổng trên trong một vòng lặp khép kín chạy mượt hoàn toàn trên CPU.

---

## 🎯 Bài toán Đặt ra (Problem Statement)

Để dễ hình dung, bài toán của dự án mô phỏng đúng bài toán an ninh mạng ngoài đời thực theo luồng **Đầu vào → Ràng buộc Thực tế → Mục tiêu Tối ưu**:

```text
  [ DÒNG DỮ LIỆU THỰC 8 THÁNG ]           [ TẬP ĐỐI KHÁNG ĐỒNG HÌNH ]
   W1 (Train) -> W2 -> ... -> W8           (12 kỹ thuật giả mạo Unicode,
   (20,042 URL có mốc thời gian)            0 trùng lặp thương hiệu Test)
                 │                                       │
                 └───────────────────┬───────────────────┘
                                     ▼
                    [ BỘ NÃO XỬ LÝ: UniGuard-ACL ]
         1. Chỉ đọc chuỗi URL thô (URL-only, phản hồi < 10 ms).
         2. Không nhìn trước tương lai (No Temporal Leakage).
         3. Ngân sách chuyên gia gán nhãn thật tối đa B = 1% / 5% / 10%.
         4. Bộ nhớ lịch sử cố định giới hạn (K_max = 1,000 mẫu).
                                     │
         ┌───────────────────────────┼───────────────────────────┐
         ▼                           ▼                           ▼
 [ MỤC TIÊU 1 ]              [ MỤC TIÊU 2 ]              [ MỤC TIÊU 3 ]
 Thích nghi Drift mới        Không quên đòn cũ           Kháng đồng hình tinh vi
 (Avg F1 cao qua W2->W8)     (Forgetting Rate thấp)      (Bắt i/s Nga, Zero-width)
```

### Phát biểu Hình thức & Các Câu hỏi Nghiên cứu
- **Đầu vào**: Chuỗi URL thô `u` (ví dụ `https://isvnu.edu.vn/` vs. `https://www.іѕvnu.edu.vn/` dùng chữ `і`, `ѕ` tiếng Nga giống hệt mắt thường) đi theo từng cửa sổ thời gian rời rạc `W_1, W_2, ..., W_8`.
- **Ánh xạ Đặc trưng (`Phi(u)`)**: Chuyển chuỗi URL thành **66 đặc trưng số** (`53` đặc trưng Dual-View dựa trên **Unicode UTS #39 toàn cầu với 6.767 quy tắc + NFKC** + `13` đặc trưng nội tại thuần ASCII `CharTrigramNaturalnessScorer`).
- **Nhiệm vụ của Mô hình**: Ở mỗi tháng `t >= 2`, mô hình `f_{t-1}` phải **dự đoán và ghi nhận điểm trước khi được xem nhãn** trên tập chưa nhãn `U_t`. Sau đó, mô hình chỉ được phép hỏi chuyên gia tối đa `B%` mẫu (`B ∈ {1%, 5%, 10%}`), kết hợp lọc nhãn giả an toàn và cập nhật vào bộ nhớ đệm phân tầng để tạo ra thế hệ mô hình `f_t`.

| Câu hỏi Nghiên cứu (RQ) | Giả thuyết Kiểm chứng (H1–H5) |
| :--- | :--- |
| **RQ1 (Concept Drift)** | **H1**: Mô hình tĩnh (`No Update`) sẽ suy giảm hiệu năng rõ rệt theo thời gian thực (`W2 → W8`). |
| **RQ2 (Active Learning)** | **H2, H3**: Chọn mẫu theo độ bất định (*Uncertainty*) đạt hiệu quả nhãn vượt trội *Random* dưới ngân sách 1%–10%. |
| **RQ3 (Homograph UTS #39)** | **H4**: Đặc trưng `Unicode UTS #39 + Dual-View` vượt trội hoàn toàn `Lexical-only` trên các thương hiệu mới chưa từng gặp. |
| **RQ4 (Chống Quên & Nhãn giả)** | **H5**: `UniGuard-ACL` duy trì F1 cao qua 8 tháng đồng thời chống quên đòn đồng hình hiếm tốt hơn hẳn `Sliding Window` và `Naive Pseudo-labeling`. |

---

## 🏗️ Kiến trúc Hệ thống **UniGuard-ACL**

```text
                       [ URL ĐẾN TRONG CỬA SỔ THÁNG MỚI W_t ]
                                         │
            ┌────────────────────────────┴────────────────────────────┐
            ▼                                                         ▼
[ NHÁNH 1: RAW SURFACE VIEW ]                            [ NHÁNH 2: UTS #39 SKELETON VIEW ]
  • Chuỗi URL & Domain nguyên bản                          • Giải mã IDNA Punycode (xn--)
  • Độ dài, Shannon Entropy, tỷ lệ số/ký tự               • Ánh xạ UTS #39 Confusables (о -> o)
  • Hệ chữ Unicode, Zero-width, BiDi                      • Gộp cụm ký tự ghép (rn -> m, vv -> w)
            │                                             • Xóa ký tự tàng hình & tính lại Entropy
            └────────────────────────────┬────────────────────────────┘
                                         ▼
                  [ MODULE TÍNH TOÁN ĐỘ LỆCH HAI GÓC NHÌN (Delta-View) ]
                    • Tạo Vector Hợp nhất 66 chiều: Phi(u) = [V_raw, V_skel, Delta, V_ascii]
                    • Kích hoạt Cờ An ninh Khung xương S(u) in {0, 1}
                    • (Suy diễn Thực tế - Tầng 3): OpenCV Pixel Similarity vs 2.500 Thương hiệu
                                         │
                                         ▼
                        [ BỘ PHÂN LOẠI CHÍNH: LightGBM (f_t) ]
                              Xuất xác suất dự đoán P_t(u)
                                         │
      ┌──────────────────────────────────┼──────────────────────────────────┐
      ▼                                  ▼                                  ▼
[ NHÓM 1: MẪU MẬP MỜ ]          [ NHÓM 2: ĐỒNG THUẬN CAO ]        [ NHÓM 3: MÂU THUẪN KÉP ]
 (Gần ngưỡng 0.5, độ bất         (AI cực tự tin P > 0.97 hoặc     (AI bảo SẠCH P < 0.25, NHƯNG
  định cao nhất)                  P < 0.03 VÀ Cổng S(u) == 0)      Cổng Unicode báo S(u) == 1!)
      │                                  │                                  │
      ▼                                  ▼                                  ▼
  ACTIVE LEARNING                NHÃN GIẢ AN TOÀN (ADAPT+)          👉 CỨU HỘ KHẨN CẤP!
 (Hỏi chuyên gia trong           (Gán nhãn giả cân bằng,            (Cấm gán nhãn giả! Đẩy thẳng
  ngân sách B = 1/5/10%)          trọng số học mềm w = 0.4)          vào đầu hàng đợi Active Learning)
      │                                  │                                  │
      └──────────────────────────────────┼──────────────────────────────────┘
                                         ▼
              [ BỘ NHỚ ĐỆM PHÂN TẦNG CÂN BẰNG LỚP (Stratified Replay Buffer) ]
                • Ngăn Drift (70%): Duy trì xu hướng chiến dịch mới nhất
                • Ngăn Rare-Threat (30%): Bảo toàn đối xứng nguyên mẫu đồng hình & neo sạch
                                         │
                                         ▼
                   [ HUẤN LUYỆN CẬP NHẬT LIÊN TIẾP -> Mô hình f_{t+1} ]
```

### Kiến trúc Phòng thủ 3 Tầng Toàn diện (Zero-Leakage)
1. **Tầng 1 — Toàn cầu hóa Unicode (`src/features/unicode_features.py`)**: Nạp đầy đủ bảng chính thức `configs/confusables.txt` từ Unicode Consortium (**6.767 quy tắc**) kết hợp chuẩn hóa **`NFKC`** và phân tích tên hệ chữ động (`unicodedata.name`) — bóc trần giả mạo Cyrillic (`іѕvnu.edu.vn`), Greek, Armenia, Cherokee (`ᎠᎳᏟ.com`), Toán học (`𝐚𝐩𝐩𝐥𝐞.com`), Zero-width, BiDi và Punycode.
2. **Tầng 2 — Đặc trưng Nội tại Thuần ASCII (`src/features/visual_ascii.py`)**: Xử lý nhóm tấn công thuần ASCII (`paypaI.com`, `g00gle.com`, `rnicrosoft.com`) không phụ thuộc whitelist trong lúc Train/Test: phát hiện chữ `I` hoa xen giữa chữ thường, chữ số leet kẹp giữa chữ cái, và tính độ tự nhiên âm vị **Char-Trigram Naturalness Gain** (`configs/benign_trigram_model.json` huấn luyện **100% trên 35.012 tên miền sạch tập Train**).
3. **Tầng 3 — Thị giác Máy tính OpenCV Multi-Patch & Thương hiệu Bảo vệ (Production Inference)**: Khi chạy thực tế qua `api_server.py`, Web Streamlit hoặc Browser Extension, hệ thống dựng ảnh tên miền theo tỷ lệ phông tự nhiên (`Arial`) và đo **Độ tương đồng Điểm ảnh Quang học Multi-Patch (`cv2.matchTemplate TM_CCOEFF_NORMED`)** kết hợp chỉ mục Typosquatting Edit-1 (thay thế `githuh.com`, lặp chữ `gooogle.com`, ghép `cl->d` `faroclirect...`) đối chiếu với **2.500 thương hiệu bảo vệ** (`configs/protected_brands.txt`, gồm `isvnu.edu.vn`, `vietcombank.com.vn` và Top Tranco) — **hoàn toàn cách ly khỏi ma trận Train/Test H1–H5** để không gây rò rỉ dữ liệu học thuật.
4. **Lớp Sản phẩm Thực chiến (`UniGuard-ACL-v2.1-Debiased` qua `scripts/build_production_model.py`)**: Gỡ định kiến đường dẫn `/path` của tập Tranco gốc, tách rủi ro *Domain vs Path* không cần whitelist cho các web tin tức/báo chí/trường học mới, và trích xuất lý do trực tiếp từ cây quyết định LightGBM (`pred_contrib=True`) lên giao diện.

### 4 Đóng góp Kỹ thuật Cốt lõi
1. **Biểu diễn Kép 66 đặc trưng ([`src/features/dual_view.py`](src/features/dual_view.py))**: Song song hóa góc nhìn bề mặt (`Raw`), khung xương chuẩn hóa **6.767 quy tắc Unicode UTS #39 + NFKC** (`Skeleton`), vector độ lệch `Delta` và **13 đặc trưng Thị giác/Âm vị ASCII thuần**.
2. **Gán nhãn giả Cổng Kép (*Disagreement-Aware Dual-Gate Pseudo-Labeling*)**: Chặn triệt để *Confirmation Bias* — chỉ cho phép gán nhãn giả `Benign` khi cả xác suất AI lẫn Cổng An ninh `S(u)` đều sạch tuyệt đối; tự động ưu tiên đưa các ca mâu thuẫn sang **Active Learning**.
3. **Bộ nhớ Ký ức Phân tầng 70/30 ([`src/models/uniguard_acl.py`](src/models/uniguard_acl.py))**: Kết hợp *Reservoir* thích nghi *Drift* (70%) và ngăn bảo toàn biến cố hiếm cân bằng lớp (30%) với kích thước cố định nhỏ gọn (`K_max = 1000`), giữ cho mô hình thích nghi cái mới mà không quên mối đe dọa đồng hình cũ.
4. **Quy trình Kiểm toán Không Rò Rỉ Dữ liệu**: Loại bỏ triệt để 3 cột rò rỉ nhãn trong tập Kaggle gốc (`edit_dist_to_source`, `visual_sim_score`, `generation_method`), áp dụng **Group-based Split** trên `source_domain` với **0 trùng lặp thương hiệu** giữa Train và Test, và cách ly hoàn toàn Danh sách Thương hiệu / OpenCV khỏi quá trình đánh giá học thuật.

---

## 📊 Hệ thống Dữ liệu & Kết quả Thực nghiệm Thực tế

### 1. Bộ dữ liệu Chuẩn hóa (120.042 mẫu — Cân bằng 50/50)
- **Dòng thời gian thực 2026 ([`data/real_temporal_benchmark_8windows.csv`](data/real_temporal_benchmark_8windows.csv))**: **20.042 mẫu** (`10.021 PhishTank` : `10.021 Tranco`), chia tuần tự theo 8 tháng liên tiếp (`W1` – `W8`, 01/2026 – 08/2026), không trùng lặp tên miền qua các cửa sổ.
- **Tập Đồng hình Sạch Rò rỉ ([`data/homograph_clean_benchmark.csv`](data/homograph_clean_benchmark.csv))**: **100.000 mẫu** phủ 12 kỹ thuật tấn công đối kháng (`idn_cyrillic`, `idn_greek`, `punycode_encoded`, `zero_width`, `bidi_override`, `multi_char_ascii_homoglyph`...), chia **70.071 Train / 29.929 Test** với **0 trùng lặp `source_domain`**.

![Tổng quan Dữ liệu](results/fig1_dataset_overview.png)

### 2. Thí nghiệm H1: Suy giảm Hiệu năng theo Thời gian (*Concept Drift - No Update*)
Khi huấn luyện mô hình tại `Window 1` và đóng băng không cập nhật qua `Window 2` → `Window 8`:

| Mô hình (Huấn luyện W1) | W2 F1 | W4 F1 | W6 F1 | W8 F1 | Mức suy giảm (W2 → W8) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Logistic Regression** | 0.9948 | 0.9458 | 0.9514 | **0.8878** | -10.70% |
| **Random Forest** | 0.9967 | 0.9535 | 0.9472 | **0.9238** | -7.29% |
| **LightGBM** | 0.9965 | 0.9489 | 0.9586 | **0.9076** | -8.89% |

![Concept Drift H1](results/fig2_h1_concept_drift.png)

### 3. Thí nghiệm H4: Hiệu quả Unicode UTS #39 & Dual-View v2.0 trên 29.929 Thương hiệu Mới
Kiểm thử trên `data/splits/homograph_test.csv` (*Zero Domain Overlap*):

| Bộ Đặc trưng (LightGBM) | Accuracy | F1-Score | Recall | PR-AUC | FPR (Báo động giả) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **1. Lexical-only (Truyền thống)** | 0.8132 | 0.8001 | 0.7489 | 0.9057 | 0.1228 |
| **2. Lexical + Unicode thô** | 0.9430 | 0.9421 | 0.9291 | 0.9858 | 0.0431 |
| **3. Dual-View + Visual ASCII (UniGuard v2.0)** | **0.9599** | **0.9598** | **0.9582** | **0.9947** | **0.0384** |

> Đạt **100.00%** trên 8 nhóm tấn công (`idn_cyrillic`, `idn_greek`, `idn_armenian_georgian`, `zero_width`, `bidi_override`, `syntax_spoofing`, `whole_script_substitution`, `idn_mixed_script`), **99.75%** trên `punycode_encoded`, **97.41%** trên `unicode_confusable`; đồng thời tăng vọt nhóm thuần ASCII (chưa bật Tầng 3 OpenCV) lên **78.86%** (`multi_char_ascii_homoglyph`, từ 50.86%) và **76.56%** (`visual_ascii_homoglyph`, từ 67.78%).

![Phân tích theo Attack Type](results/fig3_h4_per_attack_type.png)

### 4. Thí nghiệm H2, H3 & Đột phá H5: Đối đầu qua 8 Tháng (Ngân sách Nhãn `B = 5%`)
Mốc F1 trên tập Homograph tại Tháng 1 trước khi chạy dòng 8 tháng là **0.9388**. Sau khi chạy qua `W2` → `W8`:

| Chiến lược cập nhật | Avg F1 (W2–W8) | Avg PR-AUC | Avg FPR | F1 Homograph sau W8 | Tỷ lệ Quên (*Forgetting Rate*) | Nhãn thật AL | Pool TB |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `no_update` (Tĩnh) | 0.9583 | 0.9937 | 0.0051 | 0.9388 | 0.0000 | 0 | 4.742 |
| `random_cumulative` | 0.9634 | 0.9938 | 0.0052 | 0.9372 | 0.0016 | 788 | 5.290 |
| `uncertainty_sliding` | 0.6232 | 0.7865 | 0.4044 | **0.0575** | **0.8813** *(Quên thảm họa)* | 788 | 112 |
| `uncertainty_cumulative` | 0.9752 | 0.9952 | 0.0052 | 0.9357 | 0.0031 | 788 | **5.290** *(Lưu 100%)* |
| `naive_pseudo` *(Kiểu ADAPT)* | **0.9760** | 0.9945 | 0.0072 | **0.6660** | **0.2728** *(Quên nặng)* | 788 | 2.951 |
| **`uniguard_acl` (Đề xuất)** | **0.9756** | **0.9943** | **0.0073** | **0.9200** | **0.0188** *(Chống quên vượt trội)* | **788** | **1.512** *(Nhẹ gấp ~3.5x)* |

![UniGuard-ACL vs Baselines](results/fig4_uniguard_vs_baselines.png)

---

## 📁 Cấu trúc Thư mục Dự án

```text
MIS/
├── README.md                              # Tài liệu tổng quan dự án (file này)
├── TOAN_BO_DU_AN_UNIGUARD_ACL.md          # Tài liệu giải thích chi tiết từng thành phần (Tiếng Việt)
├── UniGuard_ACL_Thuc_Nghiem.ipynb         # Jupyter Notebook tương tác chạy toàn bộ thực nghiệm & biểu đồ
├── api_server.py                          # Server API v2.1 (nạp .joblib, Domain/Path Calibration, SHAP pred_contrib & OpenCV)
├── app_streamlit.py                       # Web Demo tương tác Streamlit (Quét URL, X-Ray, OpenCV Multi-Patch, Biểu đồ H1-H5)
├── chay_extension_server.bat              # File bật nhanh AI Extension Server bằng 1 click trên Windows
├── chay_streamlit_demo.bat                # File bật nhanh Web Demo Streamlit bằng 1 click trên Windows
├── chay_thu_t14.py                        # Công cụ X-Ray soi mã Unicode, Hex UTF-8 và bit nhị phân URL
├── requirements.txt                       # Thư viện Python cần thiết (incl. LightGBM, Pillow, OpenCV, Streamlit, Plotly)
├── configs/                               # Cấu hình & Tri thức Phòng thủ 3 Tầng
│   ├── config.yaml                        # Cấu hình seed & tham số audit chuẩn
│   ├── confusables.txt                    # Bảng chuẩn Unicode Consortium UTS #39 (6.767 quy tắc)
│   ├── protected_brands.txt               # 2.500 thương hiệu bảo vệ (dùng cho Tầng 3 OpenCV Inference)
│   └── benign_trigram_model.json          # Mô hình âm vị 3-gram từ 35.012 domain sạch tập Train (Zero Leakage)
├── extension/                             # AI Browser Extension (Manifest V3 cho Chrome / Edge)
│   ├── manifest.json, background.js
│   └── popup.html, popup.css, popup.js  # Giao diện X-Ray + OpenCV Pixel Similarity + 12 nút test nhanh
├── data/
│   ├── README.md                          # Data Card & nguồn gốc dữ liệu PhishTank / Tranco / Kaggle
│   ├── real_temporal_benchmark_8windows.csv
│   ├── homograph_clean_benchmark.csv
│   └── splits/                            # Tập chia sẵn window_1..8 và homograph_train/test (0 overlap)
├── src/
│   ├── data/                              # Pipeline tải, kiểm toán (audit) & làm sạch dữ liệu
│   ├── features/                          # unicode_features.py, lexical_features.py, visual_ascii.py, dual_view.py (66 chiều)
│   ├── evaluation/                        # metrics.py (F1, PR-AUC, FPR, Forgetting Rate)
│   └── models/                            # uniguard_acl.py (UniGuard-ACL + 5 chiến lược đối chứng)
├── tests/                                 # Unit Tests: test_lexical_features, test_unicode_features (20/20), test_visual_ascii
├── reports/                               # Báo cáo kiểm toán rò rỉ dữ liệu & mô tả dữ liệu thực
├── results/                               # Kết quả CSV, 4 biểu đồ PNG & uniguard_acl_model.joblib (UniGuard-ACL-v2.1-Debiased)
└── scripts/                               # Script tải dữ liệu & build_production_model.py (đóng gói .joblib thực chiến)
```

---

## 🚀 Hướng dẫn Cài đặt & Chạy Thực nghiệm

### 1. Cài đặt thư viện
```bash
git clone https://github.com/bangmanhbac-max/MIS.git
cd MIS
pip install -r requirements.txt
```

### 2. Chạy toàn bộ thực nghiệm qua Jupyter Notebook (Khuyên dùng)
Mở file [`UniGuard_ACL_Thuc_Nghiem.ipynb`](UniGuard_ACL_Thuc_Nghiem.ipynb) trong **VS Code** hoặc **JupyterLab**, chọn Python kernel và nhấn **Run All** (hoặc `Shift + Enter` từng ô) để tái lập toàn bộ 5 thí nghiệm (H1–H5), sinh lại các bảng CSV và 4 biểu đồ trong `results/`.

### 3. Chạy công cụ X-Ray soi Bit Nhị phân & Khung xương UTS #39
Kiểm tra trực tiếp một URL bất kỳ ở cấp độ phần cứng (mã Unicode, Hex UTF-8, chuỗi bit nhị phân `0/1` và khung xương chuẩn hóa):
```bash
python chay_thu_t14.py "https://www.gооgle.com"
```

### 4. Chạy Web Demo Tương tác bằng Streamlit
Khởi chạy giao diện Web Demo trực quan (Quét URL thời gian thực, X-Ray Unicode, so sánh ảnh OpenCV, quét hàng loạt CSV và biểu đồ H1–H5) bằng cách bấm đúp `chay_streamlit_demo.bat` hoặc chạy:
```bash
streamlit run app_streamlit.py
```

### 5. Chạy bộ Kiểm thử Tự động (Unit Tests)
```bash
python -m unittest discover tests -v
python tests/test_unicode_features.py
python tests/test_visual_ascii.py
```

---

## 📖 Tài liệu Chi tiết & Tham chiếu Học thuật

- 📘 Đọc giải thích cặn kẽ toàn bộ toán học, thuật toán, từng file code và cẩm nang phản biện tại: **[`TOAN_BO_DU_AN_UNIGUARD_ACL.md`](TOAN_BO_DU_AN_UNIGUARD_ACL.md)**
- 📊 Đọc chi tiết nguồn dữ liệu và quy trình khử rò rỉ tại: **[`data/README.md`](data/README.md)**

### Các công trình nền tảng & đối chiếu chính
1. **Unicode Consortium (UTS #39)**: *Unicode Security Mechanisms* — [unicode.org/reports/tr39](https://www.unicode.org/reports/tr39/)
2. **Gabrilovich & Gontmakher (2002)**: *The Homograph Attack*, Communications of the ACM.
3. **ADAPT (RAID 2025)**: *A Pseudo-labeling Approach to Combat Concept Drift in Malware Detection* — [`arXiv:2507.08597`](https://arxiv.org/abs/2507.08597)
4. **CITADEL (2025)**: *A Semi-Supervised Active Learning Framework for Malware Detection Under Continuous Distribution Drift* — [`arXiv:2511.11979`](https://arxiv.org/abs/2511.11979)
5. **Joshua et al. (2024)**: *Exploring the Efficacy of Federated-Continual Learning Nodes with Attention-Based Classifier for Robust Web Phishing Detection* — [`arXiv:2405.03537`](https://arxiv.org/abs/2405.03537)
6. **Fernando & Komninos**: *Evaluating and Combating the Impact of Concept Drift on ML-Based Phishing Detection Systems* — [`arXiv:2606.11471`](https://arxiv.org/abs/2606.11471)
