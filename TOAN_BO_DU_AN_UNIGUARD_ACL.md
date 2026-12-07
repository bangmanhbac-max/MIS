# TOÀN TẬP DỰ ÁN NCKH: PHÁT HIỆN PHISHING URL VỚI **UniGuard-ACL**
**Tài liệu hướng dẫn chi tiết toàn bộ hệ thống (Từ Dữ liệu → Đặc trưng → Mô hình mới → Thực nghiệm)**  
**Người thực hiện**: Tuấn Minh  
**Mục tiêu**: Giải thích tường tận kiến trúc dự án, ý nghĩa từng file, phương pháp khoa học và cách chạy toàn bộ thực nghiệm qua Jupyter Notebook.

---

## MỤC LỤC
1. [Bức tranh Tổng thể Dự án và Bài toán Đặt ra](#1-bức-tranh-tổng-thể-dự-án-và-bài-toán-đặt-ra)
2. [Sơ đồ Kiến trúc Thư mục Dự án](#2-sơ-đồ-kiến-trúc-thư-mục-dự-án)
3. [Giải thích Chi tiết Nguồn Dữ liệu và Cách chống Rò rỉ](#3-giải-thích-chi-tiết-nguồn-dữ-liệu-và-cách-chống-rò-rỉ)
4. [Hệ thống Phòng thủ 3 Tầng & Trích xuất Đặc trưng Đa góc nhìn Dual-View (66 chiều)](#4-hệ-thống-phòng-thủ-3-tầng-trích-xuất-đặc-trưng-đa-góc-nhìn-dual-view-66-chiều)
5. [Kiến trúc Mô hình Mới UniGuard-ACL](#5-kiến-trúc-mô-hình-mới-uniguard-acl)
6. [Hệ thống Giả lập Thực nghiệm H1 đến H5](#6-hệ-thống-giả-lập-thực-nghiệm-h1-đến-h5)
7. [Hướng dẫn Tự chạy qua File Jupyter Notebook và AI Extension](#7-hướng-dẫn-tự-chạy-qua-file-jupyter-notebook-và-ai-extension)
8. [Cẩm nang Trả lời Phản biện Hội đồng](#8-cẩm-nang-trả-lời-phản-biện-hội-đồng)

---

## 1. Bức tranh Tổng thể Dự án và Bài toán Đặt ra

### 1.1. Ví dụ Trực quan để Dễ Hình dung Bài toán
Hãy tưởng tượng bạn xây dựng một hệ thống bảo vệ trình duyệt cho sinh viên trường Đại học Quốc gia (hoặc người dùng ngân hàng):
- Trang thật là: `https://isvnu.edu.vn/`
- Kẻ tấn công gửi qua tin nhắn một đường link nhìn **giống hệt 100% bằng mắt thường**: `https://www.іѕvnu.edu.vn/` hoặc `https://іsvnu.edu.vn/login` (trong đó chữ `і` là mã tiếng Nga `U+0456`, chữ `ѕ` là `U+0455`), hoặc link có chứa ký tự tàng hình vô hình ở giữa.
- Đồng thời, mỗi tháng trôi qua, hacker lại đổi sang các tên miền và chiến dịch lừa đảo kiểu mới hoàn toàn (**Concept Drift**). Chuyên gia bảo mật mỗi tháng chỉ đủ sức kiểm tra thủ công khoảng **5% lượng link nghi ngờ nhất** chứ không thể gán nhãn 100%.

Nếu chỉ dùng AI truyền thống:
1. Học 1 lần rồi đứng yên → Vài tháng sau bị lỗi thời, bắt sót link lừa đảo mới.
2. Chỉ học dữ liệu tháng mới nhất (*Sliding Window*) → Vì ngoài đời tấn công đồng hình rất hiếm (`< 0.1%`), mô hình sẽ **quên sạch cách bắt link giả mạo tiếng Nga** sau vài tháng.
3. Dùng nhãn giả tự động gán bừa → AI tưởng `іѕvnu.edu.vn` là trang sạch với độ tự tin 98%, tự nạp lại vào tập học và **mù vĩnh viễn** trước đòn đánh đó (*Confirmation Bias*).

### 1.2. Phát biểu Bài toán Hình thức (Input → Constraints → Output)

```text
[ ĐẦU VÀO: Luồng 8 tháng W_1..W_8 + Tập Đồng hình ]
   • Tại tháng t = 1: Học trên tập W_1 có nhãn (và một ít mẫu đồng hình khởi tạo).
   • Tại tháng t = 2..8: Nhận tập URL mới U_t CHƯA CÓ NHÃN.
                         │
                         ▼
[ 4 RÀNG BUỘC KHOA HỌC BẮT BUỘC ]
   1. URL-only: Chỉ đọc chuỗi URL (không tải HTML), phản hồi < 10 ms/URL.
   2. Không nhìn trước tương lai: Phải dự đoán & chấm điểm W_t TRƯỚC KHI xem nhãn.
   3. Ngân sách nhãn giới hạn: Chỉ được hỏi chuyên gia tối đa B ∈ {1%, 5%, 10%} số mẫu mỗi tháng.
   4. Bộ nhớ giới hạn: Không lưu phình to 100% quá khứ; bộ đệm tối đa K_max = 1,000 mẫu.
                         │
                         ▼
[ ĐẦU RA & 3 MỤC TIÊU TỐI ƯU ]
   1. Thích nghi dòng thời gian: Avg F1 & PR-AUC cao qua W_2 -> W_8.
   2. Chống quên thảm họa: Tỷ lệ quên (Forgetting Rate) cực thấp trên tấn công đồng hình hiếm.
   3. Kháng ngụy trang Unicode: Bắt chính xác thương hiệu mới chưa từng thấy (Zero Domain Overlap).
```

### 1.3. Tổng kết 3 Vấn đề Lõi & Đóng góp của Đề tài
Dự án giải quyết **đồng thời 3 bài toán hóc búa nhất** mà các công trình trước đây trên thế giới (*ShamFinder*, *ADAPT 2025*, *Federated-Continual 2024*) còn bỏ ngỏ khi tách rời nhau:

1. **Suy giảm theo dòng thời gian (*Concept Drift* — Giả thuyết H1)**: Hacker thay đổi chiến thuật lừa đảo mỗi tháng. Một mô hình học máy đứng yên sẽ tụt dốc độ chính xác theo thời gian.
2. **Nút thắt chi phí gán nhãn (*Labeling Bottleneck* — Giả thuyết H2, H3)**: Ngoài đời thực không thể gán nhãn 100% hàng triệu URL mới mỗi tháng. Cần **Active Learning (Học chủ động)** để chỉ hỏi chuyên gia từ `1% – 10%` mẫu khó nhất, kết hợp **Nhãn giả (Pseudo-labeling)** có kiểm soát để tận dụng dữ liệu dư thừa.
3. **Tấn công Đồng hình Unicode & Quên Biến cố Hiếm (*Homograph Obfuscation & Rare-Threat Amnesia* — Giả thuyết H4, H5)**: Kẻ tấn công dùng chữ cái tiếng Nga (`о` Cyrillic), Hy Lạp (`ο`), ký tự tàng hình (`\u200B`), hoặc mã Punycode (`xn--`) để giả mạo thương hiệu. Vì dạng tấn công này ngoài thực tế chiếm rất ít (`< 0.1%`), các mô hình cập nhật liên tục thông thường dễ mắc phải:
   - **Ảo giác tự khẳng định (*Confirmation Bias*)**: Gán nhãn giả "An toàn" cho URL đồng hình tinh vi rồi tự học lại cái sai đó.
   - **Quên thảm họa (*Catastrophic Forgetting*)**: Quên sạch cách bắt tấn công đồng hình sau nhiều tháng chỉ học dữ liệu phổ thông.

👉 **Giải pháp của dự án**: Xây dựng mô hình mới **UniGuard-ACL** (*Unicode-Guided Active-Continual Learning with Dual-View Skeleton Gating*) chạy mượt trên CPU thông thường, kết hợp trọn vẹn 4 vũ khí kỹ thuật trong một vòng lặp thống nhất.

---

## 2. Sơ đồ Kiến trúc Thư mục Dự án

Toàn bộ các file thừa, file dữ liệu giả lập cũ và file nháp đã được dọn dẹp sạch sẽ. Thư mục `M:\CV_phishing\` hiện có cấu trúc tiêu chuẩn như sau:

```text
M:\CV_phishing\
│
├── TOAN_BO_DU_AN_UNIGUARD_ACL.md       <-- [Tài liệu này] Giải thích toàn bộ dự án từ A-Z
├── UniGuard_ACL_Thuc_Nghiem.ipynb       <-- [Jupyter Notebook] Mở lên bấm Run từng ô để học & chạy thực nghiệm
├── api_server.py                        <-- Server API v2.1 nạp .joblib + Domain/Path Calibration + SHAP + OpenCV Multi-Patch
├── app_streamlit.py                     <-- Web Demo tương tác Streamlit (Quét 3 tầng, OpenCV, Quét CSV & Biểu đồ H1-H5)
├── chay_extension_server.bat            <-- Nút bật nhanh AI Extension Server (Windows)
├── chay_streamlit_demo.bat              <-- Nút bật nhanh Web Demo Streamlit (Windows)
├── chay_thu_t14.py                      <-- Công cụ X-Ray soi mã Unicode, Hex UTF-8 và Bit nhị phân từng ký tự
├── requirements.txt                     <-- Danh sách thư viện Python cần thiết (LightGBM, Pillow, OpenCV...)
│
├── extension/                           <-- Tiện ích trình duyệt Chrome / Edge (Manifest V3)
│   ├── manifest.json, background.js     <-- Tự động quét tab & đổi màu huy hiệu cảnh báo
│   └── popup.html, popup.css, popup.js  <-- Giao diện X-Ray + OpenCV Pixel Matching & 12 nút test nhanh URL lừa đảo
│
├── configs/
│   ├── config.yaml                      <-- Tham số hạt ngẫu nhiên (seeds) và cấu hình đường dẫn chuẩn
│   ├── confusables.txt                  <-- Bảng chuẩn chính thức Unicode Consortium UTS #39 (6.767 quy tắc)
│   ├── protected_brands.txt             <-- 2.500 thương hiệu bảo vệ (chỉ dùng cho Suy diễn Thực tế Tầng 3 OpenCV)
│   └── benign_trigram_model.json        <-- Bộ chấm điểm âm vị 3-gram từ 35.012 domain sạch tập Train (Zero Leakage)
│
├── data/
│   ├── real_temporal_benchmark_8windows.csv   <-- Bộ dữ liệu Dòng thời gian thực 2026 (20,042 mẫu, 8 tháng)
│   ├── homograph_clean_benchmark.csv          <-- Bộ dữ liệu Tấn công đồng hình sạch rò rỉ (100,000 mẫu)
│   ├── README.md                              <-- Thuyết minh chuẩn dữ liệu (đã đồng bộ lên GitHub)
│   ├── splits/
│   │   ├── window_1_train.csv ... window_8_test.csv   <-- 8 cửa sổ tháng chia sẵn (cân bằng 50/50)
│   │   └── homograph_train.csv, homograph_test.csv    <-- Tập Train/Test chia theo cụm source_domain (0 trùng lặp)
│   └── raw/                                   <-- Kho dữ liệu thô gốc (PhishTank, Tranco 1M, Kaggle Ali Shan)
│
├── src/
│   ├── data/                            <-- Các script xử lý, kiểm toán và chia tách dữ liệu gốc
│   │   ├── audit_homograph.py
│   │   ├── build_real_temporal_dataset.py
│   │   └── clean_homograph_dataset.py
│   ├── features/                        <-- Tầng Trích xuất Đặc trưng 3 Tầng (66 chiều)
│   │   ├── unicode_features.py          <-- Tầng 1: 6.767 quy tắc UTS #39 + NFKC + hệ chữ động toàn cầu
│   │   ├── lexical_features.py          <-- Nhiệm vụ T05: Độ dài, Shannon Entropy, tỷ lệ số, từ khóa, IP
│   │   ├── visual_ascii.py              <-- Tầng 2 & 3: Thuần ASCII (I/0/rn/cl + 3-gram) & OpenCV Multi-Patch Pixel Matching
│   │   └── dual_view.py                 <-- Biểu diễn Kép 66 chiều: Raw vs Skeleton + Delta + Visual ASCII
│   ├── evaluation/
│   │   └── metrics.py                   <-- Nhiệm vụ T06: F1, PR-AUC, FPR, Forgetting Rate (Tỷ lệ quên)
│   └── models/
│       └── uniguard_acl.py              <-- TRÁI TIM DỰ ÁN: UniGuard-ACL + 5 chiến lược đối chứng
│
├── tests/                               <-- Bộ kiểm thử tự động đảm bảo chất lượng code
│   ├── test_unicode_features.py         <-- Kiểm thử 20/20 URL mẫu tấn công đồng hình (Pass 100%)
│   ├── test_lexical_features.py         <-- Kiểm thử hàm từ vựng, schemeless URL & kết hợp (Pass 100%)
│   └── test_visual_ascii.py             <-- Kiểm thử ASCII, NFKC, OpenCV Multi-Patch, Edit-1 & API v2.1 (Pass 100%)
│
├── reports/                             <-- Báo cáo kiểm toán dữ liệu chi tiết
│   ├── DATASET_DOCUMENTATION_REAL.md
│   └── homograph_audit_report.md
│
└── results/                             <-- Thư mục chứa bảng CSV, 4 biểu đồ PNG & uniguard_acl_model.joblib (460.4 KB)
```

*(Lưu ý quy tắc Repo: Repository chính [`bangmanhbac-max/MIS`](https://github.com/bangmanhbac-max/MIS) chứa đầy đủ mã nguồn, notebook, tài liệu và dữ liệu sạch đã chia; các tệp dữ liệu thô quá lớn ở `data/raw/*.csv` được loại trừ qua `.gitignore`).*

---

## 3. Giải thích Chi tiết Nguồn Dữ liệu và Cách chống Rò rỉ

Dự án sử dụng kiến trúc **Dual-Benchmark (2 bộ dữ liệu chuyên biệt bổ trợ cho nhau)** với tổng quy mô **120.042 mẫu**:

### Bộ 1: Dòng thời gian thực 2026 (`real_temporal_benchmark_8windows.csv`)
- **Quy mô**: **20.042 mẫu** (10.021 Phishing : 10.021 Benign → cân bằng chính xác **50.0% : 50.0%**).
- **Nguồn gốc**:
  - Lớp Lừa đảo (`label = 1`): Lấy từ **PhishTank** (xác minh bởi Cisco Talos) với mốc thời gian thực tế (`submission_time` chuẩn ISO 8601 từ Tháng 01/2026 đến Tháng 08/2026).
  - Lớp Lành tính (`label = 0`): Lấy từ **Tranco Top 1 Million** (bảng xếp hạng tên miền nghiên cứu chuẩn NDSS).
- **Cách chia chuẩn khoa học (`Chronological Split`)**: Chia tuần tự thành `window_1_train.csv` (Tháng 1) đến `window_8_test.csv` (Tháng 8). Mỗi tháng đều cân bằng 50:50 và tuyệt đối **không trùng lặp tên miền** qua các tháng (*No Temporal Leakage*).

### Bộ 2: Tấn công Đồng hình Sạch Rò rỉ (`homograph_clean_benchmark.csv`)
- **Quy mô**: **100.000 mẫu** (50.000 Lành tính : 50.000 Lừa đảo đồng hình phủ 12 kỹ thuật: Cyrillic, Greek, Armenia, Punycode, Zero-width, Multi-char `rn` → `m`, BiDi override...).
- **Xử lý Rò rỉ Dữ liệu (*Target Leakage*)**: Bộ gốc của tác giả Ali Shan trên Kaggle chứa sẵn 3 cột "lộ đáp án" (`edit_dist_to_source == 0` cho benign, `visual_sim_score == 1.0`, `generation_method`). Dự án đã **xóa vĩnh viễn 3 cột này** trong `clean_homograph_dataset.py`.
- **Cách chia chuẩn khoa học (`Group-based Split` trên `source_domain`)**: Chia 70% Train (70.071 mẫu) / 30% Test (29.929 mẫu) theo cụm thương hiệu gốc. Toàn bộ thương hiệu trong `homograph_test.csv` là **chưa từng thấy (Unseen Brands)** → ép AI phải học quy luật Unicode chứ không học vẹt tên Google hay PayPal.
- **Nguyên tắc Whitelist đặc trưng**: Các cột siêu dữ liệu (`attack_type`, `attack_subtype`, `source_domain`, `data_source`, `source`, `target_brand`, `is_synthetic`, `window_id`) **bị cách ly hoàn toàn** khỏi đầu vào `X` của AI, chỉ dùng để phân tích lỗi và vẽ biểu đồ sau khi mô hình đã dự đoán xong.

---

## 4. Hệ thống Phòng thủ 3 Tầng & Trích xuất Đặc trưng Đa góc nhìn Dual-View (66 chiều)

Thay vì chỉ nhìn một mặt chuỗi URL hoặc chỉ giữ vài chục quy tắc thủ công, phiên bản **UniGuard-ACL v2.0** nâng cấp kiến trúc thành **Phòng thủ 3 Tầng Toàn diện** (`66` đặc trưng trong `src/features/dual_view.py` + đối chiếu quang học `OpenCV` ở tầng suy diễn):

1. **Nhánh 1 — Bề mặt Thô (`Raw Surface View`)**:
   - **Từ vựng (`lexical_features.py`)**: Độ dài URL/domain/path/query, Shannon Entropy, tỷ lệ chữ số, ký tự đặc biệt, số lượng dấu `.`/`-`/`/`, dấu `@`, `//` trong path, độ sâu subdomain, IPv4, port, tỷ lệ nguyên âm/phụ âm, phụ âm liên tiếp, và đếm từ khóa nhạy cảm (`login`, `verify`, `paypal`...).
   - **Unicode bề mặt (`unicode_features.py`)**: Cờ Punycode (`xn--`), số lượng & tỷ lệ ký tự phi ASCII, ký tự tàng hình Zero-width/BiDi (24 mã), số hệ chữ (`Script Count`), cờ trộn chữ (`Mixed-script`), Script Entropy, nhận diện động toàn cầu qua `unicodedata.name` (Cyrillic, Greek, Armenia, Georgia, Cherokee, Toán học...).
2. **Nhánh 2 — Khung xương Chuẩn hóa Toàn cầu (`UTS #39 Skeleton View` — Tầng 1)**:
   - Giải mã IDNA Punycode → Xóa sạch ký tự tàng hình Zero-width → Chuẩn hóa tương thích **`NFKC`** (bắt các ký tự Toán học `𝐚𝐩𝐩𝐥𝐞.com` → `apple.com`) → Ánh xạ **6.767 quy tắc chính thức từ Unicode Consortium (`configs/confusables.txt`)** quy toàn bộ ký tự giả mạo toàn cầu về Latinh chuẩn → Gộp cụm ký tự ghép (`rn` → `m`, `vv` → `w`, `cl` → `d`, `l1` → `ll`, `1l` → `ll`).
   - Sau đó tính lại Shannon Entropy, độ dài và **quét lại từ khóa nhạy cảm trên khung xương sạch** (giúp lột mặt nạ các từ khóa bị che giấu như `lоgin` chữ Nga).
3. **Vector Độ lệch Hai Thế Giới (`Delta-Discrepancy` & Cờ An ninh `S(u)`)**:
   - Đo độ lệch Entropy giữa Raw và Skeleton, số từ khóa ẩn được giải mã thêm, độ dài ký tự tàng hình bị cắt bỏ, khoảng cách chỉnh sửa Levenshtein và độ lệch quang học (`1 - Similarity`).
   - Xuất ra **Cờ An ninh Khung xương `S(u) ∈ {0, 1}`** (`unicode_anomaly_gate`): bật `1` ngay lập tức nếu phát hiện dấu vết Punycode, trộn hệ chữ, ký tự tàng hình, ký tự UTS #39 confusable hoặc cụm ghép đánh lừa thị giác.
4. **Tầng 2 — Đặc trưng Nội tại Thuần ASCII (`src/features/visual_ascii.py` — 13 chiều, Zero Leakage)**:
   - Giải quyết các đòn đánh **100% ASCII hợp lệ** mà mọi bảng Unicode không bắt được (`paypaI.com`, `g00gle.com`, `rnicrosoft.com`):
   - Trích xuất cờ chữ `I` hoa xen giữa chữ thường, số `0/1/3/5` leet kẹp giữa chữ cái, số lượng chuyển tiếp chữ–số bất thường, cụm phụ âm lạ và **Độ tăng tự nhiên âm vị (`CharTrigramNaturalnessScorer`)** từ `configs/benign_trigram_model.json` (14.478 trigram huấn luyện **100% trên 35.012 tên miền sạch thuộc tập Train**, hoàn toàn không đụng tới tập Test).
5. **Tầng 3 — Thị giác Máy tính `OpenCV Multi-Patch` & Thương hiệu Bảo vệ (`api_server.py` / Demo thực tế)**:
   - Ở tầng triển khai thực tế, hệ thống dùng `Pillow` render tên miền theo tỷ lệ phông chữ tự nhiên (`Arial`) và dùng **`OpenCV Multi-Patch` (`cv2.matchTemplate TM_CCOEFF_NORMED`)** kết hợp chỉ mục Typosquatting Edit-1 (thay thế `githuh.com`, lặp chữ `gooogle.com`, chênh độ dài `cl->d` `faroclirect...`) đối chiếu với **2.500 thương hiệu bảo vệ** (`configs/protected_brands.txt`, gồm `isvnu.edu.vn`, `vietcombank.com.vn` và Top Tranco) để đạt ~`0.88–1.00` mà không bị lệch pha ngang. *(Tầng này được cách ly hoàn toàn khỏi tập Train/Test H1–H5 để đảm bảo chuẩn khoa học Zero Leakage).*
6. **Lớp Triển khai Thực chiến `v2.1-Debiased` ([`scripts/build_production_model.py`](scripts/build_production_model.py) & [`api_server.py`](api_server.py))**:
   - Huấn luyện mô hình sản phẩm có bổ sung mẫu `/path` sạch thực tế (`uniguard_acl_model.joblib`, `2,305.9 KB`), kết hợp tách rủi ro *Domain vs Path* không cần whitelist và trích xuất top nguyên nhân từ LightGBM (`pred_contrib=True`) lên Streamlit / Extension v2.1.

---

## 5. Kiến trúc Mô hình Mới UniGuard-ACL

Code cốt lõi nằm tại [`src/models/uniguard_acl.py`](src/models/uniguard_acl.py) với **4 cơ chế phối hợp khép kín**:

1. **Ưu tiên Bất định + Cứu hộ Mâu thuẫn (*Conflict-Aware Active Learning*)**:
   - Với các URL chưa gán nhãn ở cửa sổ mới `W_t`, mô hình tính điểm ưu tiên:
     ```text
     Score_AL(u) = (1 - 2 * |P_t(u) - 0.5|) + lambda * I(P_t(u) < tau_conflict AND S(u) == 1)
     ```
   - Nếu AI dự đoán nhầm một URL là "An toàn" (`P_t < 0.25`) nhưng Cổng Unicode báo động có ngụy trang (`S(u) = 1`), hệ thống ưu tiên tuyệt đối mẫu này lên đầu hàng đợi để hỏi nhãn thật trong giới hạn ngân sách `B ∈ {1%, 5%, 10%}`.
2. **Gán nhãn giả "Cổng Kép" (*Dual-Gated Pseudo-Labeling*)**:
   - Khắc phục điểm yếu của thuật toán *ADAPT*: Không bao giờ mù quáng gán nhãn giả `Benign` chỉ vì xác suất thấp.
   - Chỉ gán nhãn giả `0` khi `P_t(u) ≤ 0.03` **VÀ** `S(u) = 0` (sạch 100% về Unicode); chỉ gán nhãn giả `1` khi `P_t(u) ≥ 0.97`. Các mẫu nhãn giả được gán trọng số học mềm `w = 0.4` (nhãn thật có trọng số `1.0`).
3. **Bộ nhớ Đệm Phân tầng Bảo toàn Biến cố Hiếm (`StratifiedRareReplayBuffer`)**:
   - Duy trì bộ nhớ đệm cố định (`K_max = 1000` mẫu) chia làm 2 ngăn: **70% Ngăn Trôi dạt (*Drift Anchor*)** giữ mẫu mới nhất qua từng tháng và **30% Ngăn Miễn dịch (*Rare-Threat*)** khóa chặt các nguyên mẫu đồng hình hiếm gặp để chống *Quên thảm họa*.
4. **Cập nhật Tiếp nối Cân bằng Lớp (*Class-Balanced Continual Rehearsal*)**:
   - Huấn luyện cập nhật LightGBM trên tập hợp tinh gọn `(Mẫu Active mới + Nhãn giả Dual-Gate cân bằng tối đa 200 mẫu/lớp + Bộ nhớ phân tầng 70/30)` thay vì lưu và đào tạo lại toàn bộ lịch sử từ đầu (đồng thời hỗ trợ tham số `init_booster` trong `_fit_model`).

---

## 6. Hệ thống Giả lập Thực nghiệm H1 đến H5

File Jupyter Notebook chạy tự động toàn bộ **5 thí nghiệm chứng minh** khớp với Đề cương NCKH:

| Thí nghiệm | Nội dung thực hiện | Giả thuyết kiểm chứng |
| :--- | :--- | :--- |
| **Thí nghiệm 1 (E1)** | Huấn luyện LR, RF, LightGBM tại Tháng 1 (`Window 1`), đóng băng không cập nhật và đánh giá qua Tháng 2 → Tháng 8. | **H1**: Chứng minh hiệu năng suy giảm theo thời gian do *Concept Drift*. |
| **Thí nghiệm 2 (E4)** | So sánh `Lexical-only` vs `Raw Lexical + Unicode` vs `Dual-View (UniGuard)` trên 29.929 mẫu thương hiệu mới (`homograph_test.csv`). | **H4**: Chứng minh sức mạnh vượt trội của chuẩn UTS #39 và biểu diễn kép `Delta-View`. |
| **Thí nghiệm 3 (E2, E3)** | So sánh các chiến lược Active Learning (`Random` vs `Uncertainty`) ở ngân sách `1%, 5%, 10%`. | **H2, H3**: Chứng minh Uncertainty đạt hiệu quả nhãn cao hơn Random. |
| **Thí nghiệm 4 (E7 & H5)** | Đấu trực tiếp 6 chiến lược qua 8 tháng: `No Update`, `Random Cumulative`, `Uncertainty Sliding`, `Uncertainty Cumulative`, `Naive Pseudo (ADAPT-style)` và **`UniGuard-ACL`**. | **H5**: Đo F1 trung bình qua 8 tháng, số ca mâu thuẫn được cứu hộ, dung lượng bộ nhớ và tốc độ huấn luyện. |
| **Thí nghiệm 5 (Chống Quên)** | Sau khi mô hình học xong tới Tháng 8 (`W8`), đem kiểm thử ngược lại trên tập Đồng hình hiếm (`homograph_test.csv`) để đo **Forgetting Rate (FR)**. | **H5 (Anti-Forgetting)**: Chứng minh `Uncertainty Sliding` quên nặng biến cố hiếm, trong khi `UniGuard-ACL` giữ vững độ nhạy đồng hình! |

---

## 7. Hướng dẫn Tự chạy qua File Jupyter Notebook và AI Extension

### 7.1. Chạy Thực nghiệm & Sinh File Mô hình qua Jupyter Notebook
Bạn chỉ cần mở file **[`UniGuard_ACL_Thuc_Nghiem.ipynb`](UniGuard_ACL_Thuc_Nghiem.ipynb)** trong **VS Code** (hoặc JupyterLab):

1. Mở file `UniGuard_ACL_Thuc_Nghiem.ipynb` trong VS Code.
2. Chọn Kernel Python ở góc trên bên phải là **`Python 3.12`**.
3. Chạy lần lượt từng ô (**Cell**) từ trên xuống dưới bằng phím tắt `Shift + Enter`:
   - Trước mỗi ô code đều có phần **Giải thích tiếng Việt dễ hiểu** (ô Markdown): nó giải thích ô code bên dưới đang làm bước gì, dùng hàm nào và kết quả in ra nói lên điều gì.
   - Các bảng biểu kết quả sẽ tự động lưu thành file `.csv` và biểu đồ `.png` sắc nét trong thư mục `results/` để bạn chép thẳng vào báo cáo Word / Slide thuyết trình!
4. Ở **Phần 6** của Notebook, bạn có thể tự điền bất kỳ đường link nào vào danh sách `urls_thu_nghiem` và bấm chạy để xem `UniGuard-ACL` bóc tách đặc trưng và phán đoán An toàn / Lừa đảo ngay lập tức.
5. Ở **Phần 7** của Notebook, mô hình nghiên cứu được kiểm thử độc lập trên `homograph_test.csv` (F1 **0.9200**, PR-AUC **0.9786**) và đóng gói thành `results/uniguard_acl_model.joblib`. Để phục vụ quét thực chiến không bị báo nhầm trên các đường dẫn web sạch mới, có thể chạy thêm `C:\Users\ADMIN\AppData\Local\Programs\Python\Python312\python.exe scripts/build_production_model.py` để xuất bản **`UniGuard-ACL-v2.1-Debiased`** (`2,305.9 KB`).

### 7.2. Chạy AI Extension trên Trình duyệt Chrome / Edge
1. Bật server API cục bộ bằng cách bấm đúp file `chay_extension_server.bat` (hoặc chạy `C:\Users\ADMIN\AppData\Local\Programs\Python\Python312\python.exe api_server.py`).
2. Mở `chrome://extensions/` (hoặc `edge://extensions/`), bật **Developer mode** → bấm **Load unpacked** → chọn thư mục `extension/`.
3. Bấm vào biểu tượng khiên **UniGuard-ACL v2.1** để xem AI quét tự động tab đang mở, xem điểm **OpenCV Pixel Similarity** / huy hiệu **Chính chủ xác minh** (`verified_brand`), giải thích từ LightGBM `pred_contrib`, hoặc thử nghiệm ngay **12 mẫu link** có sẵn.

### 7.3. Chạy Web Demo Tương tác bằng Streamlit
1. Bấm đúp file `chay_streamlit_demo.bat` (hoặc chạy `C:\Users\ADMIN\AppData\Local\Programs\Python\Python312\python.exe -m streamlit run app_streamlit.py`).
2. Trình duyệt tự mở tại `http://localhost:8501` với 4 tab trực quan: Quét URL & X-Ray 3 tầng (kèm hình ảnh đối chiếu điểm ảnh OpenCV), Quét hàng loạt file CSV, Khám phá biểu đồ thực nghiệm H1–H5 và Sơ đồ kiến trúc phản biện.

*(Để chạy công cụ X-Ray soi bit nhị phân `01100111` cho riêng một link bất kỳ, bạn vẫn có thể mở Terminal gõ: `python chay_thu_t14.py "https://www.gооgle.com"`).*

---

## 8. Cẩm nang Trả lời Phản biện Hội đồng

1. **Hội đồng hỏi**: *"Tại sao phải ghép 2 bộ dữ liệu (Temporal 8 tháng + Homograph 100k) mà không dùng 1 bộ duy nhất?"*  
   → **Trả lời**: Dữ liệu lừa đảo thực tế ngoài đời (PhishTank) có mốc thời gian thực nhưng tỷ lệ tấn công đồng hình Unicode cực hiếm (`< 0.1%`), chưa đủ để đánh giá độ nhạy của mô hình. Do đó đề tài tách rõ vai trò: Bộ Temporal (20.042 mẫu năm 2026) dùng để đo Concept Drift & Active Learning; Bộ Homograph (100.000 mẫu đã khử 3 cột rò rỉ nhãn và chia *Zero Domain Overlap*) dùng làm tập kiểm thử đối kháng và đo khả năng chống quên biến cố hiếm.
2. **Hội đồng hỏi**: *"Mô hình mới UniGuard-ACL của em khác gì so với thuật toán ADAPT hay Active Learning thông thường?"*  
   → **Trả lời**: Active Learning thông thường bỏ phí 90–95% dữ liệu chưa gán nhãn. Thuật toán nhãn giả ADAPT chỉ nhìn vào xác suất AI nên dễ tự đầu độc (*Confirmation Bias*) khi gặp các URL đồng hình tinh vi bị AI đoán nhầm là An toàn 98%. `UniGuard-ACL` khắc phục bằng **3 điểm mới**: (1) Biểu diễn kép `Raw vs. UTS #39 Skeleton` đo độ lệch `Delta`; (2) **Cổng Kép (Dual-Gate)** cấm gán nhãn giả và đẩy thẳng ca mâu thuẫn sang Active Learning cứu hộ; (3) **Bộ nhớ phân tầng 70/30** khóa chặt nguyên mẫu đồng hình để mô hình thích nghi tháng mới mà không quên mối đe dọa cũ.
3. **Hội đồng hỏi**: *"Hệ thống này có thể triển khai thực tế ngoài đời không?"*  
   → **Trả lời**: Hoàn toàn được. Hệ thống chỉ xử lý chuỗi URL tĩnh (**URL-only**), thời gian trích xuất đặc trưng và dự đoán bằng LightGBM chỉ mất vài mili-giây trên CPU thông thường, không cần card GPU đắt tiền, rất dễ đóng gói làm Extension trình duyệt hoặc bộ lọc Email/DNS Gateway.
