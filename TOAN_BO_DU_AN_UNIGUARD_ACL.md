# TOÀN TẬP DỰ ÁN NCKH: PHÁT HIỆN PHISHING URL VỚI **UniGuard-ACL**
**Tài liệu hướng dẫn chi tiết toàn bộ hệ thống (Từ Dữ liệu $\rightarrow$ Đặc trưng $\rightarrow$ Mô hình mới $\rightarrow$ Thực nghiệm)**  
**Người thực hiện**: Tuấn Minh  
**Mục tiêu**: Giải thích tường tận kiến trúc dự án, ý nghĩa từng file, phương pháp khoa học và cách chạy toàn bộ thực nghiệm qua Jupyter Notebook.

---

## MỤC LỤC
1. [Bức tranh Tổng thể Dự án & Bài toán Nghiên cứu](#1-bức-tranh-tổng-thể-dự-án--bài-toán-nghiên-cứu)
2. [Sơ đồ Kiến trúc Thư mục Dự án (Đã dọn dẹp gọn gàng)](#2-sơ-đồ-kiến-trúc-thư-mục-dự-án-đã-dọn-dẹp-gọn-gàng)
3. [Giải thích Chi tiết Nguồn Dữ liệu & Cách chống Rò rỉ](#3-giải-thích-chi-tiết-nguồn-dữ-liệu--cách-chống-rò-rỉ)
4. [Hệ thống Trích xuất Đặc trưng Đa góc nhìn (`Dual-View`)](#4-hệ-thống-trích-xuất-đặc-trưng-đa-góc-nhìn-dual-view)
5. [Kiến trúc Mô hình Mới: **UniGuard-ACL**](#5-kiến-trúc-mô-hình-mới-uniguard-acl)
6. [Hệ thống Giả lập Thực nghiệm (H1 – H5)](#6-hệ-thống-giả-lập-thực-nghiệm-h1--h5)
7. [Hướng dẫn Tự chạy & Hiểu qua File Jupyter Notebook](#7-hướng-dẫn-tự-chạy--hiểu-qua-file-jupyter-notebook)
8. [Cẩm nang Trả lời Phản biện Hội đồng](#8-cẩm-nang-trả-lời-phản-biện-hội-đồng)

---

## 1. Bức tranh Tổng thể Dự án & Bài toán Nghiên cứu

Trong thực tế an ninh mạng, một hệ thống phát hiện liên kết lừa đảo (**URL-only Phishing Detector**) cần phân loại đường dẫn chỉ trong vài mili-giây dựa vào chính chuỗi URL mà không cần truy cập hay tải mã nguồn HTML của trang web độc hại. 

Dự án này giải quyết **đồng thời 3 bài toán hóc búa nhất** mà các công trình trước đây trên thế giới (*ShamFinder*, *ADAPT 2025*, *Federated-Continual 2024*) còn bỏ ngỏ khi tách rời nhau:

1. **Suy giảm theo dòng thời gian (*Concept Drift* — Giả thuyết H1)**: Hacker thay đổi chiến thuật lừa đảo mỗi tháng. Một mô hình học máy đứng yên sẽ tụt dốc độ chính xác theo thời gian.
2. **Nút thắt chi phí gán nhãn (*Labeling Bottleneck* — Giả thuyết H2, H3)**: Ngoài đời thực không thể gán nhãn 100% hàng triệu URL mới mỗi tháng. Cần **Active Learning (Học chủ động)** để chỉ hỏi chuyên gia từ $1\% - 10\%$ mẫu khó nhất, kết hợp **Nhãn giả (Pseudo-labeling)** có kiểm soát để tận dụng dữ liệu dư thừa.
3. **Tấn công Đồng hình Unicode & Quên Biến cố Hiếm (*Homograph Obfuscation & Rare-Threat Amnesia* — Giả thuyết H4, H5)**: Kẻ tấn công dùng chữ cái tiếng Nga (`о` Cyrillic), tiếng Hy Lạp (`ο`), ký tự tàng hình (`\u200B`), hoặc mã Punycode (`xn--`) để giả mạo thương hiệu. Vì dạng tấn công này ngoài thực tế chiếm rất ít ($< 0.1\%$), các mô hình cập nhật liên tục thông thường dễ mắc phải:
   - **Ảo giác tự khẳng định (*Confirmation Bias*)**: Gán nhãn giả "An toàn" cho URL đồng hình tinh vi rồi tự học lại cái sai đó.
   - **Quên thảm họa (*Catastrophic Forgetting*)**: Quên sạch cách bắt tấn công đồng hình sau nhiều tháng chỉ học dữ liệu phổ thông.

👉 **Giải pháp của dự án**: Xây dựng mô hình mới **UniGuard-ACL** (*Unicode-Guided Active-Continual Learning with Dual-View Skeleton Gating*) chạy mượt trên CPU thông thường, kết hợp trọn vẹn 4 vũ khí kỹ thuật trong một vòng lặp thống nhất.

---

## 2. Sơ đồ Kiến trúc Thư mục Dự án (Đã dọn dẹp gọn gàng)

Toàn bộ các file thừa, file dữ liệu giả lập cũ và file nháp đã được dọn dẹp sạch sẽ. Thư mục `M:\CV_phishing\` hiện có cấu trúc tiêu chuẩn như sau:

```text
M:\CV_phishing\
│
├── TOAN_BO_DU_AN_UNIGUARD_ACL.md       <-- [Tài liệu này] Giải thích toàn bộ dự án từ A-Z
├── UniGuard_ACL_Thuc_Nghiem.ipynb       <-- [Jupyter Notebook] Mở lên bấm Run từng ô để học & chạy thực nghiệm
├── chay_thu_t14.py                      <-- Công cụ X-Ray soi mã Unicode, Hex UTF-8 và Bit nhị phân từng ký tự
├── requirements.txt                     <-- Danh sách thư viện Python cần thiết
│
├── configs/
│   └── config.yaml                      <-- Tham số hạt ngẫu nhiên (seeds) và cấu hình đường dẫn chuẩn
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
│   ├── features/                        <-- Tầng Trích xuất Đặc trưng
│   │   ├── unicode_features.py          <-- Nhiệm vụ T14: Punycode, Mixed-script, UTS #39, Zero-width, Multi-char
│   │   ├── lexical_features.py          <-- Nhiệm vụ T05: Độ dài, Shannon Entropy, tỷ lệ số, từ khóa, IP
│   │   └── dual_view.py                 <-- MỚI: Tạo biểu diễn Kép Raw vs Skeleton & Vector độ lệch Delta
│   ├── evaluation/
│   │   └── metrics.py                   <-- Nhiệm vụ T06: F1, PR-AUC, FPR, Forgetting Rate (Tỷ lệ quên)
│   └── models/
│       └── uniguard_acl.py              <-- TRÁI TIM DỰ ÁN: UniGuard-ACL + 5 chiến lược đối chứng
│
├── tests/                               <-- Bộ kiểm thử tự động đảm bảo chất lượng code
│   ├── test_unicode_features.py         <-- Kiểm thử 20/20 URL mẫu tấn công đồng hình (Pass 100%)
│   └── test_lexical_features.py         <-- Kiểm thử 9/9 hàm từ vựng & kết hợp (Pass 100%)
│
├── reports/                             <-- Báo cáo kiểm toán dữ liệu chi tiết
│   ├── DATASET_DOCUMENTATION_REAL.md
│   └── homograph_audit_report.md
│
└── results/                             <-- Thư mục chứa bảng CSV kết quả & biểu đồ xuất ra từ Notebook
```

*(Lưu ý quy tắc Repo: Các file code và tài liệu nội bộ này lưu tại máy tính cá nhân của bạn; chỉ dữ liệu sạch trong `data/` và `data/README.md` được đẩy lên GitHub trừ khi bạn yêu cầu thêm).*

---

## 3. Giải thích Chi tiết Nguồn Dữ liệu & Cách chống Rò rỉ

Dự án sử dụng kiến trúc **Dual-Benchmark (2 bộ dữ liệu chuyên biệt bổ trợ cho nhau)** với tổng quy mô **120.042 mẫu**:

### Bộ 1: Dòng thời gian thực 2026 (`real_temporal_benchmark_8windows.csv`)
- **Quy mô**: **20.042 mẫu** (10.021 Phishing : 10.021 Benign $\rightarrow$ cân bằng chính xác **50.0% : 50.0%**).
- **Nguồn gốc**:
  - Lớp Lừa đảo (`label = 1`): Lấy từ **PhishTank** (xác minh bởi Cisco Talos) với mốc thời gian thực tế (`submission_time` chuẩn ISO 8601 từ Tháng 01/2026 đến Tháng 08/2026).
  - Lớp Lành tính (`label = 0`): Lấy từ **Tranco Top 1 Million** (bảng xếp hạng tên miền nghiên cứu chuẩn NDSS).
- **Cách chia chuẩn khoa học (`Chronological Split`)**: Chia tuần tự thành `window_1_train.csv` (Tháng 1) đến `window_8_test.csv` (Tháng 8). Mỗi tháng đều cân bằng 50:50 và tuyệt đối **không trùng lặp tên miền** qua các tháng (*No Temporal Leakage*).

### Bộ 2: Tấn công Đồng hình Sạch Rò rỉ (`homograph_clean_benchmark.csv`)
- **Quy mô**: **100.000 mẫu** (50.000 Lành tính : 50.000 Lừa đảo đồng hình phủ 12 kỹ thuật: Cyrillic, Greek, Armenia, Punycode, Zero-width, Multi-char `rn` $\rightarrow$ `m`, BiDi override...).
- **Xử lý Rò rỉ Dữ liệu (*Target Leakage*)**: Bộ gốc của tác giả Ali Shan trên Kaggle chứa sẵn 3 cột "lộ đáp án" (`edit_dist_to_source == 0` cho benign, `visual_sim_score == 1.0`, `generation_method`). Dự án đã **xóa vĩnh viễn 3 cột này** trong `clean_homograph_dataset.py`.
- **Cách chia chuẩn khoa học (`Group-based Split` trên `source_domain`)**: Chia 70% Train (70.071 mẫu) / 30% Test (29.929 mẫu) theo cụm thương hiệu gốc. Toàn bộ thương hiệu trong `homograph_test.csv` là **chưa từng thấy (Unseen Brands)** $\rightarrow$ ép AI phải học quy luật Unicode chứ không học vẹt tên Google hay PayPal.
- **Nguyên tắc Whitelist đặc trưng**: Các cột siêu dữ liệu (`attack_type`, `attack_subtype`, `source_domain`, `data_source`, `source`, `target_brand`, `is_synthetic`, `window_id`) **bị cách ly hoàn toàn** khỏi đầu vào $X$ của AI, chỉ dùng để phân tích lỗi và vẽ biểu đồ sau khi mô hình đã dự đoán xong.

---

## 4. Hệ thống Trích xuất Đặc trưng Đa góc nhìn (`Dual-View`)

Thay vì chỉ nhìn một mặt chuỗi URL như truyền thống, `src/features/dual_view.py` bóc tách mỗi URL thành **3 cụm thông tin**:

1. **Nhánh 1 — Bề mặt Thô (`Raw Surface View`)**:
   - **Từ vựng (`lexical_features.py`)**: Độ dài URL/domain/path/query, Shannon Entropy, tỷ lệ chữ số, ký tự đặc biệt, số lượng dấu `.`/`-`/`/`, dấu `@`, `//` trong path, độ sâu subdomain, IPv4, port, tỷ lệ nguyên âm/phụ âm, phụ âm liên tiếp, và đếm từ khóa nhạy cảm (`login`, `verify`, `paypal`...).
   - **Unicode bề mặt (`unicode_features.py`)**: Cờ Punycode (`xn--`), số lượng & tỷ lệ ký tự phi ASCII, ký tự tàng hình Zero-width/BiDi (24 mã), số hệ chữ (`Script Count`), cờ trộn chữ (`Mixed-script`), Script Entropy, nhận diện Cyrillic/Greek/Armenia/Asian.
2. **Nhánh 2 — Khung xương Chuẩn hóa (`UTS #39 Skeleton View`)**:
   - Giải mã IDNA Punycode $\rightarrow$ Xóa sạch ký tự tàng hình Zero-width $\rightarrow$ Ánh xạ bảng `UTS39_CONFUSABLE_MAP` quy toàn bộ chữ cái giả mạo về Latinh chuẩn $\rightarrow$ Gộp cụm ký tự ghép (`rn` $\rightarrow$ `m`, `vv` $\rightarrow$ `w`, `cl` $\rightarrow$ `d`).
   - Sau đó tính lại Shannon Entropy, độ dài và **quét lại từ khóa nhạy cảm trên khung xương sạch** (giúp lột mặt nạ các từ khóa bị che giấu như `lоgin` chữ Nga).
3. **Vector Độ lệch Hai Thế Giới ($\Delta$-Discrepancy & Cờ An ninh $\mathcal{S}(u)$)**:
   - Đo độ lệch Entropy giữa Raw và Skeleton, số từ khóa ẩn được giải mã thêm, độ dài ký tự tàng hình bị cắt bỏ, khoảng cách chỉnh sửa Levenshtein và độ lệch quang học ($1 - \text{Similarity}$).
   - Xuất ra **Cờ An ninh Khung xương $\mathcal{S}(u) \in \{0, 1\}$** (`unicode_anomaly_gate`): bật `1` ngay lập tức nếu phát hiện dấu vết Punycode, trộn hệ chữ, ký tự tàng hình, ký tự UTS #39 confusable hoặc cụm ghép đánh lừa thị giác.

---

## 5. Kiến trúc Mô hình Mới: **UniGuard-ACL**

Code cốt lõi nằm tại [src/models/uniguard_acl.py](file:///m:/CV_phishing/src/models/uniguard_acl.py) với **4 cơ chế phối hợp khép kín**:

1. **Ưu tiên Bất định + Cứu hộ Mâu thuẫn (*Conflict-Aware Active Learning*)**:
   - Với các URL chưa gán nhãn ở cửa sổ mới $W_t$, mô hình tính điểm ưu tiên:
     $$\text{Score}_{\text{AL}}(u) = \big(1 - 2|P_t(u) - 0.5|\big) + \lambda \cdot \mathbb{I}\big(P_t(u) < \tau_{\text{conflict}} \land \mathcal{S}(u) = 1\big)$$
   - Nếu AI dự đoán nhầm một URL là "An toàn" ($P_t < 0.25$) nhưng Cổng Unicode báo động có ngụy trang ($\mathcal{S}(u)=1$), hệ thống ưu tiên tuyệt đối mẫu này lên đầu hàng đợi để hỏi nhãn thật trong giới hạn ngân sách $B \in \{1\%, 5\%, 10\%\}$.
2. **Gán nhãn giả "Cổng Kép" (*Dual-Gated Pseudo-Labeling*)**:
   - Khắc phục điểm yếu của thuật toán *ADAPT*: Không bao giờ mù quáng gán nhãn giả `Benign` chỉ vì xác suất thấp.
   - Chỉ gán nhãn giả `0` khi $P_t(u) \le 0.03$ **VÀ** $\mathcal{S}(u) = 0$ (sạch 100% về Unicode); chỉ gán nhãn giả `1` khi $P_t(u) \ge 0.97$. Các mẫu nhãn giả được gán trọng số học mềm `w = 0.4` (nhãn thật có trọng số `1.0`).
3. **Bộ nhớ Đệm Phân tầng Bảo toàn Biến cố Hiếm (`StratifiedRareReplayBuffer`)**:
   - Duy trì bộ nhớ đệm cố định ($K_{\max} = 1000$ mẫu) chia làm 2 ngăn: **70% Ngăn Trôi dạt (*Drift Anchor*)** giữ mẫu mới nhất qua từng tháng và **30% Ngăn Miễn dịch (*Rare-Threat*)** khóa chặt các nguyên mẫu đồng hình hiếm gặp để chống *Quên thảm họa*.
4. **Cập nhật Tiếp nối (*Incremental LightGBM*)**:
   - Sử dụng `init_model` của LightGBM để trồng thêm cây quyết định sửa sai trên tập hợp `(Mẫu Active mới + Nhãn giả Dual-Gate + Bộ nhớ phân tầng)` thay vì phải đào tạo lại toàn bộ lịch sử từ đầu.

---

## 6. Hệ thống Giả lập Thực nghiệm (H1 – H5)

File Jupyter Notebook chạy tự động toàn bộ **5 thí nghiệm chứng minh** khớp với Đề cương NCKH:

| Thí nghiệm | Nội dung thực hiện | Giả thuyết kiểm chứng |
| :--- | :--- | :--- |
| **Thí nghiệm 1 (E1)** | Huấn luyện LR, RF, LightGBM tại Tháng 1 (`Window 1`), đóng băng không cập nhật và đánh giá qua Tháng 2 $\rightarrow$ Tháng 8. | **H1**: Chứng minh hiệu năng suy giảm theo thời gian do *Concept Drift*. |
| **Thí nghiệm 2 (E4)** | So sánh `Lexical-only` vs `Raw Lexical + Unicode` vs `Dual-View (UniGuard)` trên 29.929 mẫu thương hiệu mới (`homograph_test.csv`). | **H4**: Chứng minh sức mạnh vượt trội của chuẩn UTS #39 và biểu diễn kép $\Delta$-View. |
| **Thí nghiệm 3 (E2, E3)** | So sánh các chiến lược Active Learning (`Random` vs `Uncertainty`) ở ngân sách $1\%, 5\%, 10\%$. | **H2, H3**: Chứng minh Uncertainty đạt hiệu quả nhãn cao hơn Random. |
| **Thí nghiệm 4 (E7 & H5)** | Đấu trực tiếp 6 chiến lược qua 8 tháng: `No Update`, `Random Cumulative`, `Uncertainty Sliding`, `Uncertainty Cumulative`, `Naive Pseudo (ADAPT-style)` và **`UniGuard-ACL`**. | **H5**: Đo F1 trung bình qua 8 tháng, số ca mâu thuẫn được cứu hộ, dung lượng bộ nhớ và tốc độ huấn luyện. |
| **Thí nghiệm 5 (Chống Quên)** | Sau khi mô hình học xong tới Tháng 8 (`W8`), đem kiểm thử ngược lại trên tập Đồng hình hiếm (`homograph_test.csv`) để đo **Forgetting Rate (FR)**. | **H5 (Anti-Forgetting)**: Chứng minh `Uncertainty Sliding` quên nặng biến cố hiếm, trong khi `UniGuard-ACL` giữ vững độ nhạy đồng hình! |

---

## 7. Hướng dẫn Tự chạy & Hiểu qua File Jupyter Notebook

Bạn chỉ cần mở duy nhất file **[UniGuard_ACL_Thuc_Nghiem.ipynb](file:///m:/CV_phishing/UniGuard_ACL_Thuc_Nghiem.ipynb)** trong **VS Code** (hoặc JupyterLab):

1. Mở file `UniGuard_ACL_Thuc_Nghiem.ipynb` trong VS Code.
2. Chọn Kernel Python ở góc trên bên phải là **`Python 3.12` (`C:\Users\ADMIN\AppData\Local\Programs\Python\Python312\python.exe`)**.
3. Chạy lần lượt từng ô (**Cell**) từ trên xuống dưới bằng phím tắt `Shift + Enter`:
   - Trước mỗi ô code đều có phần **Giải thích tiếng Việt dễ hiểu** (ô Markdown): nó giải thích ô code bên dưới đang làm bước gì, dùng hàm nào và kết quả in ra nói lên điều gì.
   - Các bảng biểu kết quả sẽ tự động lưu thành file `.csv` và biểu đồ `.png` sắc nét trong thư mục `results/` để bạn chép thẳng vào báo cáo Word / Slide thuyết trình!
4. Ở **Ô cuối cùng (Phần 6)** của Notebook, bạn có thể tự điền bất kỳ đường link nào vào biến `url_can_kiem_tra` và bấm chạy để xem `UniGuard-ACL` bóc tách đặc trưng và phán đoán An toàn / Lừa đảo ngay lập tức.

*(Để chạy công cụ X-Ray soi bit nhị phân `01100111` cho riêng một link bất kỳ, bạn vẫn có thể mở Terminal gõ: `python chay_thu_t14.py "https://www.gооgle.com"`).*

---

## 8. Cẩm nang Trả lời Phản biện Hội đồng

1. **Hội đồng hỏi**: *"Tại sao phải ghép 2 bộ dữ liệu (Temporal 8 tháng + Homograph 100k) mà không dùng 1 bộ duy nhất?"*  
   $\rightarrow$ **Trả lời**: Dữ liệu lừa đảo thực tế ngoài đời (PhishTank) có mốc thời gian thực nhưng tỷ lệ tấn công đồng hình Unicode cực hiếm ($<0.1\%$), chưa đủ để đánh giá độ nhạy của mô hình. Do đó đề tài tách rõ vai trò: Bộ Temporal (20.042 mẫu năm 2026) dùng để đo Concept Drift & Active Learning; Bộ Homograph (100.000 mẫu đã khử 3 cột rò rỉ nhãn và chia *Zero Domain Overlap*) dùng làm tập kiểm thử đối kháng và đo khả năng chống quên biến cố hiếm.
2. **Hội đồng hỏi**: *"Mô hình mới UniGuard-ACL của em khác gì so với thuật toán ADAPT hay Active Learning thông thường?"*  
   $\rightarrow$ **Trả lời**: Active Learning thông thường bỏ phí 90–95% dữ liệu chưa gán nhãn. Thuật toán nhãn giả ADAPT chỉ nhìn vào xác suất AI nên dễ tự đầu độc (*Confirmation Bias*) khi gặp các URL đồng hình tinh vi bị AI đoán nhầm là An toàn 98%. `UniGuard-ACL` khắc phục bằng **3 điểm mới**: (1) Biểu diễn kép `Raw vs. UTS #39 Skeleton` đo độ lệch $\Delta$; (2) **Cổng Kép (Dual-Gate)** cấm gán nhãn giả và đẩy thẳng ca mâu thuẫn sang Active Learning cứu hộ; (3) **Bộ nhớ phân tầng 70/30** khóa chặt nguyên mẫu đồng hình để mô hình thích nghi tháng mới mà không quên mối đe dọa cũ.
3. **Hội đồng hỏi**: *"Hệ thống này có thể triển khai thực tế ngoài đời không?"*  
   $\rightarrow$ **Trả lời**: Hoàn toàn được. Hệ thống chỉ xử lý chuỗi URL tĩnh (**URL-only**), thời gian trích xuất đặc trưng và dự đoán bằng LightGBM chỉ mất vài mili-giây trên CPU thông thường, không cần card GPU đắt tiền, rất dễ đóng gói làm Extension trình duyệt hoặc bộ lọc Email/DNS Gateway.
