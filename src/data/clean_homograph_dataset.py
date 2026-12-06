"""
Script làm sạch bộ dữ liệu Phishing Đồng hình (Homograph & Adversarial).
Thuộc nhiệm vụ T13, T15 (Đề tài NCKH Phishing URL Detection).
Tác giả: Minh

Mục đích:
1. Đọc tệp gốc Adversarial Homograph Detection (100k mẫu).
2. Xóa bỏ hoàn toàn các cột gây rò rỉ dữ liệu (Target Leakage):
   - edit_dist_to_source
   - visual_sim_score
   - generation_method
3. Lưu tệp sạch: data/homograph_clean_benchmark.csv
4. Phân chia tập Train / Test dựa trên group source_domain (Zero domain overlap).
"""

import os
import csv
import random
from typing import List, Dict, Set

RAW_HOMOGRAPH_PATH = "data/raw/homograph/Adversarial Homograph Detection.csv"
OUTPUT_CLEAN_PATH = "data/homograph_clean_benchmark.csv"
SPLITS_DIR = "data/splits"

LEAKAGE_COLUMNS = {
    "edit_dist_to_source",
    "visual_sim_score",
    "generation_method",
    "similarity_score"
}

def clean_and_split_homograph():
    print("=" * 70)
    print("LÀM SẠCH VÀ CHUẨN HÓA DỮ LIỆU PHISHING ĐỒNG HÌNH (HOMOGRAPH)")
    print("=" * 70)

    if not os.path.exists(RAW_HOMOGRAPH_PATH):
        print(f"[LỖI] Không tìm thấy file: {RAW_HOMOGRAPH_PATH}")
        return

    os.makedirs(SPLITS_DIR, exist_ok=True)

    with open(RAW_HOMOGRAPH_PATH, "r", encoding="utf-8", errors="ignore") as f:
        reader = csv.DictReader(f)
        all_fieldnames = reader.fieldnames
        rows = list(reader)

    print(f"Tổng số mẫu nạp vào: {len(rows):,} mẫu.")
    print(f"Tổng số cột ban đầu: {len(all_fieldnames)} cột.")

    # Loại bỏ các cột rò rỉ
    clean_fieldnames = [c for c in all_fieldnames if c not in LEAKAGE_COLUMNS]
    dropped_cols = [c for c in all_fieldnames if c in LEAKAGE_COLUMNS]
    print(f" -> Đã phát hiện và loại bỏ các cột rò rỉ dữ liệu: {dropped_cols}")
    print(f" -> Các cột còn lại được phép dùng: {clean_fieldnames}")

    # Làm sạch các dòng
    cleaned_rows = []
    domain_groups: Dict[str, List[Dict[str, str]]] = {}

    for r in rows:
        cleaned_r = {k: r[k] for k in clean_fieldnames}
        cleaned_rows.append(cleaned_r)

        # Nhóm theo source_domain
        dom = r.get("source_domain", "").strip().lower()
        domain_groups.setdefault(dom, []).append(cleaned_r)

    # 1. Ghi tệp Clean Master
    with open(OUTPUT_CLEAN_PATH, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=clean_fieldnames)
        writer.writeheader()
        writer.writerows(cleaned_rows)

    print(f"[1/2] Đã lưu tệp Homograph sạch tại: {OUTPUT_CLEAN_PATH} ({len(cleaned_rows):,} mẫu)")

    # 2. Phân chia Train/Test theo source_domain (Group Split)
    print("\n[2/2] Phân chia Train/Test theo source_domain không rò rỉ...")
    random.seed(42)
    unique_domains = list(domain_groups.keys())
    random.shuffle(unique_domains)

    train_count = int(len(unique_domains) * 0.7)
    train_domains = set(unique_domains[:train_count])
    test_domains = set(unique_domains[train_count:])

    train_rows = []
    test_rows = []

    for d in train_domains:
        train_rows.extend(domain_groups[d])
    for d in test_domains:
        test_rows.extend(domain_groups[d])

    # Sanity check
    domain_overlap = train_domains.intersection(test_domains)
    assert len(domain_overlap) == 0, "Lỗi rò rỉ domain giữa train và test!"

    train_file = os.path.join(SPLITS_DIR, "homograph_train.csv")
    test_file = os.path.join(SPLITS_DIR, "homograph_test.csv")

    with open(train_file, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=clean_fieldnames)
        writer.writeheader()
        writer.writerows(train_rows)

    with open(test_file, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=clean_fieldnames)
        writer.writeheader()
        writer.writerows(test_rows)

    print(f" -> Train: {len(train_rows):,} mẫu ({len(train_domains):,} domains) -> {train_file}")
    print(f" -> Test: {len(test_rows):,} mẫu ({len(test_domains):,} domains) -> {test_file}")
    print(f" -> Trùng lặp Domain Train vs Test: 0 (ĐẠT CHUẨN KHÔNG RÒ RỈ)")
    print("=" * 70)
    print("HOÀN TẤT XỬ LÝ DỮ LIỆU PHISHING ĐỒNG HÌNH.")

if __name__ == "__main__":
    clean_and_split_homograph()
