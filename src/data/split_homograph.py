"""
Công cụ phân tách dữ liệu Homograph & Adversarial theo source_domain.
Thuộc nhiệm vụ T13 (Tuần 4) - Đề tài NCKH Phishing URL Detection.
Tác giả: Minh
Check chéo: Tâm, Linh
Nghiệm thu: Phương

Mục tiêu cốt lõi:
Tuyệt đối không để cùng một `source_domain` (ví dụ: google.com, paypal.com)
xuất hiện đồng thời ở cả tập Train và tập Test (Data Leakage Prevention).
"""

import os
import sys
import csv
import random
from typing import List, Dict, Tuple

def split_by_source_domain(
    input_csv: str,
    output_dir: str = "data/splits",
    train_ratio: float = 0.7,
    seed: int = 42
) -> Tuple[str, str]:
    """
    Phân chia dataset thành train.csv và test.csv dựa trên group source_domain.
    """
    random.seed(seed)
    os.makedirs(output_dir, exist_ok=True)

    with open(input_csv, mode="r", encoding="utf-8", errors="ignore") as f:
        reader = csv.DictReader(f)
        headers = reader.fieldnames
        rows = list(reader)

    if not rows:
        print("[LỖI] Tập dữ liệu rỗng.")
        return "", ""

    # Nhóm các dòng theo source_domain
    domain_groups: Dict[str, List[Dict[str, str]]] = {}
    for r in rows:
        dom = r.get("source_domain", "").strip().lower()
        if not dom:
            # Fallback nếu thiếu cột source_domain: lấy domain từ URL
            from urllib.parse import urlparse
            dom = urlparse(r.get("url", "")).netloc.lower()
        domain_groups.setdefault(dom, []).append(r)

    unique_domains = list(domain_groups.keys())
    random.shuffle(unique_domains)

    # Chia danh sách domain theo train_ratio
    train_domain_count = int(len(unique_domains) * train_ratio)
    train_domains = set(unique_domains[:train_domain_count])
    test_domains = set(unique_domains[train_domain_count:])

    train_rows = []
    test_rows = []

    for dom in train_domains:
        train_rows.extend(domain_groups[dom])
    for dom in test_domains:
        test_rows.extend(domain_groups[dom])

    # Kiểm tra rò rỉ (Sanity Check)
    overlap = train_domains.intersection(test_domains)
    assert len(overlap) == 0, f"[LỖI] Phát hiện rò rỉ domain giữa train và test: {overlap}"

    train_file = os.path.join(output_dir, "homograph_train.csv")
    test_file = os.path.join(output_dir, "homograph_test.csv")

    with open(train_file, mode="w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=headers)
        writer.writeheader()
        writer.writerows(train_rows)

    with open(test_file, mode="w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=headers)
        writer.writeheader()
        writer.writerows(test_rows)

    print(f"[HOÀN THÀNH CHIA TẬP DỮ LIỆU]")
    print(f" - Tổng số domains: {len(unique_domains)} (Train: {len(train_domains)}, Test: {len(test_domains)})")
    print(f" - Số mẫu Train: {len(train_rows)} -> {train_file}")
    print(f" - Số mẫu Test: {len(test_rows)} -> {test_file}")
    print(f" - Trùng lặp Domain Train vs Test: 0 (ĐẠT CHUẨN KHÔNG RÒ RỈ)")

    return train_file, test_file

if __name__ == "__main__":
    print("[MÔ-ĐUN SPLIT HOMOGRAPH GROUP-BASED]")
