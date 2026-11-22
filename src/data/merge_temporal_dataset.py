"""
Script ghép dữ liệu Phishing và Benign thành bộ Benchmark theo thời gian (6-8 cửa sổ).
Thuộc Phương án B (T02, T03) - Đề tài NCKH Phishing URL Detection.
"""

import os
import csv
from datetime import datetime
from typing import List, Dict

def create_synthetic_temporal_benchmark(output_path: str = "data/processed/temporal_benchmark_8windows.csv"):
    """
    Minh họa cấu trúc chuẩn của một bộ dữ liệu ghép hoàn chỉnh gồm 8 cửa sổ thời gian.
    Mỗi dòng có: url, timestamp, label, source, window_id.
    """
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    
    headers = ["url", "timestamp", "label", "source", "window_id"]
    rows = []
    
    # Giả lập 8 cửa sổ thời gian từ tháng 1 đến tháng 8
    months = [f"2023-{m:02d}" for m in range(1, 9)]
    
    for w_idx, month in enumerate(months, 1):
        # 1. Thêm mẫu Phishing cho cửa sổ
        for i in range(1, 21):
            rows.append({
                "url": f"http://secure-login-update-{month}-{i}.com/verify",
                "timestamp": f"{month}-15 10:{i:02d}:00",
                "label": 1,
                "source": "phishtank",
                "window_id": w_idx
            })
        # 2. Thêm mẫu Benign cho cửa sổ (Tranco snapshot)
        for i in range(1, 41):
            rows.append({
                "url": f"https://legitimate-service-{month}-{i}.org/home",
                "timestamp": f"{month}-15 10:{i:02d}:00",
                "label": 0,
                "source": "tranco",
                "window_id": w_idx
            })
            
    with open(output_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=headers)
        writer.writeheader()
        writer.writerows(rows)
        
    print(f"[HOÀN THÀNH] Đã tạo file mẫu benchmark 8 cửa sổ tại: {output_path}")
    print(f"Tổng số mẫu: {len(rows)} mẫu chia đều qua 8 cửa sổ thời gian.")

if __name__ == "__main__":
    create_synthetic_temporal_benchmark()
