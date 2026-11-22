"""
Script tải dữ liệu thật (100% real-world data) từ các nguồn mở uy tín:
1. URLhaus (abuse.ch): Dữ liệu URL mã độc kèm timestamp chính xác.
2. PhishTank: Dữ liệu phishing có thời gian nộp và xác thực (submission_time).
3. Tranco List: Danh sách tên miền sạch xếp hạng nghiên cứu.
"""

import os
import sys
import requests
import zipfile
import io

RAW_DIR = "data/raw"
os.makedirs(RAW_DIR, exist_ok=True)

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) NCKH-Phishing-Research/1.0"
}

def download_urlhaus():
    url = "https://urlhaus.abuse.ch/downloads/csv_recent/"
    dest = os.path.join(RAW_DIR, "urlhaus_recent.csv")
    print(f"[1/3] Đang tải dữ liệu thực từ URLhaus: {url} ...")
    try:
        r = requests.get(url, headers=HEADERS, timeout=60)
        if r.status_code == 200:
            with open(dest, "wb") as f:
                f.write(r.content)
            print(f" -> Thành công! Đã lưu: {dest} ({len(r.content):,} bytes)")
            return dest
        else:
            print(f" -> Thất bại! Mã phản hồi HTTP: {r.status_code}")
    except Exception as e:
        print(f" -> Lỗi tải URLhaus: {e}")
    return None

def download_phishtank():
    url = "http://data.phishtank.com/data/online-valid.csv"
    dest = os.path.join(RAW_DIR, "phishtank_online.csv")
    print(f"[2/3] Đang tải dữ liệu thực từ PhishTank: {url} ...")
    try:
        r = requests.get(url, headers=HEADERS, timeout=60)
        if r.status_code == 200:
            with open(dest, "wb") as f:
                f.write(r.content)
            print(f" -> Thành công! Đã lưu: {dest} ({len(r.content):,} bytes)")
            return dest
        else:
            print(f" -> PhishTank yêu cầu User-Agent/API key hoặc rate-limited (HTTP {r.status_code}).")
    except Exception as e:
        print(f" -> Lỗi tải PhishTank: {e}")
    return None

def download_tranco():
    # Tải danh sách Tranco Top 100K gần nhất
    url = "https://tranco-list.eu/top-1m.csv.zip"
    dest = os.path.join(RAW_DIR, "tranco_domains.csv")
    print(f"[3/3] Đang tải danh sách tên miền sạch từ Tranco: {url} ...")
    try:
        r = requests.get(url, headers=HEADERS, timeout=60)
        if r.status_code == 200:
            z = zipfile.ZipFile(io.BytesIO(r.content))
            filename = z.namelist()[0]
            with z.open(filename) as source, open(dest, "wb") as target:
                target.write(source.read())
            print(f" -> Thành công! Đã lưu: {dest} (File giải nén: {filename})")
            return dest
        else:
            print(f" -> Thất bại tải Tranco! HTTP: {r.status_code}")
    except Exception as e:
        print(f" -> Lỗi tải Tranco: {e}")
    return None

if __name__ == "__main__":
    print("=" * 60)
    print("BẮT ĐẦU TẢI DỮ LIỆU THỰC TẾ (100% REAL DATA)")
    print("=" * 60)
    f1 = download_urlhaus()
    f2 = download_phishtank()
    f3 = download_tranco()
    print("=" * 60)
    print("HOÀN TẤT BƯỚC TẢI DỮ LIỆU THÔ.")
