"""
Unit test kiểm thử 20 URL mẫu cho module unicode_features.
Thuộc nhiệm vụ T14 - Đề tài NCKH Phishing URL Detection.
Tác giả: Minh
Check chéo: Tâm, Trang
Tiêu chí qua: Khớp chính xác 20 URL mẫu hoặc ghi nhận ngoại lệ rõ ràng.
"""

import sys
import os

# Thêm đường dẫn src vào sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from src.features.unicode_features import extract_unicode_features, compute_uts39_skeleton

# Danh sách 20 URL benchmark theo giao thức kiểm thử UTS #39
BENCHMARK_20_URLS = [
    # --- 10 URL LÀNH TÍNH (BENIGN - THUẦN LATIN) ---
    {
        "url": "https://www.google.com/search?q=nckh",
        "expected_punycode": 0,
        "expected_mixed_script": 0,
        "expected_confusables": 0,
        "desc": "Google lành tính"
    },
    {
        "url": "https://apple.com/iphone",
        "expected_punycode": 0,
        "expected_mixed_script": 0,
        "expected_confusables": 0,
        "desc": "Apple lành tính"
    },
    {
        "url": "https://paypal.com/signin",
        "expected_punycode": 0,
        "expected_mixed_script": 0,
        "expected_confusables": 0,
        "desc": "PayPal lành tính"
    },
    {
        "url": "https://microsoft.com/en-us",
        "expected_punycode": 0,
        "expected_mixed_script": 0,
        "expected_confusables": 0,
        "desc": "Microsoft lành tính"
    },
    {
        "url": "https://amazon.com/dp/B08N5WRWNW",
        "expected_punycode": 0,
        "expected_mixed_script": 0,
        "expected_confusables": 0,
        "desc": "Amazon lành tính"
    },
    {
        "url": "https://github.com/login",
        "expected_punycode": 0,
        "expected_mixed_script": 0,
        "expected_confusables": 0,
        "desc": "GitHub lành tính"
    },
    {
        "url": "https://facebook.com/recover/initiate",
        "expected_punycode": 0,
        "expected_mixed_script": 0,
        "expected_confusables": 0,
        "desc": "Facebook lành tính"
    },
    {
        "url": "https://wikipedia.org/wiki/Phishing",
        "expected_punycode": 0,
        "expected_mixed_script": 0,
        "expected_confusables": 0,
        "desc": "Wikipedia lành tính"
    },
    {
        "url": "https://vnexpress.net/thoi-su",
        "expected_punycode": 0,
        "expected_mixed_script": 0,
        "expected_confusables": 0,
        "desc": "VnExpress lành tính"
    },
    {
        "url": "https://dantri.com.vn/giao-duc",
        "expected_punycode": 0,
        "expected_mixed_script": 0,
        "expected_confusables": 0,
        "desc": "DanTri lành tính"
    },

    # --- 10 URL TẤN CÔNG HOMOGRAPH (CYRILLIC, GREEK, PUNYCODE, UTS #39) ---
    {
        "url": "https://www.g\u043e\u043egle.com", # Cyrillic 'о' (U+043E) thay cho 'o'
        "expected_punycode": 0,
        "expected_mixed_script": 1,
        "expected_confusables": 2,
        "desc": "Homograph Google (2 ký tự Cyrillic o)"
    },
    {
        "url": "https://payp\u0430l.com/signin", # Cyrillic 'а' (U+0430) thay cho 'a'
        "expected_punycode": 0,
        "expected_mixed_script": 1,
        "expected_confusables": 1,
        "desc": "Homograph PayPal (Cyrillic a)"
    },
    {
        "url": "https://\u0430pple.com/store", # Cyrillic 'а' (U+0430) đầu tên miền
        "expected_punycode": 0,
        "expected_mixed_script": 1,
        "expected_confusables": 1,
        "desc": "Homograph Apple (Cyrillic a)"
    },
    {
        "url": "https://xn--pple-43d.com/store", # Punycode của аpple.com
        "expected_punycode": 1,
        "expected_mixed_script": 1,
        "expected_confusables": 1,
        "desc": "Punycode xn--pple-43d.com"
    },
    {
        "url": "https://m\u0456crosoft.com/update", # Cyrillic 'і' (U+0456) thay cho 'i'
        "expected_punycode": 0,
        "expected_mixed_script": 1,
        "expected_confusables": 1,
        "desc": "Homograph Microsoft (Cyrillic i)"
    },
    {
        "url": "https://xn--micrsoft-qbh.com/security", # Punycode của micrоsoft.com (Cyrillic о U+043E)
        "expected_punycode": 1,
        "expected_mixed_script": 1,
        "expected_confusables": 1,
        "desc": "Punycode micrоsoft.com (Cyrillic o)"
    },
    {
        "url": "https://f\u0430cebook.com/login", # Cyrillic 'а' (U+0430)
        "expected_punycode": 0,
        "expected_mixed_script": 1,
        "expected_confusables": 1,
        "desc": "Homograph Facebook (Cyrillic a)"
    },
    {
        "url": "https://twitt\u0435r.com/auth", # Cyrillic 'е' (U+0435) thay cho 'e'
        "expected_punycode": 0,
        "expected_mixed_script": 1,
        "expected_confusables": 1,
        "desc": "Homograph Twitter (Cyrillic e)"
    },
    {
        "url": "https://amaz\u03bfn.com/orders", # Greek 'ο' (U+03BF) thay cho 'o'
        "expected_punycode": 0,
        "expected_mixed_script": 1,
        "expected_confusables": 1,
        "desc": "Homograph Amazon (Greek omicron)"
    },
    {
        "url": "https://eb\u0430y.com/deals", # Cyrillic 'а' (U+0430)
        "expected_punycode": 0,
        "expected_mixed_script": 1,
        "expected_confusables": 1,
        "desc": "Homograph eBay (Cyrillic a)"
    }
]


def run_benchmark_tests():
    print("=" * 70)
    print("KIỂM THỬ ĐẶC TRƯNG UNICODE TRÊN 20 URL MẪU (NHIỆM VỤ T14)")
    print("=" * 70)
    
    passed_count = 0
    total_count = len(BENCHMARK_20_URLS)
    
    for idx, test_case in enumerate(BENCHMARK_20_URLS, 1):
        url = test_case["url"]
        feats = extract_unicode_features(url)
        
        ok_punycode = (feats['unicode_has_punycode'] == test_case["expected_punycode"])
        ok_mixed = (feats['unicode_is_mixed_script'] == test_case["expected_mixed_script"])
        ok_confusable = (feats['unicode_confusable_replacements'] == test_case["expected_confusables"])
        
        test_passed = ok_punycode and ok_mixed and ok_confusable
        status = "PASSED [V]" if test_passed else "FAILED [X]"
        if test_passed:
            passed_count += 1
            
        print(f"[{idx:02d}/{total_count}] {status} - {test_case['desc']}")
        print(f"     URL: {url}")
        print(f"     Kết quả: Punycode={feats['unicode_has_punycode']}, Mixed={feats['unicode_is_mixed_script']}, Confusables={feats['unicode_confusable_replacements']}")
        if not test_passed:
            print(f"     Kỳ vọng: Punycode={test_case['expected_punycode']}, Mixed={test_case['expected_mixed_script']}, Confusables={test_case['expected_confusables']}")
        print("-" * 70)
        
    print(f"\nTỔNG KẾT: {passed_count}/{total_count} URL ĐẠT CHUẨN.")
    if passed_count == total_count:
        print("KẾT LUẬN: BỘ TEST ĐẠT YÊU CẦU NGHIỆM THU T14.")
        return 0
    else:
        print("KẾT LUẬN: CẦN HIỆU CHỈNH LẠI HÀM TRÍCH XUẤT.")
        return 1


if __name__ == "__main__":
    exit_code = run_benchmark_tests()
    sys.exit(exit_code)
