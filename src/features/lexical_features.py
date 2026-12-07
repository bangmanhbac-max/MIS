"""
Mô-đun trích xuất đặc trưng Từ vựng (Lexical) và Cấu trúc (Structural) cho URL.
Thuộc nhiệm vụ T05 - Đề tài NCKH Phishing URL Detection.
Tác giả: Minh

Bao gồm các nhóm đặc trưng:
1. Độ dài (URL, Domain, Path, Query).
2. Độ hỗn loạn thông tin (Shannon Entropy cho URL và Domain).
3. Thống kê tỷ lệ ký tự (Chữ số, ký tự đặc biệt, dấu chấm, gạch ngang, @).
4. Cấu trúc mạng & tên miền (Địa chỉ IP, Subdomain depth, Port).
5. Phân tích ngữ âm (Tỷ lệ nguyên âm/phụ âm, số phụ âm liên tiếp).
6. Từ khóa nhạy cảm thường gặp trong tấn công lừa đảo (Suspicious Keywords).
"""

import math
import re
from typing import Dict, Any, List, Optional
from urllib.parse import urlparse

# Danh sách từ khóa bảo mật/tài khoản thường bị kẻ lừa đảo lạm dụng trong URL
SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "verification", "account", "update",
    "banking", "secure", "security", "confirm", "confirmation",
    "password", "support", "service", "wallet", "recover", "authenticate",
    "portal", "billing", "invoice", "ebay", "paypal", "apple", "google",
    "netflix", "amazon", "microsoft"
]

VOWELS = set("aeiouAEIOU")
CONSONANTS = set("bcdfghjklmnpqrstvwxyzBCDFGHJKLMNPQRSTVWXYZ")
SPECIAL_CHARS = set("-_.?=&@!%+:~$/#")

IP_REGEX = re.compile(
    r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$"
)


def compute_shannon_entropy(text: str) -> float:
    """Tính toán độ hỗn loạn thông tin Shannon Entropy của chuỗi văn bản."""
    if not text:
        return 0.0
    length = len(text)
    freq: Dict[str, int] = {}
    for char in text:
        freq[char] = freq.get(char, 0) + 1

    entropy = 0.0
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def parse_url_components(url: str):
    """
    Chuẩn hóa và tách URL thành scheme, netloc, path, query.
    Hỗ trợ cả trường hợp URL không có scheme (ví dụ: 'paypal.com/login').
    """
    if not url:
        return "", "", "", ""
    
    clean_url = url.strip()
    # Nếu không có scheme, giả định http để urlparse tách đúng netloc
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", clean_url):
        parsed = urlparse("//" + clean_url)
    else:
        parsed = urlparse(clean_url)
        
    netloc = parsed.netloc.lower()
    # Cắt bỏ cổng port nếu có trong netloc để lấy domain thuần
    domain = netloc.split(":")[0] if ":" in netloc else netloc
    return parsed.scheme, domain, parsed.path, parsed.query


def compute_vowel_consonant_ratio(text: str) -> float:
    """Tính tỷ lệ nguyên âm / phụ âm trong chuỗi ký tự."""
    v_count = sum(1 for c in text if c in VOWELS)
    c_count = sum(1 for c in text if c in CONSONANTS)
    if c_count == 0:
        return round(float(v_count), 4)
    return round(v_count / c_count, 4)


def compute_max_consecutive_consonants(text: str) -> int:
    """Tính độ dài chuỗi phụ âm đứng liền nhau dài nhất."""
    max_consec = 0
    current_consec = 0
    for char in text:
        if char in CONSONANTS:
            current_consec += 1
            if current_consec > max_consec:
                max_consec = current_consec
        else:
            current_consec = 0
    return max_consec


def compute_subdomain_depth(domain: str) -> int:
    """
    Ước lượng độ sâu tên miền phụ (subdomain depth).
    Ví dụ: 'paypal.com' -> 1; 'login.verify.paypal.com' -> 3; 'a.b.c.d.com' -> 4.
    """
    if not domain:
        return 0
    parts = domain.split(".")
    # Số cấp = tổng số phần tử - 1 (bỏ TLD)
    return max(1, len(parts) - 1)


def is_ip_address(domain: str) -> bool:
    """Kiểm tra tên miền có phải là địa chỉ IPv4 không."""
    return bool(IP_REGEX.match(domain.strip()))


def extract_lexical_features(url: str) -> Dict[str, Any]:
    """
    Trích xuất toàn diện bộ đặc trưng Từ vựng & Cấu trúc cho một URL.
    Đầu ra là dictionary chứa các giá trị số và boolean sẵn sàng cho mô hình Machine Learning.
    """
    if not isinstance(url, str) or not url.strip():
        # Xử lý trường hợp URL rỗng hoặc không hợp lệ
        return {
            "url_length": 0,
            "domain_length": 0,
            "path_length": 0,
            "query_length": 0,
            "char_entropy": 0.0,
            "domain_entropy": 0.0,
            "digit_count": 0,
            "digit_fraction": 0.0,
            "special_char_count": 0,
            "special_char_fraction": 0.0,
            "dot_count": 0,
            "hyphen_count": 0,
            "slash_count": 0,
            "has_at_symbol": False,
            "has_double_slash_in_path": False,
            "subdomain_depth": 0,
            "is_ip_address": False,
            "has_port": False,
            "vowel_consonant_ratio": 0.0,
            "max_consec_consonants": 0,
            "suspicious_keyword_count": 0,
        }

    raw_url = url.strip()
    url_len = len(raw_url)
    scheme, domain, path, query = parse_url_components(raw_url)
    domain_len = len(domain)

    # 1. Độ dài
    path_len = len(path)
    query_len = len(query)

    # 2. Entropy
    char_entropy = compute_shannon_entropy(raw_url)
    domain_entropy = compute_shannon_entropy(domain)

    # 3. Thống kê ký tự
    digit_count = sum(1 for c in raw_url if c.isdigit())
    digit_fraction = round(digit_count / url_len, 4) if url_len > 0 else 0.0

    special_char_count = sum(1 for c in raw_url if c in SPECIAL_CHARS)
    special_char_fraction = round(special_char_count / url_len, 4) if url_len > 0 else 0.0

    dot_count = raw_url.count(".")
    hyphen_count = raw_url.count("-")
    slash_count = raw_url.count("/")
    has_at_symbol = "@" in raw_url
    has_double_slash_in_path = "//" in path

    # 4. Cấu trúc mạng & tên miền
    subdomain_depth = compute_subdomain_depth(domain)
    is_ip = is_ip_address(domain)
    netloc_part = raw_url.split("://", 1)[-1].split("/")[0].split("?")[0]
    has_port = bool(re.search(r":[0-9]+", netloc_part))

    # 5. Phân tích ngữ âm trên tên miền
    vowel_ratio = compute_vowel_consonant_ratio(domain)
    max_consec = compute_max_consecutive_consonants(domain)

    # 6. Từ khóa nhạy cảm
    url_lower = raw_url.lower()
    keyword_count = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in url_lower)

    return {
        "url_length": url_len,
        "domain_length": domain_len,
        "path_length": path_len,
        "query_length": query_len,
        "char_entropy": char_entropy,
        "domain_entropy": domain_entropy,
        "digit_count": digit_count,
        "digit_fraction": digit_fraction,
        "special_char_count": special_char_count,
        "special_char_fraction": special_char_fraction,
        "dot_count": dot_count,
        "hyphen_count": hyphen_count,
        "slash_count": slash_count,
        "has_at_symbol": has_at_symbol,
        "has_double_slash_in_path": has_double_slash_in_path,
        "subdomain_depth": subdomain_depth,
        "is_ip_address": is_ip,
        "has_port": has_port,
        "vowel_consonant_ratio": vowel_ratio,
        "max_consec_consonants": max_consec,
        "suspicious_keyword_count": keyword_count,
    }


def extract_combined_features(url: str) -> Dict[str, Any]:
    """
    Kết hợp toàn bộ đặc trưng Từ vựng (Lexical) và Unicode/Homoglyph UTS #39.
    Đây là vector đặc trưng hoàn chỉnh đưa vào huấn luyện mô hình Machine Learning.
    """
    # 1. Trích xuất đặc trưng từ vựng
    features = extract_lexical_features(url)

    # 2. Trích xuất đặc trưng Unicode (nếu có module unicode_features)
    try:
        from src.features.unicode_features import extract_unicode_features
        u_feats = extract_unicode_features(url)
        # Bổ sung toàn bộ các đặc trưng Unicode vào vector chung
        features.update(u_feats)
        # Thêm các alias trực quan tương thích
        features["has_punycode"] = bool(u_feats.get("unicode_has_punycode", 0))
        features["is_mixed_script"] = bool(u_feats.get("unicode_is_mixed_script", 0))
        features["has_invisible_chars"] = bool(u_feats.get("unicode_has_zero_width", 0))
        features["has_confusable"] = bool(u_feats.get("unicode_is_skeleton_transformed", 0))
        features["script_count"] = u_feats.get("unicode_num_distinct_scripts", 1)
    except ImportError:
        pass

    return features
