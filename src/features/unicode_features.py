"""
Mô-đun trích xuất đặc trưng Unicode và Homograph URL.
Thuộc nhiệm vụ T14 - Đề tài NCKH Phishing URL Detection.
Tác giả chịu trách nhiệm: Minh
Check chéo: Tâm, Trang
Nghiệm thu: Phương

Mô-đun bao gồm:
1. Phát hiện và xử lý Punycode (xn--)
2. Phát hiện trộn bảng chữ cái (Mixed-script detection)
3. Ánh xạ xương ký tự gây nhầm lẫn theo chuẩn Unicode UTS #39 Confusables (Skeleton mapping)
4. Phát hiện ký tự ẩn/zero-width và bidi control
"""

import re
import unicodedata
from urllib.parse import urlparse
from typing import Dict, Any, List, Set, Tuple

try:
    import idna
except ImportError:
    idna = None

# Bảng ánh xạ rút gọn các ký tự thường dùng để tấn công Homograph theo Unicode UTS #39
# Ánh xạ từ các ký tự phi Latin (Cyrillic, Greek, IPA, v.v.) về ký tự Latin cơ bản (Skeleton)
UTS39_CONFUSABLE_MAP: Dict[str, str] = {
    # Cyrillic small letters
    '\u0430': 'a',  # Cyrillic Small Letter A
    '\u0431': 'b',  # Cyrillic Small Letter Be -> b
    '\u0432': 'b',  # Cyrillic Ve -> b/v
    '\u0441': 'c',  # Cyrillic Small Letter Es -> c
    '\u0434': 'd',  # Cyrillic Small Letter De -> d
    '\u0435': 'e',  # Cyrillic Small Letter Ie -> e
    '\u0451': 'e',  # Cyrillic Small Letter Io -> e
    '\u0456': 'i',  # Cyrillic Small Letter Byelorussian-Ukrainian I -> i
    '\u0458': 'j',  # Cyrillic Small Letter Je -> j
    '\u0455': 's',  # Cyrillic Small Letter Dze -> s
    '\u04bb': 'h',  # Cyrillic Small Letter Shha -> h
    '\u045d': 'i',  # Cyrillic Small Letter I with Grave -> i
    '\u043a': 'k',  # Cyrillic Small Letter Ka -> k
    '\u043c': 'm',  # Cyrillic Small Letter Em -> m
    '\u043e': 'o',  # Cyrillic Small Letter O -> o
    '\u0440': 'p',  # Cyrillic Small Letter Er -> p
    '\u0442': 't',  # Cyrillic Small Letter Te -> t
    '\u0443': 'y',  # Cyrillic Small Letter U -> y
    '\u0445': 'x',  # Cyrillic Small Letter Ha -> x
    '\u0501': 'd',  # Cyrillic Small Letter Komi De -> d
    '\u051b': 'q',  # Cyrillic Small Letter Qa -> q
    # Cyrillic capital letters
    '\u0410': 'A',  # Cyrillic Capital Letter A
    '\u0412': 'B',  # Cyrillic Capital Letter Ve -> B
    '\u0421': 'C',  # Cyrillic Capital Letter Es -> C
    '\u0415': 'E',  # Cyrillic Capital Letter Ie -> E
    '\u041d': 'H',  # Cyrillic Capital Letter En -> H
    '\u0406': 'I',  # Cyrillic Capital Letter Byelorussian-Ukrainian I -> I
    '\u0408': 'J',  # Cyrillic Capital Letter Je -> J
    '\u041a': 'K',  # Cyrillic Capital Letter Ka -> K
    '\u041c': 'M',  # Cyrillic Capital Letter Em -> M
    '\u041e': 'O',  # Cyrillic Capital Letter O -> O
    '\u0420': 'P',  # Cyrillic Capital Letter Er -> P
    '\u0422': 'T',  # Cyrillic Capital Letter Te -> T
    '\u0425': 'X',  # Cyrillic Capital Letter Ha -> X
    '\u0423': 'Y',  # Cyrillic Capital Letter U -> Y
    # Greek letters
    '\u03b1': 'a',  # Greek Small Letter Alpha -> a
    '\u03b2': 'b',  # Greek Small Letter Beta -> b
    '\u03b5': 'e',  # Greek Small Letter Epsilon -> e
    '\u03b9': 'i',  # Greek Small Letter Iota -> i
    '\u03ba': 'k',  # Greek Small Letter Kappa -> k
    '\u03bd': 'v',  # Greek Small Letter Nu -> v
    '\u03bf': 'o',  # Greek Small Letter Omicron -> o
    '\u03c1': 'p',  # Greek Small Letter Rho -> p
    '\u03c4': 't',  # Greek Small Letter Tau -> t
    '\u03c5': 'u',  # Greek Small Letter Upsilon -> u
    '\u03c9': 'w',  # Greek Small Letter Omega -> w
    '\u03c7': 'x',  # Greek Small Letter Chi -> x
    # Fullwidth / Special ASCII lookalikes
    '\uff41': 'a', '\uff42': 'b', '\uff43': 'c', '\uff44': 'd', '\uff45': 'e',
    '\uff4f': 'o', '\uff50': 'p', '\uff51': 'q', '\uff53': 's', '\uff58': 'x',
}

# Ký tự zero-width và bidi override thường dùng để đánh lừa bộ hiển thị
ZERO_WIDTH_CHARS: Set[str] = {
    '\u200b',  # Zero Width Space
    '\u200c',  # Zero Width Non-Joiner
    '\u200d',  # Zero Width Joiner
    '\u200e',  # Left-to-Right Mark
    '\u200f',  # Right-to-Left Mark
    '\u202a',  # Left-to-Right Embedding
    '\u202b',  # Right-to-Left Embedding
    '\u202c',  # Pop Directional Formatting
    '\u202d',  # Left-to-Right Override
    '\u202e',  # Right-to-Left Override
    '\ufeff',  # Zero Width No-Break Space (BOM)
}


def extract_domain(url: str) -> str:
    """Trích xuất hostname / domain sạch từ chuỗi URL."""
    url = url.strip()
    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url
    try:
        parsed = urlparse(url)
        netloc = parsed.netloc.split(':')[0]
        return netloc.lower()
    except Exception:
        # Fallback bằng regex nếu urlparse lỗi
        match = re.search(r'^(?:https?://)?([^/:?#]+)', url)
        return match.group(1).lower() if match else url.lower()


def get_character_script(char: str) -> str:
    """Xác định script (hệ chữ) của một ký tự dựa trên tên Unicode."""
    if not char.isprintable() or char in ZERO_WIDTH_CHARS:
        return 'SPECIAL'
    if ord(char) < 128:
        return 'LATIN' if char.isalpha() else 'COMMON'
    
    try:
        name = unicodedata.name(char)
        if 'CYRILLIC' in name:
            return 'CYRILLIC'
        if 'GREEK' in name:
            return 'GREEK'
        if 'ARABIC' in name:
            return 'ARABIC'
        if 'HEBREW' in name:
            return 'HEBREW'
        if 'CJK' in name or 'KATAKANA' in name or 'HIRAGANA' in name or 'HANGUL' in name:
            return 'ASIAN'
        if 'LATIN' in name:
            return 'LATIN'
        return 'OTHER'
    except ValueError:
        return 'UNKNOWN'


def compute_uts39_skeleton(text: str) -> Tuple[str, int]:
    """
    Chuyển đổi chuỗi sang skeleton UTS #39 confusables.
    Trả về (chuỗi_skeleton, số_lượng_ký_tự_thay_thế).
    """
    skeleton_chars = []
    replacement_count = 0
    for char in text:
        if char in UTS39_CONFUSABLE_MAP:
            skeleton_chars.append(UTS39_CONFUSABLE_MAP[char])
            replacement_count += 1
        else:
            skeleton_chars.append(char)
    return ''.join(skeleton_chars), replacement_count


def extract_unicode_features(url: str) -> Dict[str, Any]:
    """
    Trích xuất toàn bộ các đặc trưng Unicode cho một URL.
    Đầu vào: chuỗi URL.
    Đầu ra: dictionary chứa các vector đặc trưng số (numerical features).
    """
    domain = extract_domain(url)
    url_lower = url.lower()

    # 1. Đặc trưng Punycode
    has_punycode = 1 if 'xn--' in domain or 'xn--' in url_lower else 0
    punycode_parts_count = domain.count('xn--')

    # Giải mã IDNA nếu có punycode
    decoded_domain = domain
    if has_punycode and idna:
        try:
            decoded_domain = idna.decode(domain)
        except Exception:
            decoded_domain = domain

    # 2. Đặc trưng Ký tự phi ASCII
    non_ascii_chars_url = sum(1 for c in url if ord(c) > 127)
    non_ascii_chars_domain = sum(1 for c in decoded_domain if ord(c) > 127)
    non_ascii_ratio_url = non_ascii_chars_url / max(1, len(url))
    non_ascii_ratio_domain = non_ascii_chars_domain / max(1, len(decoded_domain))

    # 3. Ký tự ẩn / Zero-width / Bidi control
    zero_width_count = sum(1 for c in url if c in ZERO_WIDTH_CHARS)
    has_zero_width = 1 if zero_width_count > 0 else 0

    # 4. Phân tích Script & Mixed-script
    target_text = decoded_domain if decoded_domain != domain else domain
    scripts: Set[str] = set()
    for char in target_text:
        if char.isalpha():
            script = get_character_script(char)
            if script not in ('COMMON', 'SPECIAL'):
                scripts.add(script)

    num_distinct_scripts = len(scripts)
    is_mixed_script = 1 if num_distinct_scripts > 1 else 0
    has_cyrillic = 1 if 'CYRILLIC' in scripts else 0
    has_greek = 1 if 'GREEK' in scripts else 0

    # 5. Phân tích Skeleton UTS #39 Confusables
    skeleton_text, confusable_replacements = compute_uts39_skeleton(target_text)
    is_skeleton_transformed = 1 if confusable_replacements > 0 else 0
    confusable_ratio_domain = confusable_replacements / max(1, len(target_text))

    return {
        'unicode_has_punycode': has_punycode,
        'unicode_punycode_count': punycode_parts_count,
        'unicode_non_ascii_count_url': non_ascii_chars_url,
        'unicode_non_ascii_ratio_url': round(non_ascii_ratio_url, 4),
        'unicode_non_ascii_count_domain': non_ascii_chars_domain,
        'unicode_non_ascii_ratio_domain': round(non_ascii_ratio_domain, 4),
        'unicode_has_zero_width': has_zero_width,
        'unicode_zero_width_count': zero_width_count,
        'unicode_num_distinct_scripts': num_distinct_scripts,
        'unicode_is_mixed_script': is_mixed_script,
        'unicode_has_cyrillic': has_cyrillic,
        'unicode_has_greek': has_greek,
        'unicode_confusable_replacements': confusable_replacements,
        'unicode_is_skeleton_transformed': is_skeleton_transformed,
        'unicode_confusable_ratio': round(confusable_ratio_domain, 4),
    }


def get_feature_names() -> List[str]:
    """Danh sách tên các đặc trưng Unicode."""
    sample = extract_unicode_features("http://example.com")
    return list(sample.keys())


if __name__ == "__main__":
    # Test thử trực tiếp
    test_urls = [
        "https://www.google.com",
        "https://www.gооgle.com",  # Cyrillic 'о' U+043E
        "https://xn--pple-43d.com", # Punycode cho аpple.com (Cyrillic а)
        "https://paypаl.com/login", # Cyrillic 'а' U+0430
    ]
    for u in test_urls:
        feats = extract_unicode_features(u)
        print(f"URL: {u}")
        print(f" -> Punycode: {feats['unicode_has_punycode']}, Mixed-Script: {feats['unicode_is_mixed_script']}, Confusables: {feats['unicode_confusable_replacements']}")
