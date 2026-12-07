import os
import re
import math
import unicodedata
from urllib.parse import urlparse
from typing import Dict, Any, List, Set, Tuple

try:
    import idna
except ImportError:
    idna = None

BASE_UTS39_CONFUSABLE_MAP: Dict[str, str] = {
    '\u0430': 'a',
    '\u0431': 'b',
    '\u0432': 'v',
    '\u0433': 'r',
    '\u0434': 'd',
    '\u0435': 'e',
    '\u0436': 'zh',
    '\u0437': 'z',
    '\u0438': 'u',
    '\u0439': 'u',
    '\u043a': 'k',
    '\u043b': 'l',
    '\u043c': 'm',
    '\u043d': 'h',
    '\u043e': 'o',
    '\u043f': 'n',
    '\u0440': 'p',
    '\u0441': 'c',
    '\u0442': 't',
    '\u0443': 'y',
    '\u0444': 'f',
    '\u0445': 'x',
    '\u0446': 'ts',
    '\u0447': 'ch',
    '\u0448': 'sh',
    '\u0449': 'shch',
    '\u044a': '',
    '\u044b': 'y',
    '\u044c': '',
    '\u044d': 'e',
    '\u044e': 'yu',
    '\u044f': 'ya',
    '\u0451': 'e',
    '\u0454': 'e',
    '\u0456': 'i',
    '\u0457': 'i',
    '\u0458': 'j',
    '\u0459': 'l',
    '\u045a': 'n',
    '\u045b': 't',
    '\u045c': 'k',
    '\u045d': 'i',
    '\u045e': 'u',
    '\u045f': 'dz',
    '\u0455': 's',
    '\u04bb': 'h',
    '\u0501': 'd',
    '\u051b': 'q',
    '\u0410': 'A',
    '\u0411': 'B',
    '\u0412': 'B',
    '\u0413': 'T',
    '\u0414': 'D',
    '\u0415': 'E',
    '\u0416': 'ZH',
    '\u0417': '3',
    '\u0418': 'U',
    '\u041a': 'K',
    '\u041c': 'M',
    '\u041d': 'H',
    '\u041e': 'O',
    '\u0420': 'P',
    '\u0421': 'C',
    '\u0422': 'T',
    '\u0423': 'Y',
    '\u0425': 'X',
    '\u0401': 'E',
    '\u0404': 'E',
    '\u0406': 'I',
    '\u0407': 'I',
    '\u0408': 'J',
    '\u0405': 'S',
    '\u03b1': 'a',
    '\u03b2': 'b',
    '\u03b3': 'y',
    '\u03b4': 'd',
    '\u03b5': 'e',
    '\u03b6': 'z',
    '\u03b7': 'n',
    '\u03b8': 'o',
    '\u03b9': 'i',
    '\u03ba': 'k',
    '\u03bb': 'l',
    '\u03bc': 'u',
    '\u03bd': 'v',
    '\u03be': 'e',
    '\u03bf': 'o',
    '\u03c0': 'n',
    '\u03c1': 'p',
    '\u03c2': 's',
    '\u03c3': 's',
    '\u03c4': 't',
    '\u03c5': 'u',
    '\u03c6': 'o',
    '\u03c7': 'x',
    '\u03c8': 'w',
    '\u03c9': 'w',
    '\u0391': 'A',
    '\u0392': 'B',
    '\u0393': 'T',
    '\u0395': 'E',
    '\u0396': 'Z',
    '\u0397': 'H',
    '\u0399': 'I',
    '\u039a': 'K',
    '\u039c': 'M',
    '\u039d': 'N',
    '\u039f': 'O',
    '\u03a1': 'P',
    '\u03a4': 'T',
    '\u03a5': 'Y',
    '\u03a7': 'X',
    '\u0570': 'h',
    '\u0578': 'n',
    '\u0572': 'n',
    '\u0585': 'o',
    '\u0566': 'q',
    '\u0581': 'g',
    '\u057d': 'u',
    '\u0563': 'q',
    '\u0580': 'r',
    '\u056c': 'l',
    '\u0251': 'a',
    '\u0261': 'g',
    '\u0269': 'i',
    '\u0283': 's',
    '\u028b': 'v',
    '\u026f': 'm',
    '\u028e': 'y',
    '\u0131': 'i',
    '\u0142': 'l',
    '\u00f8': 'o',
    '\u00e6': 'ae',
    '\u0153': 'oe',
    '\u00df': 'ss',
    '\u00e0': 'a',
    '\u00e1': 'a',
    '\u00e2': 'a',
    '\u00e3': 'a',
    '\u00e4': 'a',
    '\u00e5': 'a',
    '\u00e7': 'c',
    '\u00e8': 'e',
    '\u00e9': 'e',
    '\u00ea': 'e',
    '\u00eb': 'e',
    '\u00ec': 'i',
    '\u00ed': 'i',
    '\u00ee': 'i',
    '\u00ef': 'i',
    '\u00f1': 'n',
    '\u00f2': 'o',
    '\u00f3': 'o',
    '\u00f4': 'o',
    '\u00f5': 'o',
    '\u00f6': 'o',
    '\u00f9': 'u',
    '\u00fa': 'u',
    '\u00fb': 'u',
    '\u00fc': 'u',
    '\u00fd': 'y',
    '\u00ff': 'y',
    '\uff41': 'a',
    '\uff42': 'b',
    '\uff43': 'c',
    '\uff44': 'd',
    '\uff45': 'e',
    '\uff46': 'f',
    '\uff47': 'g',
    '\uff48': 'h',
    '\uff49': 'i',
    '\uff4a': 'j',
    '\uff4b': 'k',
    '\uff4c': 'l',
    '\uff4d': 'm',
    '\uff4e': 'n',
    '\uff4f': 'o',
    '\uff50': 'p',
    '\uff51': 'q',
    '\uff52': 'r',
    '\uff53': 's',
    '\uff54': 't',
    '\uff55': 'u',
    '\uff56': 'v',
    '\uff57': 'w',
    '\uff58': 'x',
    '\uff59': 'y',
    '\uff5a': 'z',
    '\uff21': 'A',
    '\uff22': 'B',
    '\uff23': 'C',
    '\uff24': 'D',
    '\uff25': 'E',
    '\uff26': 'F',
    '\uff27': 'G',
    '\uff28': 'H',
    '\uff29': 'I',
    '\uff2a': 'J',
    '\uff2b': 'K',
    '\uff2c': 'L',
    '\uff2d': 'M',
    '\uff2e': 'N',
    '\uff2f': 'O',
    '\uff30': 'P',
    '\uff31': 'Q',
    '\uff32': 'R',
    '\uff33': 'S',
    '\uff34': 'T',
    '\uff35': 'U',
    '\uff36': 'V',
    '\uff37': 'W',
    '\uff38': 'X',
    '\uff39': 'Y',
    '\uff3a': 'Z'
}


def load_full_uts39_confusables() -> Dict[str, str]:
    """
    Nạp trọn bộ bảng chuẩn quốc tế confusables.txt (~6,700+ quy tắc của Unicode Consortium)
    kết hợp với bảng ánh xạ nền tảng, phủ kín toàn bộ hệ chữ trên thế giới.
    """
    merged: Dict[str, str] = {}
    project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    conf_path = os.path.join(project_root, "configs", "confusables.txt")

    if os.path.exists(conf_path):
        with open(conf_path, "r", encoding="utf-8-sig", errors="ignore") as f:
            for line in f:
                stripped = line.strip()
                if not stripped or stripped.startswith("#") or ";" not in stripped:
                    continue
                parts = stripped.split(";")
                if len(parts) < 2:
                    continue
                src_hex = parts[0].strip()
                tgt_hex = parts[1].strip()
                if " " in src_hex:
                    continue
                try:
                    src_cp = int(src_hex, 16)
                    if src_cp <= 127:
                        continue
                    src_char = chr(src_cp)
                    tgt_chars = "".join(chr(int(h, 16)) for h in tgt_hex.split() if h)
                    if src_char and tgt_chars:
                        merged[src_char] = tgt_chars
                except ValueError:
                    continue

    merged.update(BASE_UTS39_CONFUSABLE_MAP)
    return merged


UTS39_CONFUSABLE_MAP: Dict[str, str] = load_full_uts39_confusables()

ZERO_WIDTH_CHARS: Set[str] = {
    '\u00ad',
    '\u200b',
    '\u200c',
    '\u200d',
    '\u200e',
    '\u200f',
    '\u202a',
    '\u202b',
    '\u202c',
    '\u202d',
    '\u202e',
    '\u2060',
    '\ufeff',
    '\u2000',
    '\u2001',
    '\u2002',
    '\u2003',
    '\u2004',
    '\u2005',
    '\u2006',
    '\u2007',
    '\u2008',
    '\u2009',
    '\u200a'
}

MULTI_CHAR_LOOKALIKES: Dict[str, str] = {
    'rn': 'm',
    'vv': 'w',
    'l1': 'll',
    '1l': 'll'
}


def extract_domain(url: str) -> str:
    url_cleaned = url.strip()
    if not url_cleaned.startswith(('http://', 'https://')):
        url_cleaned = 'http://' + url_cleaned
    try:
        parsed = urlparse(url_cleaned)
        netloc = parsed.netloc.split(':')[0]
        return netloc.lower()
    except Exception:
        match = re.search(r'^(?:https?://)?([^/:?]+)', url_cleaned)
        return match.group(1).lower() if match else url_cleaned.lower()


def get_character_script(char: str) -> str:
    if not char.isprintable() or char in ZERO_WIDTH_CHARS:
        return 'SPECIAL'
    if ord(char) < 128:
        return 'LATIN' if char.isalpha() else 'COMMON'
    try:
        name = unicodedata.name(char)
        first_token = name.split()[0]
        if 'CYRILLIC' in name:
            return 'CYRILLIC'
        if 'GREEK' in name:
            return 'GREEK'
        if 'ARMENIAN' in name:
            return 'ARMENIAN'
        if 'ARABIC' in name:
            return 'ARABIC'
        if 'HEBREW' in name:
            return 'HEBREW'
        if 'GEORGIAN' in name:
            return 'GEORGIAN'
        if 'CJK' in name or 'KATAKANA' in name or 'HIRAGANA' in name or 'HANGUL' in name:
            return 'ASIAN'
        if 'LATIN' in name:
            return 'LATIN'
        if 'MATHEMATICAL' in name:
            return 'MATHEMATICAL'
        return first_token
    except ValueError:
        return 'UNKNOWN'


def compute_uts39_skeleton(text: str) -> Tuple[str, int]:
    """
    Chuyển đổi chuỗi sang skeleton chuẩn hóa toàn cầu (NFKC + Bảng 6,700+ quy tắc UTS #39).
    Trả về (chuỗi_skeleton, số_lượng_ký_tự_biến_đổi).
    """
    skeleton_chars = []
    replacement_count = 0
    for char in text:
        if char in UTS39_CONFUSABLE_MAP:
            mapped = UTS39_CONFUSABLE_MAP[char]
            skeleton_chars.append(mapped)
            replacement_count += 1
        elif ord(char) > 127:
            nfkc_char = unicodedata.normalize('NFKC', char)
            if nfkc_char != char:
                sub_mapped = ''.join(UTS39_CONFUSABLE_MAP.get(c, c) for c in nfkc_char)
                skeleton_chars.append(sub_mapped)
                replacement_count += 1
            else:
                skeleton_chars.append(char)
        else:
            skeleton_chars.append(char)
    return ''.join(skeleton_chars), replacement_count


def compute_multi_char_homoglyphs(text: str) -> Tuple[int, str]:
    transformed = text
    matches = 0
    for pattern, replacement in MULTI_CHAR_LOOKALIKES.items():
        if pattern in transformed:
            matches += transformed.count(pattern)
            transformed = transformed.replace(pattern, replacement)
    return matches, transformed


def calculate_levenshtein_distance(str1: str, str2: str) -> int:
    len1, len2 = len(str1), len(str2)
    matrix = [[0] * (len2 + 1) for _ in range(len1 + 1)]
    for i in range(len1 + 1):
        matrix[i][0] = i
    for j in range(len2 + 1):
        matrix[0][j] = j
    for i in range(1, len1 + 1):
        for j in range(1, len2 + 1):
            cost = 0 if str1[i - 1] == str2[j - 1] else 1
            matrix[i][j] = min(
                matrix[i - 1][j] + 1,
                matrix[i][j - 1] + 1,
                matrix[i - 1][j - 1] + cost
            )
    return matrix[len1][len2]


def compute_script_entropy(scripts_list: List[str]) -> float:
    if not scripts_list:
        return 0.0
    total = len(scripts_list)
    freq: Dict[str, int] = {}
    for s in scripts_list:
        freq[s] = freq.get(s, 0) + 1
    entropy = 0.0
    for count in freq.values():
        p = count / total
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def extract_unicode_features(url: str) -> Dict[str, Any]:
    if not isinstance(url, str) or not url.strip():
        return {
            'unicode_has_punycode': 0,
            'unicode_punycode_count': 0,
            'unicode_non_ascii_count_url': 0,
            'unicode_non_ascii_ratio_url': 0.0,
            'unicode_non_ascii_count_domain': 0,
            'unicode_non_ascii_ratio_domain': 0.0,
            'unicode_has_zero_width': 0,
            'unicode_zero_width_count': 0,
            'unicode_num_distinct_scripts': 0,
            'unicode_is_mixed_script': 0,
            'unicode_script_entropy': 0.0,
            'unicode_has_cyrillic': 0,
            'unicode_has_greek': 0,
            'unicode_has_armenian': 0,
            'unicode_has_asian': 0,
            'unicode_confusable_replacements': 0,
            'unicode_is_skeleton_transformed': 0,
            'unicode_confusable_ratio': 0.0,
            'unicode_multi_char_lookalikes_count': 0,
            'unicode_skeleton_edit_distance': 0,
            'unicode_skeleton_similarity': 1.0
        }

    domain = extract_domain(url)
    url_lower = url.lower()

    has_punycode = 1 if 'xn--' in domain or 'xn--' in url_lower else 0
    punycode_parts_count = domain.count('xn--')

    decoded_domain = domain
    if has_punycode and idna:
        try:
            decoded_domain = idna.decode(domain)
        except Exception:
            decoded_domain = domain

    non_ascii_chars_url = sum(1 for c in url if ord(c) > 127)
    non_ascii_chars_domain = sum(1 for c in decoded_domain if ord(c) > 127)
    non_ascii_ratio_url = non_ascii_chars_url / max(1, len(url))
    non_ascii_ratio_domain = non_ascii_chars_domain / max(1, len(decoded_domain))

    zero_width_count = sum(1 for c in url if c in ZERO_WIDTH_CHARS)
    has_zero_width = 1 if zero_width_count > 0 else 0

    target_text = decoded_domain if decoded_domain != domain else domain
    scripts_found: List[str] = []
    scripts_set: Set[str] = set()

    for char in target_text:
        if char.isalpha() or ord(char) > 127:
            script = get_character_script(char)
            if script not in ('COMMON', 'SPECIAL'):
                scripts_found.append(script)
                scripts_set.add(script)

    num_distinct_scripts = len(scripts_set)
    is_mixed_script = 1 if num_distinct_scripts > 1 else 0
    script_entropy = compute_script_entropy(scripts_found)

    has_cyrillic = 1 if 'CYRILLIC' in scripts_set else 0
    has_greek = 1 if 'GREEK' in scripts_set else 0
    has_armenian = 1 if 'ARMENIAN' in scripts_set else 0
    has_asian = 1 if 'ASIAN' in scripts_set else 0

    skeleton_text, confusable_replacements = compute_uts39_skeleton(target_text)
    is_skeleton_transformed = 1 if confusable_replacements > 0 else 0
    confusable_ratio_domain = confusable_replacements / max(1, len(target_text))

    multi_char_count, _ = compute_multi_char_homoglyphs(target_text)

    edit_distance = calculate_levenshtein_distance(target_text, skeleton_text)
    max_len = max(len(target_text), len(skeleton_text))
    similarity = 1.0 - (edit_distance / max_len) if max_len > 0 else 1.0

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
        'unicode_script_entropy': script_entropy,
        'unicode_has_cyrillic': has_cyrillic,
        'unicode_has_greek': has_greek,
        'unicode_has_armenian': has_armenian,
        'unicode_has_asian': has_asian,
        'unicode_confusable_replacements': confusable_replacements,
        'unicode_is_skeleton_transformed': is_skeleton_transformed,
        'unicode_confusable_ratio': round(confusable_ratio_domain, 4),
        'unicode_multi_char_lookalikes_count': multi_char_count,
        'unicode_skeleton_edit_distance': edit_distance,
        'unicode_skeleton_similarity': round(similarity, 4)
    }


def get_feature_names() -> List[str]:
    sample = extract_unicode_features("http://example.com")
    return list(sample.keys())
