import sys
import os
import unicodedata

sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from src.features.unicode_features import (
    extract_unicode_features,
    compute_uts39_skeleton,
    extract_domain,
    compute_multi_char_homoglyphs,
    ZERO_WIDTH_CHARS
)


def soi_tung_bit_ky_tu(domain: str):
    print("\n" + "=" * 90)
    print("X-RAY SOI TAN GOC TUNG BYTE VA NHI PHAN (CAI MAY THAY MA MAT NGUOI KHONG THAY)")
    print("=" * 90)

    header = f"{'VT':<3} | {'Hien thi':<10} | {'Ma Unicode':<10} | {'He chu':<10} | {'Byte UTF-8':<12} | {'Chuoi Nhi Phan (Bits)':<20} | {'Ket luan'}"
    print(header)
    print("-" * 90)

    for idx, ch in enumerate(domain, 1):
        cp = ord(ch)
        cp_hex = f"U+{cp:04X}"

        try:
            name = unicodedata.name(ch)
        except ValueError:
            name = "UNKNOWN CONTROL"

        utf8_bytes = ch.encode('utf-8')
        hex_bytes = " ".join(f"{b:02X}" for b in utf8_bytes)
        bin_bits = " ".join(f"{b:08b}" for b in utf8_bytes)

        if ch in ZERO_WIDTH_CHARS or not ch.isprintable():
            disp = "[VO HINH]"
            script = "TANG HINH"
            status = "[!] NGUY HIEM: KY TU TANG HINH TRONG SUOT"
        elif 'CYRILLIC' in name:
            disp = ch
            script = "CYRILLIC"
            status = "[!] GIAN LAN: TRAP CHU NGA DANH LUA MAT NGUOI"
        elif 'GREEK' in name:
            disp = ch
            script = "GREEK"
            status = "[!] GIAN LAN: TRAP CHU HY LAP"
        elif 'ARMENIAN' in name:
            disp = ch
            script = "ARMENIAN"
            status = "[!] GIAN LAN: TRAP CHU ARMENIA"
        elif cp > 127:
            disp = ch
            script = "PHI LATIN"
            status = "[!] CANH BAO: MA PHI ASCII THAY THE"
        else:
            disp = ch
            script = "LATIN"
            status = "Binh thuong"

        line = f"{idx:<3} | {disp:<10} | {cp_hex:<10} | {script:<10} | {hex_bytes:<12} | {bin_bits:<20} | {status}"
        print(line)

    print("-" * 90)

    raw_utf8 = domain.encode('utf-8')
    raw_hex = " ".join(f"{b:02X}" for b in raw_utf8)
    raw_binary = " ".join(f"{b:08b}" for b in raw_utf8)

    print("\n[TOAN BO DONG DU LIEU MAY TINH NHAN DUOC DANG HEX]:")
    print(raw_hex)
    print("\n[TOAN BO DONG NHI PHAN 0 VA 1 MAY TINH XU LY DUOI PHAN CUNG]:")
    print(raw_binary)


def phan_tich_toan_dien_url(url: str):
    print("\n" + "=" * 90)
    print("PHAN TICH CHUYEN SAU URL: " + str(url))
    print("=" * 90)

    domain = extract_domain(url)
    skeleton, replacements = compute_uts39_skeleton(domain)
    multi_char_count, multi_transformed = compute_multi_char_homoglyphs(domain)
    feats = extract_unicode_features(url)

    print("1. Mat nguoi nhin thay: " + str(domain))
    print("2. May tinh lanh dao giai ma (Skeleton UTS 39): " + str(skeleton))
    print("3. Khoang cach sai lech Levenshtein: " + str(feats["unicode_skeleton_edit_distance"]))
    print("4. Do tuong dong quang hoc: " + str(feats["unicode_skeleton_similarity"]))

    if replacements > 0:
        print("   -> PHAT HIEN: " + str(replacements) + " ky tu co ma nhi phan gia mao chu Latinh!")
    if multi_char_count > 0:
        print("   -> PHAT HIEN: " + str(multi_char_count) + " cum ky tu ghep danh lua mat nguoi!")

    soi_tung_bit_ky_tu(domain)

    is_phishing = (
        feats["unicode_has_punycode"] == 1 or
        feats["unicode_is_mixed_script"] == 1 or
        feats["unicode_has_zero_width"] == 1 or
        replacements > 0 or
        multi_char_count > 0
    )

    print("\n" + "=" * 90)
    if is_phishing:
        print(">>> KET LUAN DUOI MAT MAY TINH: [ NGUY HIEM - HOMOGRAPH ATTACK ]")
        print("    Kẻ tấn công sử dụng các byte nhị phân khác biệt hoàn toàn nhằm lừa thị giác con người.")
    else:
        print(">>> KET LUAN DUOI MAT MAY TINH: [ AN TOAN - CHUAN LATIN THUAN ]")
    print("=" * 90 + "\n")


if __name__ == "__main__":
    if len(sys.argv) > 1:
        phan_tich_toan_dien_url(sys.argv[1])
    else:
        print("\n=== CHAY CHE DO SOI BIT NHI PHAN VA MA UNICODE CHO TUAN MINH ===")
        vi_du = [
            "https://www.google.com",
            "https://www.gооgle.com",
            "https://apple.com\u200B/secure"
        ]
        for u in vi_du:
            phan_tich_toan_dien_url(u)
