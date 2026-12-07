import json
import os
import re
from collections import defaultdict
from typing import Any, Dict, List, Optional, Set, Tuple

import cv2
import numpy as np
from PIL import Image, ImageDraw, ImageFont

from src.features.unicode_features import (
    ZERO_WIDTH_CHARS,
    compute_uts39_skeleton,
    extract_domain
)

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
TRIGRAM_MODEL_PATH = os.path.join(PROJECT_ROOT, "configs", "benign_trigram_model.json")
BRANDS_PATH = os.path.join(PROJECT_ROOT, "configs", "protected_brands.txt")

ASCII_DIGIT_TO_ALPHA = str.maketrans({
    "0": "o",
    "1": "l",
    "2": "z",
    "3": "e",
    "4": "a",
    "5": "s",
    "6": "g",
    "7": "t",
    "8": "b",
    "9": "g"
})

ASCII_MULTI_PAIRS: List[Tuple[str, str]] = [
    ("rn", "m"),
    ("vv", "w"),
    ("cl", "d"),
    ("ii", "u")
]


def fold_ascii_visual(text: str) -> str:
    out = text.lower().translate(ASCII_DIGIT_TO_ALPHA)
    for pat, rep in ASCII_MULTI_PAIRS:
        out = out.replace(pat, rep)
    return out


def _load_trigram_scorer() -> Tuple[float, Dict[str, float]]:
    if os.path.exists(TRIGRAM_MODEL_PATH):
        with open(TRIGRAM_MODEL_PATH, "r", encoding="utf-8") as f:
            obj = json.load(f)
            return float(obj.get("default_logp", -5.0)), obj.get("trigrams", {})
    return -5.0, {}


VISUAL_CONFUSION_GROUPS: List[Set[str]] = [
    {"b", "h", "d"},
    {"d", "q", "p"},
    {"i", "l", "j", "1"},
    {"o", "0", "q", "a"},
    {"c", "e"},
    {"u", "v"},
    {"m", "n"}
]

MULTI_TENANT_HOSTING_DOMAINS: Set[str] = {
    "github.io", "gitlab.io", "blogspot.com", "wordpress.com", "wixsite.com",
    "weebly.com", "netlify.app", "vercel.app", "pages.dev", "herokuapp.com",
    "firebaseapp.com", "web.app", "amazonaws.com", "azurewebsites.net"
}


def _are_visual_lookalikes(ch_a: str, ch_b: str) -> bool:
    a, b = ch_a.lower(), ch_b.lower()
    if a == b:
        return True
    return any(a in grp and b in grp for grp in VISUAL_CONFUSION_GROUPS)


def _load_protected_brands() -> Tuple[Dict[str, str], Dict[str, str], Set[str], Dict[str, List[Tuple[str, str]]], Dict[str, List[Tuple[str, str]]]]:
    """
    Nạp danh sách thương hiệu được bảo vệ và tạo bảng tra cứu O(1) theo cả
    tên miền chuẩn, khung xương thị giác ASCII và chỉ mục typosquatting Edit-1.
    """
    exact_brands: Dict[str, str] = {}
    folded_brands: Dict[str, str] = {}
    exact_domains: Set[str] = set()
    sub_index: Dict[str, List[Tuple[str, str]]] = defaultdict(list)
    del_index: Dict[str, List[Tuple[str, str]]] = defaultdict(list)
    if os.path.exists(BRANDS_PATH):
        with open(BRANDS_PATH, "r", encoding="utf-8") as f:
            for line in f:
                dom = line.strip().lower()
                if not dom or "." not in dom:
                    continue
                exact_domains.add(dom)
                sld = dom.split(".")[0]
                if len(sld) >= 4:
                    if sld not in exact_brands:
                        exact_brands[sld] = dom
                    folded_sld = fold_ascii_visual(sld)
                    if folded_sld not in folded_brands:
                        folded_brands[folded_sld] = dom
                if len(sld) >= 5:
                    for idx in range(len(sld)):
                        mask = sld[:idx] + "*" + sld[idx + 1:]
                        sub_index[mask].append((sld, dom))
                        del_key = sld[:idx] + sld[idx + 1:]
                        del_index[del_key].append((sld, dom))
    return exact_brands, folded_brands, exact_domains, dict(sub_index), dict(del_index)


DEFAULT_LOGP, TRIGRAM_LOGP = _load_trigram_scorer()
EXACT_BRANDS_SLD, FOLDED_BRANDS_SLD, PROTECTED_EXACT_DOMAINS, BRAND_SUB_INDEX, BRAND_DEL_INDEX = _load_protected_brands()


def _load_system_font(size: int = 22) -> ImageFont.ImageFont:
    font_candidates = [
        "C:/Windows/Fonts/arial.ttf",
        "C:/Windows/Fonts/segoeui.ttf",
        "C:/Windows/Fonts/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
    ]
    for fp in font_candidates:
        if os.path.exists(fp):
            try:
                return ImageFont.truetype(fp, size)
            except Exception:
                continue
    return ImageFont.load_default()


OPTICAL_FONT = _load_system_font(22)


def extract_sld_label(domain: str, lowercase: bool = True) -> str:
    clean = domain.strip().lower() if lowercase else domain.strip()
    if "@" in clean:
        clean = clean.split("@")[-1]
    parts = [p for p in clean.split(".") if p and p.lower() != "www"]
    if len(parts) >= 2:
        if len(parts[-1]) == 2 and parts[-2].lower() in ("com", "edu", "gov", "net", "org", "co") and len(parts) >= 3:
            return parts[-3]
        return parts[-2]
    return parts[0] if parts else clean


def score_trigram_naturalness(label: str) -> Tuple[float, float]:
    """
    Tính xác suất ngôn ngữ tự nhiên trung bình và giá trị nhỏ nhất theo mô hình
    Character Trigram (huấn luyện chỉ trên nhãn lành tính tập Train).
    """
    if not label or not TRIGRAM_LOGP:
        return DEFAULT_LOGP, DEFAULT_LOGP
    padded = "^" + label.lower() + "$"
    if len(padded) < 3:
        return DEFAULT_LOGP, DEFAULT_LOGP
    scores = []
    for i in range(len(padded) - 2):
        tg = padded[i:i + 3]
        scores.append(TRIGRAM_LOGP.get(tg, DEFAULT_LOGP))
    return float(np.mean(scores)), float(np.min(scores))


def extract_ascii_visual_features(url: str) -> Dict[str, float]:
    """
    Trích xuất bộ đặc trưng Tầng 2 (Chống ASCII Homoglyph không dùng rò rỉ nhãn):
      - Bắt chữ số thay chữ cái nằm xen kẽ bên trong từ (c0rkpr0tect, b1eedu4yuk).
      - Bắt chữ I hoa đứng giữa chữ thường (paypaI).
      - Đo độ tăng tính tự nhiên ngôn ngữ (Naturalness Gain) trước & sau khi gấp chữ số / cụm ghép rn->m, cl->d, vv->w.
    """
    if not isinstance(url, str) or not url.strip():
        return {
            "ascii_leet_sandwiched": 0.0,
            "ascii_leet_leading_digit": 0.0,
            "ascii_alpha_digit_transitions": 0.0,
            "ascii_upper_I_in_lower": 0.0,
            "ascii_multi_rn_count": 0.0,
            "ascii_multi_cl_count": 0.0,
            "ascii_multi_vv_count": 0.0,
            "ascii_awkward_cluster_count": 0.0,
            "ascii_raw_trigram_mean": DEFAULT_LOGP,
            "ascii_raw_trigram_min": DEFAULT_LOGP,
            "ascii_digit_fold_nat_gain": 0.0,
            "ascii_multi_fold_nat_gain": 0.0,
            "ascii_combined_fold_nat_gain": 0.0
        }

    raw_trimmed = url.strip()
    if "://" in raw_trimmed:
        raw_netloc = raw_trimmed.split("://", 1)[1].split("/")[0].split(":")[0]
    else:
        raw_netloc = raw_trimmed.split("/")[0].split(":")[0]

    domain = extract_domain(raw_trimmed)
    no_zw = "".join(c for c in domain if c not in ZERO_WIDTH_CHARS)
    uts_skel, _ = compute_uts39_skeleton(no_zw)

    sld = extract_sld_label(uts_skel)
    raw_sld_case = extract_sld_label(raw_netloc, lowercase=False)

    leet_sandwiched = len(re.findall(r"(?<=[a-z])[0-9]+(?=[a-z])", sld))
    leet_leading = int(bool(re.match(r"^[0134579][a-z]{2,}", sld)))

    transitions = 0
    for i in range(len(sld) - 1):
        c1, c2 = sld[i], sld[i + 1]
        if (c1.isalpha() and c2.isdigit()) or (c1.isdigit() and c2.isalpha()):
            transitions += 1

    upper_i_count = len(re.findall(r"(?<=[a-z])I|I(?=[a-z])", raw_sld_case))

    rn_cnt = sld.count("rn")
    cl_cnt = sld.count("cl")
    vv_cnt = sld.count("vv")

    awkward_matches = re.findall(
        r"(?:^rn[a-z]|rn[bcdfghjklmnpqrstvwxyz]|crn|rnx|rnm|[aeiou]cl[aeiou]|^cl[iu]|clir)",
        sld
    )
    awkward_cnt = len(awkward_matches)

    raw_mean, raw_min = score_trigram_naturalness(sld)

    digit_folded = sld.translate(ASCII_DIGIT_TO_ALPHA)
    if digit_folded != sld:
        df_mean, _ = score_trigram_naturalness(digit_folded)
        digit_gain = round(df_mean - raw_mean, 4)
    else:
        digit_gain = 0.0

    multi_folded = sld
    for pat, rep in ASCII_MULTI_PAIRS:
        multi_folded = multi_folded.replace(pat, rep)
    if multi_folded != sld:
        mf_mean, _ = score_trigram_naturalness(multi_folded)
        multi_gain = round(mf_mean - raw_mean, 4)
    else:
        multi_gain = 0.0

    combined_folded = fold_ascii_visual(sld)
    if combined_folded != sld:
        cf_mean, _ = score_trigram_naturalness(combined_folded)
        combined_gain = round(cf_mean - raw_mean, 4)
    else:
        combined_gain = 0.0

    return {
        "ascii_leet_sandwiched": float(leet_sandwiched),
        "ascii_leet_leading_digit": float(leet_leading),
        "ascii_alpha_digit_transitions": float(transitions),
        "ascii_upper_I_in_lower": float(upper_i_count),
        "ascii_multi_rn_count": float(rn_cnt),
        "ascii_multi_cl_count": float(cl_cnt),
        "ascii_multi_vv_count": float(vv_cnt),
        "ascii_awkward_cluster_count": float(awkward_cnt),
        "ascii_raw_trigram_mean": round(raw_mean, 4),
        "ascii_raw_trigram_min": round(raw_min, 4),
        "ascii_digit_fold_nat_gain": float(digit_gain),
        "ascii_multi_fold_nat_gain": float(multi_gain),
        "ascii_combined_fold_nat_gain": float(combined_gain)
    }


def render_text_to_cv_array(text: str, width: int = 220, height: int = 36) -> np.ndarray:
    """
    Tầng 3 (Thị giác máy tính): Vẽ chuỗi tên miền thành ảnh xám chuẩn hóa bằng Pillow
    và cắt khung chữ sạch để OpenCV đo độ tương đồng hình ảnh thực tế.
    """
    img = Image.new("L", (width * 2, height * 2), color=255)
    draw = ImageDraw.Draw(img)
    draw.text((8, 6), text, fill=0, font=OPTICAL_FONT)
    arr = np.array(img, dtype=np.uint8)

    ink_mask = arr < 245
    if not np.any(ink_mask):
        return np.zeros((height, width), dtype=np.float32)

    ys, xs = np.where(ink_mask)
    cropped = arr[ys.min():ys.max() + 1, xs.min():xs.max() + 1]
    resized = cv2.resize(cropped, (width, height), interpolation=cv2.INTER_AREA)
    inverted = 255.0 - resized.astype(np.float32)
    return inverted


def render_text_to_natural_cv_array(text: str, height: int = 36) -> np.ndarray:
    """
    Render chuỗi theo đúng tỷ lệ phông chữ tự nhiên (không bị bóp méo ngang khi khác độ dài)
    để so khớp cục bộ Multi-Patch OpenCV không bị lệch pha.
    """
    canvas_w = max(120, len(text) * 26 + 48)
    img = Image.new("L", (canvas_w, 64), color=255)
    draw = ImageDraw.Draw(img)
    draw.text((8, 8), text, fill=0, font=OPTICAL_FONT)
    arr = np.array(img, dtype=np.uint8)

    ink_mask = arr < 245
    if not np.any(ink_mask):
        return np.zeros((height, 40), dtype=np.float32)

    ys, xs = np.where(ink_mask)
    cropped = arr[ys.min():ys.max() + 1, xs.min():xs.max() + 1]
    new_w = max(16, int(round(cropped.shape[1] * (height / float(cropped.shape[0])))))
    resized = cv2.resize(cropped, (new_w, height), interpolation=cv2.INTER_AREA)
    return 255.0 - resized.astype(np.float32)


def _compute_multi_patch_similarity(text_a: str, text_b: str, height: int = 36) -> float:
    arr_a = render_text_to_natural_cv_array(text_a, height=height)
    arr_b = render_text_to_natural_cv_array(text_b, height=height)
    max_w = max(arr_a.shape[1], arr_b.shape[1]) + 24

    pad_a = np.zeros((height, max_w), dtype=np.float32)
    pad_b = np.zeros((height, max_w), dtype=np.float32)
    pad_a[:, 12:12 + arr_a.shape[1]] = arr_a
    pad_b[:, 12:12 + arr_b.shape[1]] = arr_b

    n_patches = max(3, min(6, min(len(text_a), len(text_b)) // 3))
    patch_w = max(18, min(arr_a.shape[1], arr_b.shape[1]) // n_patches)
    if patch_w > arr_a.shape[1]:
        patch_w = arr_a.shape[1]

    scores = []
    for k in range(n_patches):
        x0 = 12 + min(arr_a.shape[1] - patch_w, int(k * max(0, arr_a.shape[1] - patch_w) / max(1, n_patches - 1)))
        patch = pad_a[:, x0:x0 + patch_w]
        lo = max(0, x0 - 14)
        hi = min(max_w, x0 + patch_w + 14)
        search = pad_b[:, lo:hi]
        if search.shape[1] >= patch.shape[1]:
            res = cv2.matchTemplate(search, patch, cv2.TM_CCOEFF_NORMED)
            scores.append(max(0.0, float(res.max())))

    if not scores:
        return 0.0
    return float(np.mean(scores))


def compute_optical_pixel_similarity(text_a: str, text_b: str) -> float:
    """
    Đo độ tương đồng quang học cấp độ điểm ảnh (0.0 -> 1.0) giữa hai tên miền:
      - Cùng độ dài: kết hợp chuẩn hóa toàn cục Cosine/NCC và Multi-Patch cục bộ.
      - Khác độ dài (cl->d, rn->m, lặp ký tự): dùng OpenCV Multi-Patch trượt ngang giữ đúng tỷ lệ phông.
    """
    if not text_a or not text_b:
        return 0.0
    if text_a == text_b:
        return 1.0

    len_diff = abs(len(text_a) - len(text_b))
    max_len = max(len(text_a), len(text_b))
    if len_diff > 0 and len_diff <= max(3, int(0.30 * max_len)):
        patch_sim = _compute_multi_patch_similarity(text_a, text_b)
        return round(max(0.0, min(1.0, patch_sim)), 4)

    vec_a = render_text_to_cv_array(text_a).flatten()
    vec_b = render_text_to_cv_array(text_b).flatten()

    norm_a = np.linalg.norm(vec_a)
    norm_b = np.linalg.norm(vec_b)
    if norm_a == 0 or norm_b == 0:
        return 0.0

    cosine_sim = float(np.dot(vec_a, vec_b) / (norm_a * norm_b))

    img_a = vec_a.reshape(36, 220)
    img_b = vec_b.reshape(36, 220)
    res = cv2.matchTemplate(img_a, img_b, cv2.TM_CCOEFF_NORMED)
    ncc_sim = float(res[0, 0])

    global_sim = max(0.0, min(1.0, 0.5 * cosine_sim + 0.5 * ncc_sim))
    if len_diff == 0:
        patch_sim = _compute_multi_patch_similarity(text_a, text_b)
        blended = 0.5 * global_sim + 0.5 * patch_sim
    else:
        blended = global_sim
    return round(max(0.0, min(1.0, blended)), 4)


def _find_edit1_optical_brand(sld_uts: str, domain_raw: str) -> Tuple[Optional[str], float]:
    """
    Phát hiện giả mạo typosquatting sai khác 1 ký tự (thay thế githuh->github,
    lặp ký tự gooogle->google, hoặc lược bỏ microsft->microsoft) qua OpenCV.
    """
    if len(sld_uts) < 5 or sld_uts in EXACT_BRANDS_SLD:
        return None, 0.0

    tld_raw = domain_raw.split(".", 1)[1] if "." in domain_raw else ""
    best_brand: Optional[str] = None
    best_sim = 0.0
    seen_cands: Set[str] = set()

    for idx in range(len(sld_uts)):
        mask = sld_uts[:idx] + "*" + sld_uts[idx + 1:]
        for cand_sld, cand_dom in BRAND_SUB_INDEX.get(mask, []):
            if cand_dom in seen_cands or cand_sld == sld_uts:
                continue
            seen_cands.add(cand_dom)
            if len(cand_sld) != len(sld_uts):
                continue

            diff_positions = [i for i in range(len(sld_uts)) if sld_uts[i] != cand_sld[i]]
            if len(diff_positions) != 1:
                continue

            pos = diff_positions[0]
            lookalike = _are_visual_lookalikes(sld_uts[pos], cand_sld[pos])
            cand_tld = cand_dom.split(".", 1)[1] if "." in cand_dom else ""
            same_tld = bool(tld_raw and cand_tld and tld_raw == cand_tld)
            if not lookalike and not same_tld:
                continue

            sim = compute_optical_pixel_similarity(sld_uts, cand_sld)
            req_thresh = 0.80 if lookalike else 0.90
            if sim >= req_thresh and sim > best_sim:
                best_sim = sim
                best_brand = cand_dom

    if best_brand is None and len(sld_uts) >= 6:
        for idx in range(len(sld_uts)):
            cand_sld = sld_uts[:idx] + sld_uts[idx + 1:]
            if cand_sld in EXACT_BRANDS_SLD and len(cand_sld) >= 5:
                cand_dom = EXACT_BRANDS_SLD[cand_sld]
                cand_tld = cand_dom.split(".", 1)[1] if "." in cand_dom else ""
                if tld_raw and cand_tld and tld_raw == cand_tld:
                    sim = compute_optical_pixel_similarity(sld_uts, cand_sld)
                    if sim >= 0.70 and sim > best_sim:
                        best_sim = sim
                        best_brand = cand_dom

    if best_brand is None and len(sld_uts) >= 5:
        for cand_sld, cand_dom in BRAND_DEL_INDEX.get(sld_uts, []):
            if cand_dom in seen_cands or len(cand_sld) < 6:
                continue
            seen_cands.add(cand_dom)
            cand_tld = cand_dom.split(".", 1)[1] if "." in cand_dom else ""
            if tld_raw and cand_tld and tld_raw == cand_tld:
                sim = compute_optical_pixel_similarity(sld_uts, cand_sld)
                if sim >= 0.75 and sim > best_sim:
                    best_sim = sim
                    best_brand = cand_dom

    return best_brand, best_sim


def is_verified_protected_domain(url: str) -> Optional[str]:
    """
    Xác minh tên miền gốc có nằm chính xác trong danh sách thương hiệu bảo vệ
    (không chứa ký tự trộn Unicode, không giả mạo I->l, không @ hay IP) hay không.
    """
    if not isinstance(url, str) or not url.strip():
        return None
    raw_trimmed = url.strip()
    after_scheme = raw_trimmed.split("://", 1)[-1]
    raw_netloc = after_scheme.split("/")[0].split("?")[0].split("#")[0]
    if "@" in raw_netloc or ":" in raw_netloc:
        return None

    host_clean = "".join(c for c in raw_netloc if c not in ZERO_WIDTH_CHARS)
    if any(ord(c) > 127 for c in host_clean) or len(host_clean) != len(raw_netloc):
        return None
    if re.search(r"(?<=[a-z])I(?=[a-z]|$)", host_clean):
        return None

    host_lower = host_clean.lower()
    if "xn--" in host_lower:
        return None

    rest_path = after_scheme[len(raw_netloc):]
    if "@" in rest_path or "http://" in rest_path.lower() or "https://" in rest_path.lower():
        return None

    if host_lower in PROTECTED_EXACT_DOMAINS:
        return host_lower
    if host_lower.startswith("www.") and host_lower[4:] in PROTECTED_EXACT_DOMAINS:
        return host_lower[4:]

    for brand_dom in PROTECTED_EXACT_DOMAINS:
        if brand_dom in MULTI_TENANT_HOSTING_DOMAINS:
            continue
        if host_lower.endswith("." + brand_dom):
            sub_part = host_lower[: -(len(brand_dom) + 1)]
            if sub_part in ("login", "accounts", "account", "auth", "signin", "mail", "m", "en", "vi", "portal"):
                return brand_dom
    return None


def detect_protected_brand_spoof(url: str) -> Dict[str, Any]:
    """
    Tầng 2 + Tầng 3 thực chiến (dùng cho Extension & API):
    Kiểm tra URL có đang giả mạo thương hiệu trong danh sách bảo vệ hay không
    và đo độ tương đồng ảnh chụp OpenCV với thương hiệu thật.
    """
    domain_raw = extract_domain(url)
    no_zw = "".join(c for c in domain_raw if c not in ZERO_WIDTH_CHARS)
    decoded = no_zw
    if "xn--" in no_zw:
        try:
            import idna
            decoded = idna.decode(no_zw)
        except Exception:
            decoded = no_zw

    uts_skel, _ = compute_uts39_skeleton(decoded)
    raw_netloc_case = url.strip().split("://", 1)[-1].split("/")[0].split(":")[0]
    raw_sld_case = extract_sld_label(raw_netloc_case, lowercase=False)
    case_folded_i = re.sub(r"(?<=[a-z])I(?=[a-z]|$)", "l", raw_sld_case).lower()

    sld_raw = extract_sld_label(decoded)
    sld_uts = extract_sld_label(uts_skel)
    sld_ascii = fold_ascii_visual(sld_uts)

    matched_brand: Optional[str] = None
    spoof_channel: Optional[str] = None
    precomputed_sim: Optional[float] = None

    if sld_uts in EXACT_BRANDS_SLD and domain_raw != EXACT_BRANDS_SLD[sld_uts] and not domain_raw.endswith("." + EXACT_BRANDS_SLD[sld_uts]):
        if sld_raw != sld_uts or len(no_zw) != len(domain_raw):
            matched_brand = EXACT_BRANDS_SLD[sld_uts]
            spoof_channel = "Unicode UTS #39"

    if matched_brand is None and case_folded_i != sld_uts and case_folded_i in EXACT_BRANDS_SLD:
        matched_brand = EXACT_BRANDS_SLD[case_folded_i]
        spoof_channel = "ASCII Uppercase I->l Spoof"

    if matched_brand is None:
        if sld_ascii in EXACT_BRANDS_SLD and sld_uts != sld_ascii:
            matched_brand = EXACT_BRANDS_SLD[sld_ascii]
            spoof_channel = "ASCII Visual Folding"
        elif sld_ascii in FOLDED_BRANDS_SLD:
            cand = FOLDED_BRANDS_SLD[sld_ascii]
            if domain_raw != cand and not domain_raw.endswith("." + cand) and sld_uts != cand.split(".")[0]:
                matched_brand = cand
                spoof_channel = "ASCII Visual Folding"

    if matched_brand is None and sld_raw == sld_uts and len(no_zw) == len(domain_raw):
        edit1_brand, edit1_sim = _find_edit1_optical_brand(sld_uts, domain_raw)
        if edit1_brand is not None:
            matched_brand = edit1_brand
            spoof_channel = "OpenCV Optical Typosquat (Edit-1)"
            precomputed_sim = edit1_sim

    if matched_brand:
        vis_input = raw_sld_case if spoof_channel == "ASCII Uppercase I->l Spoof" else sld_raw
        pixel_sim = precomputed_sim if precomputed_sim is not None else compute_optical_pixel_similarity(vis_input, matched_brand.split(".")[0])
        return {
            "is_brand_spoof": True,
            "spoofed_brand": matched_brand,
            "spoof_channel": spoof_channel,
            "optical_pixel_similarity": pixel_sim,
            "ascii_folded_domain": f"{sld_ascii}.{domain_raw.split('.')[-1]}" if "." in domain_raw else sld_ascii
        }

    return {
        "is_brand_spoof": False,
        "spoofed_brand": None,
        "spoof_channel": None,
        "optical_pixel_similarity": 0.0,
        "ascii_folded_domain": f"{sld_ascii}.{domain_raw.split('.')[-1]}" if "." in domain_raw else sld_ascii
    }
