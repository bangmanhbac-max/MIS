from typing import Dict, Any, List, Tuple
import numpy as np
import pandas as pd

from src.features.lexical_features import (
    extract_lexical_features,
    parse_url_components,
    compute_shannon_entropy,
    SUSPICIOUS_KEYWORDS
)
from src.features.unicode_features import (
    extract_unicode_features,
    extract_domain,
    compute_uts39_skeleton,
    compute_multi_char_homoglyphs,
    ZERO_WIDTH_CHARS
)
from src.features.visual_ascii import extract_ascii_visual_features


def clean_invisible_chars(text: str) -> str:
    return "".join(c for c in text if c not in ZERO_WIDTH_CHARS)


def extract_dual_view_features(url: str) -> Dict[str, Any]:
    """
    Trích xuất biểu diễn kép Hai Góc Nhìn (Raw Surface View vs UTS #39 Skeleton View)
    kèm Vector Độ Lệch Delta-Discrepancy và Cờ An ninh Khung xương S(u).
    """
    if not isinstance(url, str) or not url.strip():
        url = ""

    raw_lex = extract_lexical_features(url)
    raw_uni = extract_unicode_features(url)

    domain_raw = extract_domain(url)
    _, _, path_raw, query_raw = parse_url_components(url)

    no_zw_domain = clean_invisible_chars(domain_raw)
    skeleton_domain, _ = compute_uts39_skeleton(no_zw_domain)
    multi_count, canonical_domain = compute_multi_char_homoglyphs(skeleton_domain)

    no_zw_url = clean_invisible_chars(url)
    skeleton_url, _ = compute_uts39_skeleton(no_zw_url)

    skel_domain_entropy = compute_shannon_entropy(canonical_domain)
    skel_url_entropy = compute_shannon_entropy(skeleton_url)

    skel_lower = skeleton_url.lower()
    skel_keyword_count = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in skel_lower)

    raw_lower = url.lower()
    raw_keyword_count = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in raw_lower)

    delta_entropy_domain = round(abs(raw_lex["domain_entropy"] - skel_domain_entropy), 4)
    delta_entropy_url = round(abs(raw_lex["char_entropy"] - skel_url_entropy), 4)
    delta_keywords = max(0, skel_keyword_count - raw_keyword_count)
    delta_length = max(0, len(url.strip()) - len(skeleton_url.strip()))

    optical_discrepancy = round(1.0 - raw_uni.get("unicode_skeleton_similarity", 1.0), 4)

    unicode_anomaly_flag = int(
        raw_uni.get("unicode_has_punycode", 0) == 1
        or raw_uni.get("unicode_is_mixed_script", 0) == 1
        or raw_uni.get("unicode_has_zero_width", 0) == 1
        or raw_uni.get("unicode_confusable_replacements", 0) > 0
    )

    combined: Dict[str, Any] = {}
    for k, v in raw_lex.items():
        combined[f"raw_{k}"] = float(v)
    for k, v in raw_uni.items():
        combined[f"raw_{k}"] = float(v)

    combined["skel_domain_entropy"] = float(skel_domain_entropy)
    combined["skel_url_entropy"] = float(skel_url_entropy)
    combined["skel_suspicious_keyword_count"] = float(skel_keyword_count)
    combined["skel_domain_length"] = float(len(canonical_domain))

    combined["delta_entropy_domain"] = float(delta_entropy_domain)
    combined["delta_entropy_url"] = float(delta_entropy_url)
    combined["delta_keywords_uncovered"] = float(delta_keywords)
    combined["delta_invisible_length_diff"] = float(delta_length)
    combined["delta_optical_discrepancy"] = float(optical_discrepancy)
    combined["delta_multi_char_count"] = float(multi_count)
    combined["unicode_anomaly_gate"] = float(unicode_anomaly_flag)

    ascii_vis = extract_ascii_visual_features(url)
    for k, v in ascii_vis.items():
        combined[k] = float(v)

    return combined


def extract_feature_matrix(
    urls: List[str],
    feature_mode: str = "dual_view"
) -> Tuple[pd.DataFrame, np.ndarray]:
    """
    Chuyển đổi danh sách URL thành ma trận đặc trưng DataFrame và mảng Cờ An ninh S(u).
    feature_mode: 'lexical_only', 'raw_combined', hoặc 'dual_view' (mặc định của UniGuard-ACL).
    """
    records = [extract_dual_view_features(u) for u in urls]
    df_all = pd.DataFrame(records)
    gate_flags = df_all["unicode_anomaly_gate"].values.astype(int)

    if feature_mode == "lexical_only":
        lex_cols = [c for c in df_all.columns if c.startswith("raw_") and "unicode" not in c]
        return df_all[lex_cols], gate_flags
    elif feature_mode == "raw_combined":
        raw_cols = [c for c in df_all.columns if c.startswith("raw_")]
        return df_all[raw_cols], gate_flags
    else:
        return df_all, gate_flags
