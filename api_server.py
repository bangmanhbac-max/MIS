import json
import os
import sys
import time
import unicodedata
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List

import joblib
import pandas as pd

sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from src.features.dual_view import extract_dual_view_features
from src.features.unicode_features import (
    UTS39_CONFUSABLE_MAP,
    ZERO_WIDTH_CHARS,
    compute_multi_char_homoglyphs,
    compute_uts39_skeleton,
    extract_domain,
    get_character_script
)
from src.features.visual_ascii import (
    detect_protected_brand_spoof,
    is_verified_protected_domain
)

MODEL_PATH = os.path.join(os.path.dirname(__file__), "results", "uniguard_acl_model.joblib")
HOST = "127.0.0.1"
PORT = 8000

try:
    MODEL_BUNDLE = joblib.load(MODEL_PATH)
except Exception as exc:
    print("=" * 72)
    print("[LOI MOI TRUONG PYTHON] Ban dang chay sai phien ban Python!")
    print(f"Python hien tai: {sys.version.split()[0]} ({sys.executable})")
    print("Vui long chay bang Python 3.12 hoac mo file: chay_extension_server.bat")
    print('Lenh dung: C:\\Users\\ADMIN\\AppData\\Local\\Programs\\Python\\Python312\\python.exe api_server.py')
    print(f"Chi tiet loi: {exc}")
    print("=" * 72)
    sys.exit(1)

LEARNER = MODEL_BUNDLE.get("learner") or MODEL_BUNDLE.get("model")
FEATURE_COLUMNS: List[str] = MODEL_BUNDLE["feature_columns"]
THRESHOLD: float = float(MODEL_BUNDLE.get("threshold", 0.5))
MODEL_VERSION: str = str(MODEL_BUNDLE.get("version", "UniGuard-ACL-v2.0-3Tier"))


FEATURE_REASON_MAP = {
    "raw_suspicious_keyword_count": "Chua tu khoa nhay cam thuong dung trong phishing (login/verify/paypal...)",
    "skel_suspicious_keyword_count": "Khung xuong chua tu khoa nhay cam bi che giau",
    "raw_path_length": "Duong dan (path) dai hoac cau truc bat thuong",
    "raw_url_length": "Tong do dai URL dai bat thuong",
    "raw_domain_length": "Ten mien dai bat thuong",
    "raw_domain_entropy": "Do hon loan ten mien cao",
    "raw_digit_count": "Chua nhieu chu so trong ten mien / URL",
    "raw_digit_fraction": "Ty le chu so tren tong URL cao",
    "raw_hyphen_count": "Chua nhieu dau gach noi '-' (dau hieu ten mien ghep gia mao)",
    "raw_special_char_count": "Mat do ky tu dac biet cao",
    "raw_special_char_fraction": "Ty le ky tu dac biet cao",
    "raw_char_entropy": "Do hon loan ky tu (Shannon Entropy) cao",
    "skel_url_entropy": "Do hon loan khung xuong URL cao",
    "raw_dot_count": "Nhieu tang dau cham '.' trong URL",
    "raw_subdomain_depth": "Ten mien phu (subdomain) sau nhieu tang",
    "raw_query_length": "Chuoi tham so truy van (?query) dai bat thuong",
    "ascii_raw_trigram_mean": "Cau truc ten mien it tu nhien ve mat am vi (3-gram)",
    "raw_max_consec_consonants": "Chuoi phu am lien tiep dai bat thuong"
}


def _extract_lgbm_reasons(row_df: pd.DataFrame, feats: Dict[str, Any], top_k: int = 3) -> List[str]:
    model_obj = getattr(LEARNER, "model", LEARNER)
    try:
        contribs = model_obj.predict(row_df, pred_contrib=True)[0][:-1]
    except Exception:
        return []

    ranked = sorted(
        zip(FEATURE_COLUMNS, contribs),
        key=lambda item: float(item[1]),
        reverse=True
    )
    reasons: List[str] = []
    for col, score in ranked:
        val_score = float(score)
        if val_score < 0.35:
            break
        desc = FEATURE_REASON_MAP.get(col)
        if desc:
            reasons.append(f"AI [LightGBM]: {desc} ({col}={feats[col]}, tac dong +{val_score:.2f})")
        if len(reasons) >= top_k:
            break
    return reasons


def _canonicalize_for_model(url: str) -> str:
    trimmed = url.strip()
    if "://" not in trimmed:
        trimmed = "https://" + trimmed
    scheme, rest = trimmed.split("://", 1)
    if "/" not in rest and "?" not in rest and "#" not in rest:
        return f"{scheme}://{rest}/"
    return trimmed


def inspect_url_with_uniguard(url: str) -> Dict[str, Any]:
    """Chạy suy luận 3 tầng (Full 6,700+ Unicode UTS #39 + ASCII Folding + OpenCV Optical) cho URL."""
    t_start = time.perf_counter()

    if not url or not isinstance(url, str):
        return {"error": "URL khong hop le"}

    clean_url = url.strip()
    model_url = _canonicalize_for_model(clean_url)
    feats = extract_dual_view_features(model_url)
    row_df = pd.DataFrame([feats])[FEATURE_COLUMNS]
    prob = float(LEARNER.predict_proba(row_df)[0])
    gate = int(feats["unicode_anomaly_gate"])

    domain_raw = extract_domain(clean_url)
    no_zw_domain = "".join(c for c in domain_raw if c not in ZERO_WIDTH_CHARS)
    decoded_for_skel = no_zw_domain
    if "xn--" in no_zw_domain:
        try:
            import idna
            decoded_for_skel = idna.decode(no_zw_domain)
        except Exception:
            decoded_for_skel = no_zw_domain
    skeleton_domain, _ = compute_uts39_skeleton(decoded_for_skel)
    confusable_count = int(feats["raw_unicode_confusable_replacements"])
    multi_count, canonical_domain = compute_multi_char_homoglyphs(skeleton_domain)

    brand_info = detect_protected_brand_spoof(clean_url)
    is_brand_spoof = bool(brand_info.get("is_brand_spoof", False))
    pixel_sim = float(brand_info.get("optical_pixel_similarity", 0.0))

    prob_root = prob
    if domain_raw and "." in domain_raw and gate == 0:
        root_feats = extract_dual_view_features(f"https://{domain_raw}/")
        root_df = pd.DataFrame([root_feats])[FEATURE_COLUMNS]
        prob_root = float(LEARNER.predict_proba(root_df)[0])

    verified_brand = is_verified_protected_domain(clean_url)
    is_clean_verified = (
        verified_brand is not None
        and gate == 0
        and not is_brand_spoof
        and feats["raw_has_at_symbol"] == 0
        and feats["raw_is_ip_address"] == 0
        and feats["ascii_upper_I_in_lower"] == 0
        and feats["ascii_leet_sandwiched"] == 0
    )
    if is_clean_verified:
        prob = min(prob, prob_root)
    elif (
        gate == 0
        and not is_brand_spoof
        and prob_root < 0.025
        and feats["ascii_upper_I_in_lower"] == 0
        and feats["ascii_leet_sandwiched"] == 0
        and feats["raw_suspicious_keyword_count"] == 0
        and feats["raw_has_at_symbol"] == 0
        and feats["raw_is_ip_address"] == 0
        and feats["raw_has_double_slash_in_path"] == 0
        and not any(tok in model_url.lower() for tok in (".php", ".exe", ".zip", ".apk", ".bat", ".cmd", "cmd=", "redirect="))
    ):
        prob = 0.25 * prob + 0.75 * prob_root

    xray_chars = []
    scan_target = decoded_for_skel if decoded_for_skel != no_zw_domain else domain_raw
    for idx, ch in enumerate(scan_target, 1):
        cp = ord(ch)
        is_zw = ch in ZERO_WIDTH_CHARS or not ch.isprintable()
        script = get_character_script(ch)
        if is_zw or cp > 127:
            utf8_bytes = ch.encode("utf-8")
            xray_chars.append({
                "pos": idx,
                "char": "[VO HINH]" if is_zw else ch,
                "unicode": f"U+{cp:04X}",
                "script": "ZERO-WIDTH" if is_zw else script,
                "utf8_hex": " ".join(f"{b:02X}" for b in utf8_bytes),
                "binary": " ".join(f"{b:08b}" for b in utf8_bytes),
                "name": unicodedata.name(ch, "HIDDEN CONTROL CHAR")
            })

    anomalies = []
    if feats["raw_unicode_has_punycode"] == 1:
        anomalies.append("Tang 1 [Unicode]: Phat hien ma hoa ten mien quoc te Punycode (xn--)")
    if feats["raw_unicode_is_mixed_script"] == 1:
        anomalies.append(f"Tang 1 [Unicode]: Tron nhieu he chu cai (Mixed-script: {int(feats['raw_unicode_num_distinct_scripts'])} he chu)")
    if feats["raw_unicode_has_zero_width"] == 1:
        anomalies.append(f"Tang 1 [Unicode]: Chua {int(feats['raw_unicode_zero_width_count'])} ky tu tang hinh Zero-width / BiDi")
    if confusable_count > 0:
        anomalies.append(f"Tang 1 [UTS #39]: Phat hien {confusable_count} ky tu gia mao (trong bang {len(UTS39_CONFUSABLE_MAP):,} quy tac toan cau)")
    if feats["delta_keywords_uncovered"] > 0:
        anomalies.append(f"Tang 1 [Skeleton]: Lot mat na them {int(feats['delta_keywords_uncovered'])} tu khoa nhay cam bi giau")

    if feats["ascii_upper_I_in_lower"] > 0:
        anomalies.append("Tang 2 [ASCII]: Phat hien chu 'I' hoa gia mao chu 'l' thuong ben trong ten mien")
    if feats["ascii_leet_sandwiched"] >= 2 or (feats["ascii_leet_sandwiched"] > 0 and feats["ascii_digit_fold_nat_gain"] > 0.20):
        anomalies.append(
            f"Tang 2 [ASCII]: Phat hien {int(feats['ascii_leet_sandwiched'])} cum chu so chen thay chu cai (Trigram Gain: {feats['ascii_digit_fold_nat_gain']:+.2f})"
        )
    has_awkward_ascii_cluster = (
        feats["ascii_awkward_cluster_count"] >= 1
        and feats["ascii_multi_fold_nat_gain"] > 0
    )
    if multi_count > 0:
        anomalies.append(f"Tang 2 [ASCII]: Phat hien {multi_count} cum ky tu ghep danh lua thi giac (rn->m, vv->w)")
    elif has_awkward_ascii_cluster:
        anomalies.append(
            f"Tang 2 [ASCII]: Phat hien cum ky tu ghep bat thuong ('rn'/'cl'/'vv', Trigram Gain +{feats['ascii_multi_fold_nat_gain']:.2f})"
        )

    if is_brand_spoof:
        sim_pct = round(pixel_sim * 100.0, 1)
        anomalies.append(
            f"Tang 3 [OpenCV Vision]: Gia mao thuong hieu '{brand_info['spoofed_brand']}' (Do giong diem anh: {sim_pct}% qua {brand_info['spoof_channel']})"
        )

    if feats["raw_has_at_symbol"] == 1:
        anomalies.append("Gia mao cu phap URL bang ky tu '@'")
    if feats["raw_is_ip_address"] == 1:
        anomalies.append("Su dung truc tiep dia chi IP thay cho ten mien")

    is_ascii_leet_phish = (
        feats["ascii_leet_sandwiched"] >= 2
        and feats["ascii_digit_fold_nat_gain"] >= 0.40
    )
    is_ascii_upper_phish = feats["ascii_upper_I_in_lower"] >= 1

    is_phishing = (
        (prob >= THRESHOLD)
        or (gate == 1)
        or (is_brand_spoof and pixel_sim >= 0.70)
        or is_ascii_upper_phish
        or is_ascii_leet_phish
    )
    if is_phishing:
        verdict = "PHISHING"
    elif (
        prob >= 0.35
        or multi_count > 0
        or has_awkward_ascii_cluster
        or (feats["ascii_leet_sandwiched"] > 0 and feats["ascii_digit_fold_nat_gain"] > 0.20)
    ):
        verdict = "SUSPICIOUS"
    else:
        verdict = "SAFE"

    if verdict in ("PHISHING", "SUSPICIOUS"):
        lgbm_reasons = _extract_lgbm_reasons(row_df, feats, top_k=3)
        if not anomalies:
            anomalies.extend(lgbm_reasons if lgbm_reasons else [
                f"AI [LightGBM]: To hop dac trung URL dat xac suat rui ro {prob * 100:.1f}%"
            ])
        elif prob >= THRESHOLD and lgbm_reasons:
            anomalies.append(lgbm_reasons[0])

    effective_risk = prob
    if has_awkward_ascii_cluster:
        effective_risk = max(effective_risk, 0.45)
    if gate == 1:
        effective_risk = max(effective_risk, 0.92)
    if is_ascii_upper_phish:
        effective_risk = max(effective_risk, 0.94)
    if is_ascii_leet_phish:
        effective_risk = max(effective_risk, 0.88)
    if is_brand_spoof:
        effective_risk = max(effective_risk, pixel_sim, 0.94)

    latency_ms = round((time.perf_counter() - t_start) * 1000.0, 2)

    return {
        "url": clean_url,
        "domain_raw": domain_raw,
        "domain_skeleton": brand_info["spoofed_brand"] if is_brand_spoof else canonical_domain,
        "verdict": verdict,
        "risk_percent": round(effective_risk * 100.0, 2),
        "ai_probability": round(prob, 4),
        "unicode_gate": gate,
        "is_brand_spoof": is_brand_spoof,
        "spoofed_brand": brand_info.get("spoofed_brand"),
        "verified_brand": verified_brand if is_clean_verified else None,
        "optical_pixel_similarity": pixel_sim,
        "optical_discrepancy": round(float(feats["delta_optical_discrepancy"]), 4),
        "entropy_raw": round(float(feats["raw_char_entropy"]), 3),
        "anomalies": anomalies,
        "xray_chars": xray_chars,
        "latency_ms": latency_ms,
        "model_version": MODEL_VERSION
    }


class UniGuardHandler(BaseHTTPRequestHandler):
    def _send_json(self, status_code: int, payload: Dict[str, Any]):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self):
        if self.path == "/health":
            self._send_json(200, {
                "status": "online",
                "model": MODEL_VERSION,
                "features": len(FEATURE_COLUMNS),
                "uts39_rules": len(UTS39_CONFUSABLE_MAP)
            })
        else:
            self._send_json(404, {"error": "Endpoint khong ton tai"})

    def do_POST(self):
        if self.path == "/predict":
            try:
                content_length = int(self.headers.get("Content-Length", 0))
                raw_body = self.rfile.read(content_length)
                data = json.loads(raw_body.decode("utf-8"))
                url = data.get("url", "")
                result = inspect_url_with_uniguard(url)
                self._send_json(200, result)
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})
        else:
            self._send_json(404, {"error": "Endpoint khong ton tai"})

    def log_message(self, format: str, *args: Any):
        sys.stdout.write(f"[UniGuard-API] {args[0]}\n")
        sys.stdout.flush()


def main():
    server = ThreadingHTTPServer((HOST, PORT), UniGuardHandler)
    print("=" * 72)
    print(f" UNIGUARD-ACL 3-TIER AI EXTENSION SERVER: http://{HOST}:{PORT}")
    print(f" Mo hinh: {MODEL_VERSION} ({len(FEATURE_COLUMNS)} dac trung Dual-View)")
    print(f" Tang 1: {len(UTS39_CONFUSABLE_MAP):,} quy tac Unicode UTS #39 + NFKC")
    print(" Tang 2 & 3: ASCII Visual Folding + OpenCV Optical Pixel Similarity")
    print(" Nhan Ctrl + C de dung server.")
    print("=" * 72)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nDa dung UniGuard-ACL API Server.")
        server.server_close()


if __name__ == "__main__":
    main()
