import html
import os
import time
from typing import Any, Dict, List

import cv2
import numpy as np
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from PIL import Image, ImageDraw, ImageFont

import api_server
from src.features.dual_view import extract_dual_view_features
from src.features.unicode_features import UTS39_CONFUSABLE_MAP
from src.features.visual_ascii import (
    EXACT_BRANDS_SLD,
    compute_optical_pixel_similarity,
    extract_ascii_visual_features,
    render_text_to_natural_cv_array
)

st.set_page_config(
    page_title="UniGuard-ACL v2.1 | 3-Tier Phishing & Homograph Defense",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
RESULTS_DIR = os.path.join(PROJECT_ROOT, "results")

PRESET_URLS: List[Dict[str, str]] = [
    {"label": "An toàn: github.com/login", "url": "https://github.com/login", "tag": "SAFE"},
    {"label": "An toàn: isvnu.edu.vn", "url": "https://isvnu.edu.vn/", "tag": "SAFE"},
    {"label": "An toàn: cloud.com", "url": "https://cloud.com/", "tag": "SAFE"},
    {"label": "T1 Nga: іѕvnu.edu.vn", "url": "https://www.іѕvnu.edu.vn/", "tag": "UNICODE"},
    {"label": "T1 Nga: gооgle.com", "url": "https://www.gооgle.com/signin", "tag": "UNICODE"},
    {"label": "T1 Toán học: 𝐚𝐩𝐩𝐥𝐞.com", "url": "https://𝐚𝐩𝐩𝐥𝐞.com/store", "tag": "UNICODE"},
    {"label": "T1 Cherokee: ᎠᎳᏟ.com", "url": "https://ᎠᎳᏟ.com/login", "tag": "UNICODE"},
    {"label": "T1 Punycode: xn--pple-43d", "url": "https://xn--pple-43d.com/store", "tag": "UNICODE"},
    {"label": "T1 Zero-Width: apple\\u200B", "url": "https://apple.com\u200B/security", "tag": "UNICODE"},
    {"label": "T2+3 ASCII: paypaI.com (I hoa)", "url": "https://paypaI.com/login", "tag": "ASCII"},
    {"label": "T2+3 ASCII: g00gle.com (số 0)", "url": "https://g00gle.com/signin", "tag": "ASCII"},
    {"label": "T2+3 ASCII: rnicrosoft.com", "url": "https://rnicrosoft.com/verify", "tag": "ASCII"},
    {"label": "T3 OpenCV Typosquat: githuh", "url": "https://githuh.com/", "tag": "ASCII"},
    {"label": "T3 OpenCV Lặp chữ: gooogle", "url": "https://gooogle.com/", "tag": "ASCII"},
    {"label": "T2 Ghép cl->d: faroclirect", "url": "https://faroclirectairporttransfers.com/", "tag": "ASCII"},
    {"label": "Cú pháp @ IP Phishing", "url": "http://paypal.com@192.168.1.45/login/verify", "tag": "PHISH"}
]

STRATEGY_LABELS = {
    "no_update": "No Update (Tĩnh W1)",
    "random_cumulative": "Random Cumulative",
    "uncertainty_sliding": "Uncertainty Sliding",
    "uncertainty_cumulative": "Uncertainty Cumulative",
    "naive_pseudo": "Naive Pseudo (ADAPT-style)",
    "uniguard_acl": "UniGuard-ACL (Đề xuất)"
}


def inject_custom_css() -> None:
    st.markdown(
        """
        <style>
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;600&display=swap');
        html, body, [class*="css"] {
            font-family: 'Inter', system-ui, -apple-system, sans-serif;
        }
        code, pre, .mono-val {
            font-family: 'JetBrains Mono', Consolas, monospace !important;
        }
        .hero-header {
            background: linear-gradient(135deg, #131c31 0%, #172542 55%, #0f172a 100%);
            border: 1px solid rgba(56, 189, 248, 0.25);
            border-radius: 14px;
            padding: 20px 24px;
            margin-bottom: 18px;
        }
        .hero-title {
            font-size: 1.55rem;
            font-weight: 700;
            color: #f8fafc;
            letter-spacing: -0.01em;
            margin-bottom: 6px;
        }
        .hero-sub {
            font-size: 0.92rem;
            color: #94a3b8;
            line-height: 1.5;
        }
        .badge-row {
            display: flex;
            flex-wrap: wrap;
            gap: 8px;
            margin-top: 12px;
        }
        .sys-badge {
            font-size: 0.74rem;
            font-weight: 600;
            padding: 4px 10px;
            border-radius: 999px;
            background: rgba(56, 189, 248, 0.12);
            color: #38bdf8;
            border: 1px solid rgba(56, 189, 248, 0.28);
        }
        .verdict-banner {
            border-radius: 12px;
            padding: 18px 22px;
            margin: 10px 0 16px 0;
            display: flex;
            align-items: center;
            justify-content: space-between;
            flex-wrap: wrap;
            gap: 16px;
        }
        .verdict-safe {
            background: linear-gradient(135deg, rgba(16, 185, 129, 0.16), rgba(19, 28, 49, 0.95));
            border: 1px solid rgba(16, 185, 129, 0.55);
        }
        .verdict-suspicious {
            background: linear-gradient(135deg, rgba(245, 158, 11, 0.16), rgba(19, 28, 49, 0.95));
            border: 1px solid rgba(245, 158, 11, 0.55);
        }
        .verdict-phishing {
            background: linear-gradient(135deg, rgba(239, 68, 68, 0.20), rgba(19, 28, 49, 0.95));
            border: 1px solid rgba(239, 68, 68, 0.60);
        }
        .verdict-label {
            font-size: 0.72rem;
            letter-spacing: 0.08em;
            text-transform: uppercase;
            color: #94a3b8;
            font-weight: 600;
        }
        .verdict-main {
            font-size: 1.55rem;
            font-weight: 700;
            margin-top: 2px;
        }
        .tele-card {
            background: #131c31;
            border: 1px solid rgba(148, 163, 184, 0.18);
            border-radius: 10px;
            padding: 14px 16px;
            height: 100%;
        }
        .tele-title {
            font-size: 0.72rem;
            color: #94a3b8;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            font-weight: 600;
            margin-bottom: 6px;
        }
        .tele-num {
            font-size: 1.45rem;
            font-weight: 700;
            color: #f1f5f9;
        }
        .tele-foot {
            font-size: 0.76rem;
            color: #94a3b8;
            margin-top: 4px;
        }
        .view-box {
            background: #131c31;
            border: 1px solid rgba(148, 163, 184, 0.18);
            border-radius: 10px;
            padding: 14px 16px;
        }
        .anomaly-item {
            background: rgba(239, 68, 68, 0.10);
            border-left: 3px solid #ef4444;
            padding: 8px 12px;
            border-radius: 6px;
            margin-bottom: 8px;
            font-size: 0.88rem;
            color: #fecaca;
        }
        .safe-item {
            background: rgba(16, 185, 129, 0.10);
            border-left: 3px solid #10b981;
            padding: 8px 12px;
            border-radius: 6px;
            font-size: 0.88rem;
            color: #a7f3d0;
        }
        div.stButton > button {
            border-radius: 8px;
            font-size: 0.82rem;
            font-weight: 500;
            transition: transform 0.12s ease, border-color 0.12s ease;
        }
        div.stButton > button:hover {
            transform: translateY(-1px);
            border-color: #38bdf8;
        }
        </style>
        """,
        unsafe_allow_html=True
    )


def build_optical_comparison_banner(text_a: str, text_b: str) -> Image.Image:
    """Tạo ảnh minh họa trực quan cho Tầng 3 OpenCV: giữ đúng tỷ lệ chữ và căn chỉnh trượt ngang để tránh lệch pha."""
    nat_a = render_text_to_natural_cv_array(text_a, height=48)
    nat_b = render_text_to_natural_cv_array(text_b, height=48)

    box_w = 340
    max_nat_w = max(nat_a.shape[1], nat_b.shape[1])
    if max_nat_w > box_w:
        scale = box_w / float(max_nat_w)
        new_h = max(24, int(round(48 * scale)))
        nat_a = cv2.resize(nat_a, (max(12, int(round(nat_a.shape[1] * scale))), new_h), interpolation=cv2.INTER_AREA)
        nat_b = cv2.resize(nat_b, (max(12, int(round(nat_b.shape[1] * scale))), new_h), interpolation=cv2.INTER_AREA)
    else:
        new_h = 48

    pad_h = 56
    y_off = (pad_h - new_h) // 2
    ink_a = np.zeros((pad_h, box_w), dtype=np.float32)
    ink_b = np.zeros((pad_h, box_w), dtype=np.float32)
    ink_a[y_off:y_off + new_h, :nat_a.shape[1]] = nat_a
    ink_b[y_off:y_off + new_h, :nat_b.shape[1]] = nat_b

    diff = np.abs(ink_a - ink_b)
    if len(text_a) != len(text_b):
        win = 16
        step = 6
        for x in range(0, box_w - win + 1, step):
            patch = ink_a[:, x:x + win]
            lo = max(0, x - 12)
            hi = min(box_w, x + win + 12)
            best_d = diff[:, x:x + win]
            best_score = float(np.mean(best_d))
            for cand_x in range(lo, hi - win + 1):
                cand_d = np.abs(patch - ink_b[:, cand_x:cand_x + win])
                sc = float(np.mean(cand_d))
                if sc < best_score:
                    best_score = sc
                    best_d = cand_d
            diff[:, x:x + win] = np.minimum(diff[:, x:x + win], best_d)

    disp_a = np.clip(255.0 - ink_a, 0, 255).astype(np.uint8)
    disp_b = np.clip(255.0 - ink_b, 0, 255).astype(np.uint8)
    diff_norm = np.clip(diff, 0, 255).astype(np.uint8)

    rgb_a = cv2.cvtColor(disp_a, cv2.COLOR_GRAY2RGB)
    rgb_b = cv2.cvtColor(disp_b, cv2.COLOR_GRAY2RGB)
    rgb_diff = np.zeros((pad_h, box_w, 3), dtype=np.uint8)
    rgb_diff[:, :, 0] = np.clip(15 + diff_norm, 0, 255)
    rgb_diff[:, :, 1] = np.clip(23 + (255 - diff_norm) * 0.12, 0, 255).astype(np.uint8)
    rgb_diff[:, :, 2] = 42

    canvas = Image.new("RGB", (box_w + 20, 244), color=(19, 28, 49))
    draw = ImageDraw.Draw(canvas)
    try:
        font = ImageFont.truetype("C:/Windows/Fonts/arial.ttf", 13)
    except Exception:
        font = ImageFont.load_default()

    draw.text((10, 6), f"1. Anh render URL dau vao: {text_a}", fill=(56, 189, 248), font=font)
    canvas.paste(Image.fromarray(rgb_a), (10, 24))

    draw.text((10, 86), f"2. Anh render thuong hieu goc: {text_b}", fill=(16, 185, 129), font=font)
    canvas.paste(Image.fromarray(rgb_b), (10, 104))

    draw.text((10, 166), "3. Ban do sai khac diem anh (Do = Khac nhau):", fill=(245, 158, 11), font=font)
    canvas.paste(Image.fromarray(rgb_diff), (10, 184))
    return canvas


@st.cache_data
def load_csv_result(filename: str) -> pd.DataFrame:
    path = os.path.join(RESULTS_DIR, filename)
    if os.path.exists(path):
        return pd.read_csv(path)
    return pd.DataFrame()


def render_sidebar() -> None:
    with st.sidebar:
        st.markdown("### 🛡️ UniGuard-ACL Telemetry")
        st.success(f"Model: `{api_server.MODEL_VERSION}`")
        c1, c2 = st.columns(2)
        c1.metric("Đặc trưng", f"{len(api_server.FEATURE_COLUMNS)}")
        c2.metric("UTS #39", f"{len(UTS39_CONFUSABLE_MAP):,}")
        c3, c4 = st.columns(2)
        c3.metric("Thương hiệu", f"{len(EXACT_BRANDS_SLD):,}")
        c4.metric("Ngưỡng AI", f"{api_server.THRESHOLD:.2f}")

        st.divider()
        st.markdown(
            """
            **Kiến trúc Phòng thủ 3 Tầng:**
            1. **Tầng 1 (Toàn cầu):** 6.767 quy tắc Unicode UTS #39 + chuẩn hóa `NFKC` + nhận diện hệ chữ động.
            2. **Tầng 2 (Thuần ASCII):** Bắt `I` hoa, leet `0/1/3`, cụm `rn/cl/vv` và độ tự nhiên Char-Trigram (Train-only).
            3. **Tầng 3 (Thị giác OpenCV):** Render font `Arial` + so khớp NCC/Cosine với 2.500 thương hiệu bảo vệ.
            """
        )
        st.divider()
        st.caption("Dữ liệu: 20.042 URL Temporal (W1-W8) + 100.000 URL Homograph sạch rò rỉ.")


def render_scanner_tab() -> None:
    if "target_url" not in st.session_state:
        st.session_state["target_url"] = "https://www.іѕvnu.edu.vn/"

    st.markdown("#### 🔍 Nhập hoặc Chọn Nhanh URL để Kiểm tra 3 Tầng")
    cols_preset = st.columns(4)
    for idx, item in enumerate(PRESET_URLS):
        col = cols_preset[idx % 4]
        if col.button(item["label"], key=f"preset_{idx}", use_container_width=True):
            st.session_state["target_url"] = item["url"]

    with st.form("url_scan_form", clear_on_submit=False):
        in_col1, in_col2 = st.columns([5, 1])
        url_input = in_col1.text_input(
            "URL cần kiểm tra",
            value=st.session_state["target_url"],
            label_visibility="collapsed",
            placeholder="Nhập đường dẫn cần quét (ví dụ: https://paypaI.com/login hoặc https://www.іѕvnu.edu.vn/)..."
        )
        submitted = in_col2.form_submit_button("Quét ngay", type="primary", use_container_width=True)
        if submitted and url_input:
            st.session_state["target_url"] = url_input

    active_url = st.session_state["target_url"].strip()
    if not active_url:
        st.info("Vui lòng nhập một URL hợp lệ để phân tích.")
        return

    res = api_server.inspect_url_with_uniguard(active_url)
    if "error" in res:
        st.error(res["error"])
        return

    model_url = api_server._canonicalize_for_model(active_url)
    feats = extract_dual_view_features(model_url)
    ascii_feats = extract_ascii_visual_features(model_url)

    verdict = res["verdict"]
    if verdict == "PHISHING":
        banner_cls = "verdict-phishing"
        verdict_color = "#ef4444"
        verdict_vi = "NGUY HIỂM — PHÁT HIỆN LỪA ĐẢO / ĐỒNG HÌNH"
    elif verdict == "SUSPICIOUS":
        banner_cls = "verdict-suspicious"
        verdict_color = "#f59e0b"
        verdict_vi = "NGHI NGỜ — CẦN KIỂM TRA THỦ CÔNG"
    else:
        banner_cls = "verdict-safe"
        verdict_color = "#10b981"
        verdict_vi = "AN TOÀN — KHÔNG PHÁT HIỆN BẤT THƯỜNG"

    risk_pct = float(res["risk_percent"])
    safe_url_html = html.escape(res["url"])
    st.markdown(
        f"""
        <div class="verdict-banner {banner_cls}">
            <div>
                <div class="verdict-label">PHÁN QUYẾT HỆ THỐNG 3 TẦNG</div>
                <div class="verdict-main" style="color: {verdict_color};">{verdict_vi}</div>
                <div style="margin-top:6px; font-size:0.84rem; color:#cbd5e1;" class="mono-val">{safe_url_html}</div>
            </div>
            <div style="text-align:right;">
                <div class="verdict-label">ĐIỂM RỦI RO TỔNG HỢP</div>
                <div style="font-size:2.1rem; font-weight:800; color:{verdict_color}; line-height:1.1;">{risk_pct:.2f}%</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True
    )

    st.progress(min(max(risk_pct / 100.0, 0.0), 1.0))

    m1, m2, m3, m4 = st.columns(4)
    with m1:
        st.markdown(
            f"""
            <div class="tele-card">
                <div class="tele-title">Xác suất AI (LightGBM)</div>
                <div class="tele-num">{res['ai_probability'] * 100:.2f}%</div>
                <div class="tele-foot">Vector 66 đặc trưng Dual-View</div>
            </div>
            """,
            unsafe_allow_html=True
        )
    with m2:
        gate_txt = "BẬT (1) — CÓ NGỤY TRANG" if res["unicode_gate"] == 1 else "TẮT (0) — THUẦN ASCII"
        gate_col = "#ef4444" if res["unicode_gate"] == 1 else "#10b981"
        st.markdown(
            f"""
            <div class="tele-card">
                <div class="tele-title">Cổng An ninh Unicode S(u)</div>
                <div class="tele-num" style="color:{gate_col}; font-size:1.15rem;">{gate_txt}</div>
                <div class="tele-foot">6.767 quy tắc UTS #39 + NFKC</div>
            </div>
            """,
            unsafe_allow_html=True
        )
    with m3:
        pix_pct = res["optical_pixel_similarity"] * 100.0
        if res["is_brand_spoof"]:
            brand_note = f"Giả mạo: {res['spoofed_brand']}"
        elif res.get("verified_brand"):
            brand_note = f"Chính chủ xác minh: {res['verified_brand']}"
        else:
            brand_note = "Chưa khớp thương hiệu giả"
        st.markdown(
            f"""
            <div class="tele-card">
                <div class="tele-title">OpenCV Pixel Similarity</div>
                <div class="tele-num" style="color:#38bdf8;">{pix_pct:.2f}%</div>
                <div class="tele-foot">{html.escape(brand_note)}</div>
            </div>
            """,
            unsafe_allow_html=True
        )
    with m4:
        st.markdown(
            f"""
            <div class="tele-card">
                <div class="tele-title">Tốc độ Suy luận CPU</div>
                <div class="tele-num">{res['latency_ms']:.2f} ms</div>
                <div class="tele-foot">Entropy Raw: {res['entropy_raw']}</div>
            </div>
            """,
            unsafe_allow_html=True
        )

    st.write("")
    c_left, c_right = st.columns([1.15, 1.0])

    with c_left:
        st.markdown("##### 🧬 Hai Góc Nhìn (Raw Surface vs. UTS #39 Skeleton)")
        raw_esc = html.escape(str(res["domain_raw"]))
        skel_esc = html.escape(str(res["domain_skeleton"]))
        st.markdown(
            f"""
            <div class="view-box">
                <div style="display:grid; grid-template-columns:1fr 1fr; gap:12px;">
                    <div>
                        <div class="tele-title">Mắt người nhìn thấy (Raw)</div>
                        <div class="mono-val" style="background:#0b1120; padding:10px; border-radius:8px; border:1px solid rgba(148,163,184,0.2); font-size:0.95rem; word-break:break-all;">{raw_esc}</div>
                    </div>
                    <div>
                        <div class="tele-title">Khung xương Giải mã (Skeleton)</div>
                        <div class="mono-val" style="background:#0b1120; padding:10px; border-radius:8px; border:1px solid rgba(56,189,248,0.35); color:#38bdf8; font-size:0.95rem; word-break:break-all;">{skel_esc}</div>
                    </div>
                </div>
            </div>
            """,
            unsafe_allow_html=True
        )

        st.markdown("##### 🚨 Chi tiết Cảnh báo qua 3 Tầng")
        if res["anomalies"]:
            for note in res["anomalies"]:
                st.markdown(f'<div class="anomaly-item">⚠️ {html.escape(note)}</div>', unsafe_allow_html=True)
        else:
            st.markdown(
                '<div class="safe-item">✅ Không ghi nhận dấu hiệu bất thường về Unicode, ký tự tàng hình, thuần ASCII hoặc mạo danh thương hiệu.</div>',
                unsafe_allow_html=True
            )

        st.markdown("##### 🧠 Tầng 2 — Chỉ số Nội tại Thuần ASCII & Âm vị")
        t2_df = pd.DataFrame([
            {"Đặc trưng Tầng 2": "Chữ 'I' hoa xen giữa chữ thường (paypaI)", "Giá trị": ascii_feats["ascii_upper_I_in_lower"]},
            {"Đặc trưng Tầng 2": "Chữ số leet kẹp giữa chữ (g00gle)", "Giá trị": ascii_feats["ascii_leet_sandwiched"]},
            {"Đặc trưng Tầng 2": "Cụm ghép rn / cl / vv", "Giá trị": ascii_feats["ascii_multi_rn_count"] + ascii_feats["ascii_multi_cl_count"] + ascii_feats["ascii_multi_vv_count"]},
            {"Đặc trưng Tầng 2": "Độ tăng tự nhiên Trigram (Digit Fold Gain)", "Giá trị": ascii_feats["ascii_digit_fold_nat_gain"]},
            {"Đặc trưng Tầng 2": "Độ tăng tự nhiên Trigram (Multi-char Gain)", "Giá trị": ascii_feats["ascii_multi_fold_nat_gain"]}
        ])
        st.dataframe(t2_df, use_container_width=True, hide_index=True)

    with c_right:
        st.markdown("##### 👁️ Tầng 3 — So khớp Điểm ảnh Quang học (Pillow + OpenCV)")
        raw_sld = res["domain_raw"].replace("www.", "").split(".")[0]
        default_brand = res["spoofed_brand"] if res["is_brand_spoof"] else "google.com"
        target_compare = st.text_input(
            "Tên miền/thương hiệu gốc để đối chiếu điểm ảnh trực tiếp:",
            value=default_brand,
            key="opencv_compare_target"
        )
        compare_sld = target_compare.strip().replace("www.", "").split(".")[0]
        live_sim = compute_optical_pixel_similarity(raw_sld, compare_sld)
        banner_img = build_optical_comparison_banner(raw_sld, compare_sld)
        st.image(banner_img, use_container_width=True)
        st.caption(
            f"Độ tương đồng quang học OpenCV (50% Cosine + 50% TM_CCOEFF_NORMED) giữa `{raw_sld}` và `{compare_sld}`: **{live_sim * 100:.2f}%**"
        )

        st.markdown("##### 🔬 X-Ray Mã Unicode, Hex UTF-8 & Bit Nhị phân")
        if res["xray_chars"]:
            xray_df = pd.DataFrame(res["xray_chars"]).rename(columns={
                "pos": "Vị trí",
                "char": "Ký tự",
                "unicode": "Mã Unicode",
                "script": "Hệ chữ",
                "utf8_hex": "Hex UTF-8",
                "binary": "Bit Nhị phân",
                "name": "Tên chuẩn Unicode"
            })
            st.dataframe(xray_df, use_container_width=True, hide_index=True)
        else:
            st.info("Tên miền hiện tại sử dụng 100% ký tự ASCII cơ bản (không có ký tự phi ASCII hoặc Zero-width).")

    with st.expander("📋 Xem toàn bộ Vector 66 Đặc trưng Dual-View (Raw / Skeleton / Delta / ASCII)"):
        feat_df = pd.DataFrame([
            {"STT": i + 1, "Tên đặc trưng": k, "Giá trị": feats[k]}
            for i, k in enumerate(api_server.FEATURE_COLUMNS)
        ])
        st.dataframe(feat_df, use_container_width=True, hide_index=True)


def render_batch_tab() -> None:
    st.markdown("#### 📦 Quét Hàng loạt (Batch URL Scanner)")
    default_batch = "\n".join(item["url"] for item in PRESET_URLS)

    mode = st.radio(
        "Nguồn dữ liệu đầu vào:",
        ["Nhập danh sách URL (mỗi dòng 1 link)", "Tải lên file CSV (có cột 'url')"],
        horizontal=True
    )

    urls_to_scan: List[str] = []
    if mode == "Nhập danh sách URL (mỗi dòng 1 link)":
        raw_text = st.text_area("Danh sách URL", value=default_batch, height=210)
        urls_to_scan = [line.strip() for line in raw_text.splitlines() if line.strip()]
    else:
        up_file = st.file_uploader("Chọn file .csv chứa cột 'url'", type=["csv"])
        if up_file is not None:
            up_df = pd.read_csv(up_file)
            if "url" in up_df.columns:
                urls_to_scan = up_df["url"].dropna().astype(str).head(500).tolist()
                st.info(f"Đã nạp {len(urls_to_scan)} URL đầu tiên từ file CSV.")
            else:
                st.error("File CSV cần có cột tên là `url`.")

    if st.button("Chạy Quét Hàng loạt", type="primary"):
        if not urls_to_scan:
            st.warning("Danh sách URL đang trống.")
            return
        t0 = time.perf_counter()
        rows = []
        for u in urls_to_scan:
            r = api_server.inspect_url_with_uniguard(u)
            rows.append({
                "URL": r.get("url", u),
                "Phán quyết": r.get("verdict", "ERROR"),
                "Rủi ro (%)": r.get("risk_percent", 0.0),
                "Xác suất AI": r.get("ai_probability", 0.0),
                "Gate S(u)": r.get("unicode_gate", 0),
                "Giả mạo Thương hiệu": r.get("spoofed_brand") or "-",
                "OpenCV Pixel (%)": round(float(r.get("optical_pixel_similarity", 0.0)) * 100.0, 2),
                "Độ trễ (ms)": r.get("latency_ms", 0.0),
                "Lý do chính": r["anomalies"][0] if r.get("anomalies") else "Sạch"
            })
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        res_df = pd.DataFrame(rows)

        s1, s2, s3, s4 = st.columns(4)
        s1.metric("Tổng số URL", len(res_df))
        s2.metric("Phát hiện PHISHING", int((res_df["Phán quyết"] == "PHISHING").sum()))
        s3.metric("Phân loại SAFE", int((res_df["Phán quyết"] == "SAFE").sum()))
        s4.metric("Tổng thời gian", f"{elapsed_ms:.1f} ms")

        verdict_counts = res_df["Phán quyết"].value_counts().reset_index()
        verdict_counts.columns = ["Phán quyết", "Số lượng"]
        fig = px.bar(
            verdict_counts,
            x="Phán quyết",
            y="Số lượng",
            color="Phán quyết",
            color_discrete_map={"SAFE": "#10b981", "SUSPICIOUS": "#f59e0b", "PHISHING": "#ef4444"},
            title="Phân bố Kết quả Quét Hàng loạt"
        )
        fig.update_layout(template="plotly_dark", paper_bgcolor="#131c31", plot_bgcolor="#0b1120", height=290)
        st.plotly_chart(fig, use_container_width=True)

        st.dataframe(res_df, use_container_width=True, hide_index=True)
        csv_bytes = res_df.to_csv(index=False).encode("utf-8-sig")
        st.download_button(
            "⬇️ Tải báo cáo kết quả (.csv)",
            data=csv_bytes,
            file_name="uniguard_batch_scan_report.csv",
            mime="text/csv"
        )


def render_benchmarks_tab() -> None:
    st.markdown("#### 📊 Toàn bộ Kết quả Thực nghiệm Chuẩn Khoa học (120.042 mẫu)")

    h4_df = load_csv_result("h4_homograph_comparison.csv")
    h1_df = load_csv_result("h1_concept_drift.csv")
    final_df = load_csv_result("final_benchmark_summary.csv")
    stream_df = load_csv_result("stream_per_window_logs.csv")

    c1, c2 = st.columns(2)
    with c1:
        st.markdown("##### H4: So sánh Bộ Đặc trưng trên 29.929 Thương hiệu Mới")
        if not h4_df.empty:
            st.dataframe(h4_df, use_container_width=True, hide_index=True)
            fig_h4 = px.bar(
                h4_df,
                x="Bo Dac Trung",
                y=["F1", "PR_AUC", "Recall"],
                barmode="group",
                title="Bước nhảy F1 / PR-AUC / Recall nhờ Dual-View + Visual ASCII"
            )
            fig_h4.update_layout(template="plotly_dark", paper_bgcolor="#131c31", plot_bgcolor="#0b1120", height=340)
            st.plotly_chart(fig_h4, use_container_width=True)

    with c2:
        st.markdown("##### H1: Suy giảm Mô hình Tĩnh qua Dòng Thời gian 8 Tháng")
        if not h1_df.empty:
            fig_h1 = px.line(
                h1_df,
                x="Window",
                y="F1",
                color="Model",
                markers=True,
                title="Concept Drift (Huấn luyện W1 — Đóng băng tới W8)"
            )
            fig_h1.update_layout(template="plotly_dark", paper_bgcolor="#131c31", plot_bgcolor="#0b1120", height=390)
            st.plotly_chart(fig_h1, use_container_width=True)

    st.divider()
    st.markdown("##### H5: Đối đầu 6 Chiến lược Học Liên tục qua W2 → W8 (Ngân sách B = 5%)")
    if not final_df.empty:
        st.dataframe(final_df, use_container_width=True, hide_index=True)

    if not stream_df.empty:
        metric_choice = st.selectbox(
            "Chọn chỉ số theo dõi qua từng tháng (W2 → W8):",
            ["f1", "pr_auc", "fpr", "train_pool_size"],
            index=0
        )
        plot_df = stream_df.copy()
        plot_df["Chiến lược"] = plot_df["strategy"].map(lambda s: STRATEGY_LABELS.get(s, s))
        fig_stream = px.line(
            plot_df,
            x="window_id",
            y=metric_choice,
            color="Chiến lược",
            markers=True,
            title=f"Diễn biến {metric_choice.upper()} qua các Cửa sổ Thời gian (W2 → W8)"
        )
        fig_stream.update_layout(template="plotly_dark", paper_bgcolor="#131c31", plot_bgcolor="#0b1120", height=380)
        st.plotly_chart(fig_stream, use_container_width=True)

    with st.expander("🖼️ Xem 4 Biểu đồ Độ phân giải Cao xuất từ Notebook Thực nghiệm"):
        g1, g2 = st.columns(2)
        for img_col, fname, caption in [
            (g1, "fig1_dataset_overview.png", "Hình 1: Tổng quan 2 Bộ dữ liệu Chuẩn hóa (120.042 mẫu)"),
            (g2, "fig2_h1_concept_drift.png", "Hình 2: Suy giảm Hiệu năng Concept Drift (H1)"),
            (g1, "fig3_h4_per_attack_type.png", "Hình 3: Độ chính xác theo 12 Kỹ thuật Tấn công Đồng hình (H4)"),
            (g2, "fig4_uniguard_vs_baselines.png", "Hình 4: So sánh UniGuard-ACL vs 5 Baselines (H5)")
        ]:
            fpath = os.path.join(RESULTS_DIR, fname)
            if os.path.exists(fpath):
                img_col.image(fpath, caption=caption, use_container_width=True)


def render_architecture_tab() -> None:
    st.markdown("#### 🏗️ Bài toán Đặt ra & Thiết kế Khoa học Không Rò rỉ Dữ liệu")
    st.markdown(
        """
        **1. Bài toán Thực tế (URL-only + Concept Drift + Rare-Threat Amnesia):**
        - Phân loại URL trực tiếp từ chuỗi thô (`< 10 ms/URL`), không tải HTML.
        - Mỗi tháng (`W2 → W8`), kẻ tấn công đổi chiến dịch mới (**Concept Drift**), trong khi chuyên gia chỉ gán nhãn thật tối đa **5%** mẫu nghi ngờ nhất.
        - Tấn công đồng hình ngoài đời rất hiếm (`< 0.1%`), khiến **Sliding Window** quên sạch đòn cũ (*Forgetting Rate* `0.8813`) còn **Naive Pseudo-labeling** dễ tự đầu độc (*Confirmation Bias*).

        **2. Chuỗi Giá trị 3 Tầng trong UniGuard-ACL v2.1 (Tách biệt Học thuật & Thực chiến):**
        - **Tầng 1 (100% Unicode Toàn cầu):** `6.767` quy tắc UTS #39 + chuẩn hóa `NFKC` + nhận diện hệ chữ động.
        - **Tầng 2 (Thuần ASCII Nội tại):** `13` đặc trưng không rò rỉ (`I` hoa, leet, `rn/cl/vv` + Trigram Naturalness từ `35.012` domain sạch tập Train) kèm cảnh báo cụm ghép ẩn (`ocl` trong `faroclirect`).
        - **Tầng 3 (Thị giác OpenCV Multi-Patch):** Render giữ nguyên tỷ lệ phông `Arial` + trượt từng patch `TM_CCOEFF_NORMED` (khắc phục lệch pha khi chênh độ dài `cl->d`, `rn->m`, lặp chữ) đối chiếu `2.500` thương hiệu bảo vệ — tách biệt hoàn toàn khỏi ma trận đánh giá `H4`.
        - **Giải thích minh bạch (`pred_contrib`) & Gỡ thiên lệch `/path`:** Mô hình sản phẩm [build_production_model.py](scripts/build_production_model.py) giải oan các trang tin tức/chính chủ mới và trích xuất top nguyên nhân từ LightGBM.

        **3. Gán nhãn giả Cổng Kép (Dual-Gate) & Bộ nhớ 70/30 (Khung bài báo giữ nguyên 100%):**
        - Nếu AI dự đoán nhầm `An toàn` (`P < 0.25`) nhưng Cổng Unicode `S(u) = 1` → **cấm gán nhãn giả** và đẩy thẳng vào đầu hàng đợi Active Learning để cứu hộ.
        - Bộ nhớ đệm cố định `K_max = 1.000` mẫu gồm **70% Drift Anchor** (xu hướng mới) và **30% Rare-Threat Stratified Replay** (khóa chặt nguyên mẫu đồng hình hiếm).
        """
    )


def main() -> None:
    inject_custom_css()
    render_sidebar()

    st.markdown(
        """
        <div class="hero-header">
            <div class="hero-title">🛡️ UniGuard-ACL v2.1 — Hệ thống Phòng thủ 3 Tầng Phát hiện Phishing & Đồng hình</div>
            <div class="hero-sub">
                Demo tương tác trực tiếp: Quét URL thời gian thực (< 15 ms), X-Ray mã Unicode UTS #39 toàn cầu (6.767 quy tắc),
                Đặc trưng Thuần ASCII (I/0/rn/cl + Trigram), OpenCV Multi-Patch và giải thích SHAP (pred_contrib).
            </div>
            <div class="badge-row">
                <span class="sys-badge">Dual-View 66 Đặc trưng</span>
                <span class="sys-badge">6.767 Quy tắc UTS #39 + NFKC</span>
                <span class="sys-badge">OpenCV Multi-Patch Optical</span>
                <span class="sys-badge">H4 F1: 0.9598 | Anti-Forgetting FR: 0.0188</span>
            </div>
        </div>
        """,
        unsafe_allow_html=True
    )

    tab1, tab2, tab3, tab4 = st.tabs([
        "🔍 Quét URL & X-Ray Trực tiếp",
        "📦 Quét Hàng loạt (Batch CSV)",
        "📊 Kết quả Thực nghiệm (H1–H5)",
        "🏗️ Kiến trúc & Phản biện"
    ])

    with tab1:
        render_scanner_tab()
    with tab2:
        render_batch_tab()
    with tab3:
        render_benchmarks_tab()
    with tab4:
        render_architecture_tab()


if __name__ == "__main__":
    main()
