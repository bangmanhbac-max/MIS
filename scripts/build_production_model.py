import os
import random
import sys
import time

import joblib
import pandas as pd

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, PROJECT_ROOT)

from src.evaluation.metrics import compute_classification_metrics
from src.features.dual_view import extract_dual_view_features
from src.models.uniguard_acl import PhishingStreamLearner


BENIGN_REALISTIC_PATHS = [
    "",
    "/",
    "/about",
    "/contact",
    "/news",
    "/tin-tuc",
    "/giao-duc",
    "/blog/article-2026",
    "/tin-tuc/cong-nghe-moi-2026.htm",
    "/thoi-su/xa-hoi/ban-tin-1234.html",
    "/questions/123456/how-to-learn-python",
    "/wiki/Artificial_intelligence",
    "/docs/v2/getting-started/overview",
    "/en-us/support/article-9821",
    "/vi/tuyen-sinh/dai-hoc-chinh-quy",
    "/products/category/laptop-2026",
    "/search?q=hoc+tap+truc+tuyen",
    "/articles/2026/12/summary-report.html",
    "/research/index/neural-networks",
    "/danh-muc/kinh-te-vi-mo.htm"
]


def main() -> None:
    t0 = time.time()
    rng = random.Random(42)

    df_windows = pd.concat(
        [
            pd.read_csv(
                os.path.join(
                    PROJECT_ROOT,
                    "data",
                    "splits",
                    f"window_{i}_train.csv" if i == 1 else f"window_{i}_test.csv"
                )
            )
            for i in range(1, 8)
        ],
        ignore_index=True
    )
    df_h_tr = pd.read_csv(
        os.path.join(PROJECT_ROOT, "data", "splits", "homograph_train.csv")
    ).sample(25000, random_state=42)
    df_h_te = pd.read_csv(
        os.path.join(PROJECT_ROOT, "data", "splits", "homograph_test.csv")
    )
    df_w8 = pd.read_csv(
        os.path.join(PROJECT_ROOT, "data", "splits", "window_8_test.csv")
    )

    ben_pool = df_windows[df_windows["label"] == 0]["url"].tolist()
    h_ben_pool = [
        "https://" + str(u).split("://")[-1]
        for u in df_h_tr[df_h_tr["label"] == 0]["url"].tolist()
    ]

    aug_rows = [
        {"url": str(u).rstrip("/") + rng.choice(BENIGN_REALISTIC_PATHS), "label": 0}
        for u in rng.choices(ben_pool, k=9000)
    ] + [
        {"url": u.rstrip("/") + rng.choice(BENIGN_REALISTIC_PATHS), "label": 0}
        for u in rng.choices(h_ben_pool, k=6000)
    ]

    train_df = pd.concat(
        [df_windows[["url", "label"]], df_h_tr[["url", "label"]], pd.DataFrame(aug_rows)],
        ignore_index=True
    )
    X_tr = pd.DataFrame([extract_dual_view_features(u) for u in train_df["url"]])
    y_tr = train_df["label"].values
    feature_cols = X_tr.columns.tolist()

    learner = PhishingStreamLearner(strategy="uniguard_acl", backbone="lgbm", seed=42)
    learner.fit_initial(X_tr, y_tr, X_tr["unicode_anomaly_gate"].values)

    X_hte = pd.DataFrame([extract_dual_view_features(u) for u in df_h_te["url"]])[feature_cols]
    X_w8 = pd.DataFrame([extract_dual_view_features(u) for u in df_w8["url"]])[feature_cols]

    m_homo = compute_classification_metrics(df_h_te["label"].values, learner.predict_proba(X_hte))
    m_w8 = compute_classification_metrics(df_w8["label"].values, learner.predict_proba(X_w8))

    out_path = os.path.join(PROJECT_ROOT, "results", "uniguard_acl_model.joblib")
    bundle = {
        "learner": learner,
        "model": learner.model,
        "feature_columns": feature_cols,
        "threshold": 0.5,
        "version": "UniGuard-ACL-v2.1-Debiased",
        "metrics_homograph_test": m_homo,
        "metrics_window8_test": m_w8
    }
    joblib.dump(bundle, out_path, compress=3)
    size_kb = os.path.getsize(out_path) / 1024.0

    print(f"Saved {out_path} ({size_kb:.1f} KB) in {time.time() - t0:.2f}s")
    print(f"Homograph Test (29,929): {m_homo}")
    print(f"Window 8 Test (1,492):  {m_w8}")


if __name__ == "__main__":
    main()
