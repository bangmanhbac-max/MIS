from typing import Dict, List
import numpy as np
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    average_precision_score,
    confusion_matrix
)


def compute_classification_metrics(
    y_true: np.ndarray,
    y_prob: np.ndarray,
    threshold: float = 0.5
) -> Dict[str, float]:
    """
    Tính toán đầy đủ các chỉ số chuẩn đánh giá mô hình phát hiện Phishing URL:
    Accuracy, Precision, Recall, F1-Score, PR-AUC và False Positive Rate (FPR).
    """
    y_true_arr = np.asarray(y_true).astype(int)
    y_prob_arr = np.asarray(y_prob).astype(float)
    y_pred = (y_prob_arr >= threshold).astype(int)

    acc = accuracy_score(y_true_arr, y_pred)
    prec = precision_score(y_true_arr, y_pred, zero_division=0)
    rec = recall_score(y_true_arr, y_pred, zero_division=0)
    f1 = f1_score(y_true_arr, y_pred, zero_division=0)

    try:
        pr_auc = average_precision_score(y_true_arr, y_prob_arr)
    except ValueError:
        pr_auc = 0.0

    cm = confusion_matrix(y_true_arr, y_pred, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    return {
        "accuracy": round(float(acc), 4),
        "precision": round(float(prec), 4),
        "recall": round(float(rec), 4),
        "f1": round(float(f1), 4),
        "pr_auc": round(float(pr_auc), 4),
        "fpr": round(float(fpr), 4),
        "tp": int(tp),
        "fp": int(fp),
        "tn": int(tn),
        "fn": int(fn)
    }


def compute_forgetting_rate(f1_before: float, f1_after: float) -> float:
    """
    Tính tỷ lệ quên thảm họa (Forgetting Rate / Backward Drop):
    Giá trị dương lớn nghĩa là mô hình bị quên kiến thức cũ nhiều;
    Giá trị <= 0 nghĩa là mô hình không bị quên hoặc còn học tốt hơn.
    """
    return round(float(f1_before - f1_after), 4)


def summarize_stream_results(window_metrics: List[Dict[str, float]]) -> Dict[str, float]:
    """
    Tổng hợp hiệu năng trung bình qua chuỗi các cửa sổ thời gian (Window 2 -> 8).
    """
    if not window_metrics:
        return {}
    keys = ["f1", "pr_auc", "precision", "recall", "fpr", "accuracy"]
    summary = {}
    for k in keys:
        vals = [m[k] for m in window_metrics if k in m]
        summary[f"avg_{k}"] = round(float(np.mean(vals)), 4)
        summary[f"std_{k}"] = round(float(np.std(vals)), 4)
    return summary
