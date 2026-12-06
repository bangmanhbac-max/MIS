from typing import Dict, Any, List, Tuple, Optional
import numpy as np
import pandas as pd
from lightgbm import LGBMClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline

from src.evaluation.metrics import compute_classification_metrics


class StratifiedRareReplayBuffer:
    """
    Bộ nhớ đệm phân tầng bảo toàn biến cố hiếm cân bằng lớp (Class-Balanced Stratified Replay Buffer).
    Chia bộ nhớ dung lượng K_max thành 2 ngăn cố định:
      - Ngăn Drift (70%): Reservoir cân bằng lớp từ dòng dữ liệu thời gian thực (Chống Concept Drift).
      - Ngăn Rare-Threat (30%): Bảo toàn cân bằng 50/50 giữa nguyên mẫu Đồng hình hiếm (gate=1)
        và các mẫu Lành tính chuẩn ranh giới (Hard Benign Anchors) để chống Quên thảm họa.
    """

    def __init__(self, max_size: int = 1000, rare_ratio: float = 0.30, seed: int = 42):
        self.max_size = max_size
        self.rare_cap = max(2, int(max_size * rare_ratio))
        self.drift_cap = max(2, max_size - self.rare_cap)
        self.rng = np.random.default_rng(seed)

        self.drift_X: Optional[pd.DataFrame] = None
        self.drift_y: Optional[np.ndarray] = None
        self.rare_X: Optional[pd.DataFrame] = None
        self.rare_y: Optional[np.ndarray] = None

    def _add_balanced_pool(
        self,
        existing_X: Optional[pd.DataFrame],
        existing_y: Optional[np.ndarray],
        X_add: pd.DataFrame,
        y_add: np.ndarray,
        cap: int,
        prefer_recent: bool = False
    ) -> Tuple[Optional[pd.DataFrame], Optional[np.ndarray]]:
        if len(X_add) == 0:
            return existing_X, existing_y

        if existing_X is None:
            merged_X = X_add.copy().reset_index(drop=True)
            merged_y = y_add.copy()
        else:
            merged_X = pd.concat([existing_X, X_add], ignore_index=True)
            merged_y = np.concatenate([existing_y, y_add])

        if len(merged_X) <= cap:
            return merged_X, merged_y

        half_cap = cap // 2
        idx_0 = np.where(merged_y == 0)[0]
        idx_1 = np.where(merged_y == 1)[0]

        if prefer_recent:
            keep_0 = idx_0[-half_cap:] if len(idx_0) > half_cap else idx_0
            keep_1 = idx_1[-half_cap:] if len(idx_1) > half_cap else idx_1
        else:
            keep_0 = self.rng.choice(idx_0, size=half_cap, replace=False) if len(idx_0) > half_cap else idx_0
            keep_1 = self.rng.choice(idx_1, size=half_cap, replace=False) if len(idx_1) > half_cap else idx_1

        keep_idx = np.sort(np.concatenate([keep_0, keep_1]))
        return merged_X.iloc[keep_idx].reset_index(drop=True), merged_y[keep_idx]

    def add_samples(
        self,
        X_new: pd.DataFrame,
        y_new: np.ndarray,
        is_rare_mask: np.ndarray,
        seed_benign_anchors: bool = False
    ):
        if len(X_new) == 0:
            return

        rare_idx = np.where(is_rare_mask == 1)[0]
        if len(rare_idx) > 0:
            if seed_benign_anchors:
                benign_idx = np.where((y_new == 0) & (is_rare_mask == 0))[0]
                if len(benign_idx) > 0:
                    take_b = min(len(benign_idx), max(len(rare_idx), self.rare_cap // 2))
                    chosen_b = self.rng.choice(benign_idx, size=take_b, replace=False)
                    rare_combined = np.unique(np.concatenate([rare_idx, chosen_b]))
                else:
                    rare_combined = rare_idx
            else:
                rare_combined = rare_idx

            self.rare_X, self.rare_y = self._add_balanced_pool(
                self.rare_X,
                self.rare_y,
                X_new.iloc[rare_combined],
                y_new[rare_combined],
                cap=self.rare_cap,
                prefer_recent=False
            )
            drift_mask = np.ones(len(X_new), dtype=bool)
            drift_mask[rare_combined] = False
            drift_idx = np.where(drift_mask)[0]
        else:
            drift_idx = np.arange(len(X_new))

        if len(drift_idx) > 0:
            self.drift_X, self.drift_y = self._add_balanced_pool(
                self.drift_X,
                self.drift_y,
                X_new.iloc[drift_idx],
                y_new[drift_idx],
                cap=self.drift_cap,
                prefer_recent=True
            )

    def get_buffer(self) -> Tuple[Optional[pd.DataFrame], Optional[np.ndarray]]:
        parts_X = []
        parts_y = []
        if self.drift_X is not None and len(self.drift_X) > 0:
            parts_X.append(self.drift_X)
            parts_y.append(self.drift_y)
        if self.rare_X is not None and len(self.rare_X) > 0:
            parts_X.append(self.rare_X)
            parts_y.append(self.rare_y)
        if not parts_X:
            return None, None
        return pd.concat(parts_X, ignore_index=True), np.concatenate(parts_y)

    def stats(self) -> Dict[str, int]:
        d_len = 0 if self.drift_X is None else len(self.drift_X)
        r_len = 0 if self.rare_X is None else len(self.rare_X)
        return {"drift_count": d_len, "rare_count": r_len, "total": d_len + r_len}


class PhishingStreamLearner:
    """
    Khung thực nghiệm thống nhất hỗ trợ đối đầu công bằng giữa 6 chiến lược:
      - 'no_update': Mô hình tĩnh học ở Window 1 (Đo Concept Drift H1).
      - 'random_cumulative': Chọn ngẫu nhiên theo ngân sách B, giữ toàn bộ quá khứ.
      - 'uncertainty_sliding': Active Learning chọn bất định nhất, chỉ giữ cửa sổ gần nhất.
      - 'uncertainty_cumulative': Active Learning truyền thống, giữ toàn bộ quá khứ.
      - 'naive_pseudo': ADAPT-style (Nhãn giả chỉ xét xác suất, không có Cổng kiểm duyệt Unicode).
      - 'uniguard_acl': Mô hình đề xuất (Dual-View + Conflict Escalation + Dual-Gate Pseudo + Stratified Replay + Incremental LightGBM).
    """

    def __init__(
        self,
        strategy: str = "uniguard_acl",
        backbone: str = "lgbm",
        budget: float = 0.05,
        buffer_size: int = 1000,
        rare_ratio: float = 0.30,
        tau_low: float = 0.03,
        tau_high: float = 0.97,
        tau_conflict: float = 0.25,
        conflict_lambda: float = 1.5,
        pseudo_weight: float = 0.4,
        seed: int = 42
    ):
        self.strategy = strategy
        self.backbone = backbone
        self.budget = budget
        self.tau_low = tau_low
        self.tau_high = tau_high
        self.tau_conflict = tau_conflict
        self.conflict_lambda = conflict_lambda
        self.pseudo_weight = pseudo_weight
        self.seed = seed
        self.rng = np.random.default_rng(seed)

        self.model = None
        self.history_X: Optional[pd.DataFrame] = None
        self.history_y: Optional[np.ndarray] = None
        self.replay_buffer = StratifiedRareReplayBuffer(
            max_size=buffer_size,
            rare_ratio=rare_ratio,
            seed=seed
        )
        self.logs: List[Dict[str, Any]] = []

    def _build_base_model(self, incremental_rounds: int = 150):
        if self.backbone == "lr":
            return make_pipeline(
                StandardScaler(),
                LogisticRegression(max_iter=1000, random_state=self.seed)
            )
        elif self.backbone == "rf":
            return RandomForestClassifier(
                n_estimators=150,
                n_jobs=-1,
                random_state=self.seed
            )
        else:
            return LGBMClassifier(
                n_estimators=incremental_rounds,
                learning_rate=0.05,
                num_leaves=31,
                n_jobs=-1,
                random_state=self.seed,
                verbose=-1
            )

    def _fit_model(self, model, X: pd.DataFrame, y: np.ndarray, sample_weight: Optional[np.ndarray] = None, init_booster=None):
        if self.backbone == "lr":
            if sample_weight is not None:
                model.fit(X, y, logisticregression__sample_weight=sample_weight)
            else:
                model.fit(X, y)
        elif self.backbone == "lgbm":
            fit_kwargs: Dict[str, Any] = {}
            if sample_weight is not None:
                fit_kwargs["sample_weight"] = sample_weight
            if init_booster is not None:
                fit_kwargs["init_model"] = init_booster
            model.fit(X, y, **fit_kwargs)
        else:
            if sample_weight is not None:
                model.fit(X, y, sample_weight=sample_weight)
            else:
                model.fit(X, y)

    def predict_proba(self, X: pd.DataFrame) -> np.ndarray:
        return self.model.predict_proba(X)[:, 1]

    def fit_initial(
        self,
        X_init: pd.DataFrame,
        y_init: np.ndarray,
        gate_flags: np.ndarray
    ):
        self.model = self._build_base_model(incremental_rounds=200)
        self.model.fit(X_init, y_init)
        self.history_X = X_init.copy().reset_index(drop=True)
        self.history_y = y_init.copy()

        if self.strategy == "uniguard_acl":
            self.replay_buffer.add_samples(X_init, y_init, gate_flags, seed_benign_anchors=True)
        else:
            self.replay_buffer.add_samples(X_init, y_init, np.zeros(len(X_init), dtype=int))

    def step_window(
        self,
        window_id: int,
        X_stream: pd.DataFrame,
        y_oracle: np.ndarray,
        gate_flags: np.ndarray
    ) -> Dict[str, Any]:
        """
        Thực thi quy trình chuẩn nhân quả trên một cửa sổ thời gian mới:
          1. Dự đoán & chấm điểm TRƯỚC KHI xem nhãn (No Lookahead).
          2. Chọn mẫu trong giới hạn ngân sách B.
          3. Lọc nhãn giả (nếu chiến lược có sử dụng).
          4. Cập nhật mô hình cho cửa sổ kế tiếp.
        """
        probs = self.predict_proba(X_stream)
        metrics = compute_classification_metrics(y_oracle, probs)

        n_samples = len(X_stream)
        k_budget = max(1, int(np.floor(self.budget * n_samples)))

        if self.strategy == "no_update":
            log_entry = {
                "window_id": window_id,
                "strategy": self.strategy,
                **metrics,
                "queried_labels": 0,
                "pseudo_labels": 0,
                "conflicts_caught": 0,
                "train_pool_size": len(self.history_X)
            }
            self.logs.append(log_entry)
            return log_entry

        if self.strategy == "random_cumulative":
            query_idx = self.rng.choice(n_samples, size=k_budget, replace=False)
        elif self.strategy == "uniguard_acl":
            uncertainty = 1.0 - 2.0 * np.abs(probs - 0.5)
            conflict_mask = (probs < self.tau_conflict) & (gate_flags == 1)
            scores = uncertainty + self.conflict_lambda * conflict_mask.astype(float)
            query_idx = np.argsort(scores)[-k_budget:]
        else:
            uncertainty = 1.0 - 2.0 * np.abs(probs - 0.5)
            query_idx = np.argsort(uncertainty)[-k_budget:]

        X_queried = X_stream.iloc[query_idx].reset_index(drop=True)
        y_queried = y_oracle[query_idx]
        w_queried = np.ones(len(X_queried), dtype=float)
        gate_queried = gate_flags[query_idx]

        all_indices = np.arange(n_samples)
        unlabeled_mask = np.ones(n_samples, dtype=bool)
        unlabeled_mask[query_idx] = False
        unlabeled_idx = all_indices[unlabeled_mask]

        X_pseudo_list = []
        y_pseudo_list = []
        w_pseudo_list = []
        conflicts_caught = 0

        if self.strategy == "naive_pseudo":
            u_probs = probs[unlabeled_idx]
            benign_sel = unlabeled_idx[u_probs <= self.tau_low]
            phish_sel = unlabeled_idx[u_probs >= self.tau_high]
            sel = np.concatenate([benign_sel, phish_sel])
            if len(sel) > 0:
                X_pseudo_list.append(X_stream.iloc[sel])
                y_pseudo_list.append(np.concatenate([
                    np.zeros(len(benign_sel), dtype=int),
                    np.ones(len(phish_sel), dtype=int)
                ]))
                w_pseudo_list.append(np.full(len(sel), self.pseudo_weight))

        elif self.strategy == "uniguard_acl":
            u_probs = probs[unlabeled_idx]
            u_gates = gate_flags[unlabeled_idx]
            conflicts_caught = int(np.sum((u_probs < self.tau_conflict) & (u_gates == 1)))

            benign_cand = unlabeled_idx[(u_probs <= self.tau_low) & (u_gates == 0)]
            phish_cand = unlabeled_idx[u_probs >= self.tau_high]

            max_per_class = 200
            if len(benign_cand) > max_per_class:
                b_order = np.argsort(probs[benign_cand])[:max_per_class]
                benign_cand = benign_cand[b_order]
            if len(phish_cand) > max_per_class:
                p_order = np.argsort(probs[phish_cand])[-max_per_class:]
                phish_cand = phish_cand[p_order]

            sel = np.concatenate([benign_cand, phish_cand])
            if len(sel) > 0:
                X_pseudo_list.append(X_stream.iloc[sel])
                y_pseudo_list.append(np.concatenate([
                    np.zeros(len(benign_cand), dtype=int),
                    np.ones(len(phish_cand), dtype=int)
                ]))
                w_pseudo_list.append(np.full(len(sel), self.pseudo_weight))

        n_pseudo = sum(len(x) for x in X_pseudo_list)

        if self.strategy == "uncertainty_sliding":
            X_train_next = X_queried
            y_train_next = y_queried
            w_train_next = w_queried
            new_model = self._build_base_model()
            new_model.fit(X_train_next, y_train_next)
            self.model = new_model

        elif self.strategy in ("random_cumulative", "uncertainty_cumulative"):
            self.history_X = pd.concat([self.history_X, X_queried], ignore_index=True)
            self.history_y = np.concatenate([self.history_y, y_queried])
            X_train_next = self.history_X
            y_train_next = self.history_y
            new_model = self._build_base_model()
            new_model.fit(X_train_next, y_train_next)
            self.model = new_model

        elif self.strategy == "naive_pseudo":
            buf_X, buf_y = self.replay_buffer.get_buffer()
            train_X_parts = [X_queried]
            train_y_parts = [y_queried]
            train_w_parts = [w_queried]
            if buf_X is not None:
                train_X_parts.append(buf_X)
                train_y_parts.append(buf_y)
                train_w_parts.append(np.ones(len(buf_X)))
            if n_pseudo > 0:
                train_X_parts.extend(X_pseudo_list)
                train_y_parts.extend(y_pseudo_list)
                train_w_parts.extend(w_pseudo_list)

            X_train_next = pd.concat(train_X_parts, ignore_index=True)
            y_train_next = np.concatenate(train_y_parts)
            w_train_next = np.concatenate(train_w_parts)

            new_model = self._build_base_model()
            self._fit_model(new_model, X_train_next, y_train_next, sample_weight=w_train_next)
            self.model = new_model
            self.replay_buffer.add_samples(
                X_queried,
                y_queried,
                np.zeros(len(X_queried), dtype=int)
            )

        elif self.strategy == "uniguard_acl":
            buf_X, buf_y = self.replay_buffer.get_buffer()
            train_X_parts = [X_queried]
            train_y_parts = [y_queried]
            train_w_parts = [w_queried]
            if buf_X is not None:
                train_X_parts.append(buf_X)
                train_y_parts.append(buf_y)
                train_w_parts.append(np.ones(len(buf_X)))
            if n_pseudo > 0:
                train_X_parts.extend(X_pseudo_list)
                train_y_parts.extend(y_pseudo_list)
                train_w_parts.extend(w_pseudo_list)

            X_train_next = pd.concat(train_X_parts, ignore_index=True)
            y_train_next = np.concatenate(train_y_parts)
            w_train_next = np.concatenate(train_w_parts)

            new_model = self._build_base_model(incremental_rounds=200)
            self._fit_model(new_model, X_train_next, y_train_next, sample_weight=w_train_next)
            self.model = new_model

            rare_flag_queried = (gate_queried == 1).astype(int)
            self.replay_buffer.add_samples(X_queried, y_queried, rare_flag_queried, seed_benign_anchors=False)

        log_entry = {
            "window_id": window_id,
            "strategy": self.strategy,
            **metrics,
            "queried_labels": int(len(X_queried)),
            "pseudo_labels": int(n_pseudo),
            "conflicts_caught": int(conflicts_caught),
            "train_pool_size": int(len(X_train_next))
        }
        self.logs.append(log_entry)
        return log_entry
