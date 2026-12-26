"""
Gerçek zamanlı tahmin ve uyarı (alert) modülü.
İçerik Modeli (SQLi/XSS) ve Davranış Modelini (Dirb/4xx hızı) birlikte çalıştırır.
"""

from pathlib import Path
from typing import Optional

import pandas as pd

from src.data_loader import parse_access_log_line
from src.feature_extractor import (
    BEHAVIOR_FEATURE_COLUMNS,
    BehaviorFeatureTracker,
    extract_content_features,
)
from src.model import AnomalyDetectorModel


class WebAnomalyPredictor:
    """Gelen her HTTP log satırını iki Isolation Forest modeliyle anlık değerlendirir."""

    def __init__(
        self,
        content_model_path: str | Path = "models/content_model.joblib",
        behavior_model_path: str | Path = "models/behavior_model.joblib",
        content_threshold: float = 0.0,
        behavior_threshold: float = -0.06,
        window_seconds: int = 10,
        alert_log_path: str | Path = "data/logs/alerts.log",
    ):
        self.content_model = AnomalyDetectorModel.load(content_model_path)
        self.behavior_model = AnomalyDetectorModel.load(behavior_model_path)
        self.content_threshold = content_threshold
        self.behavior_threshold = behavior_threshold
        self.behavior_tracker = BehaviorFeatureTracker(window_seconds=window_seconds)
        self.alert_log_path = Path(alert_log_path)
        self.alert_log_path.parent.mkdir(parents=True, exist_ok=True)

    def evaluate_log_line(self, line: str) -> Optional[dict]:
        """Tek bir Apache/Nginx log satırını ayrıştırır, skorlar ve sonucu döndürür."""
        record = parse_access_log_line(line)
        if record is None:
            return None

        # 1) İçerik analizi (1 satırlık DataFrame -> CSIC 2010 modeli)
        req_df = pd.DataFrame([record])
        X_content = extract_content_features(req_df)
        content_score = float(self.content_model.anomaly_scores(X_content)[0])
        content_alert = content_score < self.content_threshold

        # 2) Davranış analizi (IP rate + status -> Davranış modeli)
        beh_dict = self.behavior_tracker.update_and_extract(record)
        X_behavior = pd.DataFrame([beh_dict], columns=BEHAVIOR_FEATURE_COLUMNS)
        behavior_score = float(self.behavior_model.anomaly_scores(X_behavior)[0])
        behavior_alert = behavior_score < self.behavior_threshold

        is_anomaly = content_alert or behavior_alert

        if content_alert and behavior_alert:
            reason = "İçerik + Davranış Anomalisi (SQLi/XSS + Tarama)"
        elif content_alert:
            reason = "İçerik Anomalisi (SQLi / XSS Şüphesi)"
        elif behavior_alert:
            reason = "Davranış Anomalisi (Dizin Tarama / Yüksek 4xx Hızı)"
        else:
            reason = "Normal"

        result = {
            **record,
            "request_rate": beh_dict["request_rate"],
            "error_4xx_rate": beh_dict["error_4xx_rate"],
            "content_score": content_score,
            "behavior_score": behavior_score,
            "is_anomaly": is_anomaly,
            "reason": reason,
        }

        if is_anomaly:
            self._write_alert(result)

        return result

    def _write_alert(self, res: dict) -> None:
        """Şüpheli isteği alerts.log dosyasına kalıcı olarak kaydeder."""
        alert_line = (
            f"[ALERT] [{res['timestamp']}] IP={res['ip']} | {res['reason']} | "
            f"C_Skor={res['content_score']:+.4f} B_Skor={res['behavior_score']:+.4f} | "
            f"Rate={res['request_rate']} (4xx={res['error_4xx_rate']}) | "
            f"{res['method']} {res['url']} -> {res['status']}\n"
        )
        with open(self.alert_log_path, "a", encoding="utf-8") as f:
            f.write(alert_line)