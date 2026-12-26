"""
Isolation Forest tabanlı anomali tespit modeli modülü.
Ölçekleme (StandardScaler) ve IsolationForest adımlarını tek bir Pipeline'da birleştirir.
"""

from pathlib import Path
from typing import Literal
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler


class AnomalyDetectorModel:
    """Ölçekleme + Isolation Forest kapsayıcı sınıfı."""

    def __init__(
        self,
        n_estimators: int = 200,
        contamination: float = 0.02,
        max_samples: int | float | Literal["auto"] = "auto",
        random_state: int = 42,
    ):
        self.pipeline = Pipeline([
            ("scaler", StandardScaler()),
            (
                "model",
                IsolationForest(
                    n_estimators=n_estimators,
                    contamination=contamination,
                    max_samples=max_samples,
                    random_state=random_state,
                    n_jobs=-1,  # Tüm işlemci çekirdeklerini kullan (hızlı eğitim)
                ),
            ),
        ])
        self.feature_columns: list[str] = []

    def fit(self, X: pd.DataFrame) -> "AnomalyDetectorModel":
        """Modeli verilen öznitelik matrisiyle (normal ağırlıklı veri) eğitir."""
        self.feature_columns = list(X.columns)
        self.pipeline.fit(X[self.feature_columns])
        return self

    def anomaly_scores(self, X: pd.DataFrame) -> np.ndarray:
        """
        Her istek için decision_function skorunu döndürür.
        Pozitif (> 0): Normal bölge | Negatif (< 0): Anomali bölgesi.
        """
        return self.pipeline.decision_function(X[self.feature_columns])

    def predict(self, X: pd.DataFrame, threshold: float = 0.0) -> np.ndarray:
        """
        Skoru `threshold` değerinin altında kalanları 1 (Anomali),
        üstünde veya eşit olanları 0 (Normal) olarak sınıflandırır.
        """
        scores = self.anomaly_scores(X)
        return (scores < threshold).astype(int)

    def save(self, model_path: str | Path) -> None:
        """Eğitilmiş modeli ve öznitelik sütun listesini diske kaydeder."""
        model_path = Path(model_path)
        model_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(
            {"pipeline": self.pipeline, "feature_columns": self.feature_columns},
            model_path,
        )

    @classmethod
    def load(cls, model_path: str | Path) -> "AnomalyDetectorModel":
        """Diskten daha önce eğitilmiş modeli geri yükler."""
        payload = joblib.load(model_path)
        instance = cls()
        instance.pipeline = payload["pipeline"]
        instance.feature_columns = payload["feature_columns"]
        return instance