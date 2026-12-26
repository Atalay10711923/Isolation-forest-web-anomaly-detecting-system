
"genel model eğitimi için burası gerekli"
import pandas as pd
from sklearn.model_selection import train_test_split
"isolation forest için"
from src.data_loader import load_csic_dataset
from src.feature_extractor import extract_content_features
from src.model import AnomalyDetectorModel
"davranış modeli için :"
from src.data_loader import load_access_log, load_csic_dataset
from src.feature_extractor import BehaviorFeatureTracker, extract_content_features
from src.log_simulator import generate_training_logs

DATA_PATH = "data/raw/csic_database.csv"
MODEL_PATH = "models/content_model.joblib"


def main():
    print("[1/4] CSIC 2010 veri seti yükleniyor...")
    df = load_csic_dataset(DATA_PATH)

        # Normal web trafiği ağırlıklı eğitim seti (%95 Normal + %5 Anomali)
    normal_df = df[df["label"] == 0]
    anomaly_df = df[df["label"] == 1]

    train_normal, _ = train_test_split(normal_df, test_size=0.2, random_state=42)
    train_anom, _ = train_test_split(anomaly_df, train_size=1500, random_state=42)
    train_df = pd.concat([train_normal, train_anom], ignore_index=True)
    print(f"      Eğitim seti: {len(train_normal)} Normal + {len(train_anom)} Anomali = {len(train_df)}")

    print("[2/4] Öznitelikler (Feature Engineering) çıkarılıyor...")
    X_train = extract_content_features(train_df)

    print("[3/4] Isolation Forest modeli eğitiliyor...")
    model = AnomalyDetectorModel(n_estimators=200, contamination=0.05, random_state=42)
    model.fit(X_train)

    print(f"[4/4] Model kaydediliyor -> {MODEL_PATH}")
    model.save(MODEL_PATH)
    print("Eğitim tamamlandı!\n")

    # Hızlı canlı doğrulama: 1 Normal, 1 SQLi, 1 XSS isteğini modele soralım
    ornekler = pd.DataFrame([
        {"method": "GET", "url": "/tienda1/index.jsp", "body": ""},
        {"method": "GET", "url": "/urun.php?id=1' OR '1'='1'--", "body": ""},
        {"method": "GET", "url": "/arama.php?q=<script>alert(1)</script>", "body": ""},
    ])
    X_ornek = extract_content_features(ornekler)
    skorlar = model.anomaly_scores(X_ornek)
    tahminler = model.predict(X_ornek, threshold=0.0)

    print("--- Hızlı Kontrol ---")
    for url, skor, tahmin in zip(ornekler["url"], skorlar, tahminler):
        durum = "ANOMALİ (SALDIRI)" if tahmin == 1 else "Normal"
        print(f"Skor: {skor:+.4f} | Tahmin: {durum:<17} | URL: {url}")


BEHAVIOR_MODEL_PATH = "models/behavior_model.joblib"


def train_behavior_model():
    print("\n--- Davranış Modeli (Dirb / Rate) Eğitimi ---")
    log_path = generate_training_logs(dirb_burst_count=35)
    log_df = load_access_log(log_path)

    tracker = BehaviorFeatureTracker(window_seconds=10)
    X_behavior = tracker.extract_batch(log_df)

    behavior_model = AnomalyDetectorModel(n_estimators=200, contamination=0.05, random_state=42)
    behavior_model.fit(X_behavior)
    behavior_model.save(BEHAVIOR_MODEL_PATH)
    print(f"Davranış modeli kaydedildi -> {BEHAVIOR_MODEL_PATH}")

    # Hızlı Dirb kontrolü
    test_behavior = pd.DataFrame([
        {"status_code": 200, "response_size": 4200, "request_rate": 2, "error_4xx_rate": 0, "error_ratio": 0.0},
        {"status_code": 404, "response_size": 162, "request_rate": 15, "error_4xx_rate": 14, "error_ratio": 0.93},
    ])
    for etiket, skor, tahmin in zip(
        ["Normal Gezinme", "Dirb Tarama"],
        behavior_model.anomaly_scores(test_behavior),
        behavior_model.predict(test_behavior, threshold=0.0),
    ):
        durum = "ANOMALİ (SALDIRI)" if tahmin == 1 else "Normal"
        print(f"Skor: {skor:+.4f} | Tahmin: {durum:<17} | Senaryo: {etiket}")

if __name__ == "__main__":
    main()
    train_behavior_model()