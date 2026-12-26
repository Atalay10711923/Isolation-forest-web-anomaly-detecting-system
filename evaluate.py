"""
Model değerlendirme modülü.
Eğitimde kullanılmayan test verisi üzerinde farklı eşik değerleri (threshold) için
Precision, Recall, F1-Score ve False Positive Rate (FPR) metriklerini hesaplar.
"""

import pandas as pd
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split

from src.data_loader import load_csic_dataset
from src.feature_extractor import extract_content_features
from src.model import AnomalyDetectorModel

from datetime import datetime, timedelta, timezone

from src.log_simulator import (
    DIRB_PATHS,
    NORMAL_PATHS,
    SQLI_PAYLOADS,
    XSS_PAYLOADS,
    format_log_line,
)
from src.predictor import WebAnomalyPredictor

DATA_PATH = "data/raw/csic_database.csv"
MODEL_PATH = "models/content_model.joblib"


def evaluate_at_threshold(y_true, scores, threshold: float) -> dict:
    """Belirli bir eşik değerine göre tüm başarı metriklerini hesaplar."""
    y_pred = (scores < threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()

    precision = precision_score(y_true, y_pred, zero_division=0)
    recall = recall_score(y_true, y_pred, zero_division=0)
    f1 = f1_score(y_true, y_pred, zero_division=0)
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    return {
        "threshold": threshold,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": fpr,
        "tp": int(tp),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
    }


def main():
    print("[1/3] Test verisi hazırlanıyor...")
    df = load_csic_dataset(DATA_PATH)

        # Eğitimde kullanılan satırları hariç tut: sadece GÖRÜLMEMİŞ %20 normal + kalan anomaliler
    normal_df = df[df["label"] == 0]
    anomaly_df = df[df["label"] == 1]
    _, test_normal = train_test_split(normal_df, test_size=0.2, random_state=42)
    _, test_anom = train_test_split(anomaly_df, train_size=1500, random_state=42)

    test_df = pd.concat([test_normal, test_anom], ignore_index=True)
    y_true = test_df["label"].values
    print(f"      Test seti: {len(test_normal)} Normal + {len(test_anom)} Anomali = {len(test_df)} istek")

    
    print("[2/3] Öznitelikler çıkarılıyor ve model yükleniyor...")
    X_test = extract_content_features(test_df)
    model = AnomalyDetectorModel.load(MODEL_PATH)
    scores = model.anomaly_scores(X_test)

    print("[3/3] Farklı eşik değerleri (Threshold) karşılaştırılıyor:\n")
    thresholds = [-0.02, 0.00, 0.03, 0.06, 0.09, 0.12]

    header = f"{'Eşik':>7} | {'Precision':>9} | {'Recall':>8} | {'F1-Score':>8} | {'FPR':>8} | {'TP':>6} | {'FP':>5} | {'FN':>6}"
    print(header)
    print("-" * len(header))

    results = []
    for th in thresholds:
        res = evaluate_at_threshold(y_true, scores, th)
        results.append(res)
        print(
            f"{res['threshold']:>+7.2f} | "
            f"{res['precision']:>9.4f} | "
            f"{res['recall']:>8.4f} | "
            f"{res['f1']:>8.4f} | "
            f"{res['fpr']:>8.4f} | "
            f"{res['tp']:>6d} | "
            f"{res['fp']:>5d} | "
            f"{res['fn']:>6d}"
        )

    best = max(results, key=lambda r: r["f1"])
    print("\n--- En İyi F1 Skoru Özeti ---")
    print(f"Önerilen Eşik (Threshold) : {best['threshold']:+.2f}")
    print(f"Precision                 : {best['precision']:.4f}")
    print(f"Recall (Yakalama Oranı)   : {best['recall']:.4f}")
    print(f"F1-Score                  : {best['f1']:.4f}")
    print(f"False Positive Rate (FPR) : {best['fpr']:.4f} ({best['fp']} yanlış alarm / {best['fp'] + best['tn']} normal)")


def evaluate_attack_scenarios():
    """SQLi, Dizin Tarama (Dirb) ve XSS senaryolarında tespit başarısını ölçer."""
    print("\n" + "=" * 65)
    print("SALDIRI SENARYOLARI DOĞRULAMA TESTİ (Normal + SQLi + Dirb + XSS)")
    print("=" * 65)

    predictor = WebAnomalyPredictor(
        content_threshold=0.0,
        behavior_threshold=-0.06,
        alert_log_path="data/logs/eval_alerts.log",
    )

    tz = timezone(timedelta(hours=3))
    t = datetime(2026, 12, 26, 15, 0, 0, tzinfo=tz)

    # (senaryo_adı, gerçek_etiket, log_satırı)
    cases: list[tuple[str, int, str]] = []

    # 1) Normal trafik (10 normal istek + normal bir kullanıcının 1 tekil 404 kırık link tıklaması)
    for i, path in enumerate(NORMAL_PATHS):
        t += timedelta(seconds=2)
        cases.append(("Normal", 0, format_log_line(f"192.168.1.{10 + (i % 4)}", t, "GET", path, 200, 3500)))
    t += timedelta(seconds=2)
    cases.append(("Normal (Tekil 404)", 0, format_log_line("192.168.1.99", t, "GET", "/favicon.ico", 404, 162)))

    # 2) Senaryo A: SQL Injection
    for payload in SQLI_PAYLOADS:
        t += timedelta(seconds=1)
        cases.append(("SQL Injection (SQLi)", 1, format_log_line("10.0.0.50", t, "GET", payload, 500, 512)))

    # 3) Senaryo B: Dizin Tarama (Dirb) - kısa sürede 15 istek
    for path in DIRB_PATHS:
        t += timedelta(milliseconds=150)
        status = 403 if path in ("/config.php", "/.env", "/.git/config") else 404
        cases.append(("Dizin Tarama (Dirb)", 1, format_log_line("10.0.0.77", t, "GET", path, status, 162)))

    # 4) Senaryo C: XSS
    for payload in XSS_PAYLOADS:
        t += timedelta(seconds=1)
        cases.append(("XSS", 1, format_log_line("10.0.0.66", t, "GET", payload, 200, 2048)))

    y_true, y_pred = [], []
    stats: dict[str, list[int]] = {}  # senaryo -> [tespit_edilen, toplam]

    for name, label, line in cases:
        res = predictor.evaluate_log_line(line)
        pred = 1 if (res and res["is_anomaly"]) else 0
        y_true.append(label)
        y_pred.append(pred)

        if name not in stats:
            stats[name] = [0, 0]
        stats[name][0] += pred
        stats[name][1] += 1

    print(f"\n{'Senaryo':<24} | {'Alarm / Toplam':>14} | {'Oran':>8} | Durum")
    print("-" * 65)
    for name, (caught, total) in stats.items():
        ratio = caught / total
        if name.startswith("Normal"):
            status_txt = "TEMİZ (0 Yanlış Alarm)" if caught == 0 else f"{caught} Yanlış Alarm"
        else:
            status_txt = "YAKALANDI" if caught > 0 else "KAÇIRILDI"
        print(f"{name:<24} | {caught:>6d} / {total:<5d} | {ratio:>7.1%} | {status_txt}")

    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    print("\n--- Senaryo Testi Genel Metrikleri ---")
    print(f"Precision : {precision_score(y_true, y_pred, zero_division=0):.4f}")
    print(f"Recall    : {recall_score(y_true, y_pred, zero_division=0):.4f}")
    print(f"F1-Score  : {f1_score(y_true, y_pred, zero_division=0):.4f}")
    print(f"FPR       : {fp / (fp + tn):.4f} (TP={tp}, FP={fp}, TN={tn}, FN={fn})")

if __name__ == "__main__":
    main()
    evaluate_attack_scenarios()