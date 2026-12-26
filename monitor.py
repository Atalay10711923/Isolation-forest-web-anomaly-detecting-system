"""
Gerçek zamanlı HTTP access log izleyici (tail -f mantığı).
Yeni gelen her log satırını WebAnomalyPredictor ile değerlendirir.
"""

import time
from pathlib import Path

from src.predictor import WebAnomalyPredictor

LOG_PATH = Path("data/logs/access.log")
RED = "\033[91m"
GREEN = "\033[92m"
RESET = "\033[0m"


def follow_log(log_path: Path):
    """Dosyanın sonuna yeni eklenen satırları anlık (generator olarak) üretir."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.touch(exist_ok=True)

    with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
        f.seek(0, 2)  # Dosyanın en sonuna git (sadece yeni gelenleri dinle)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.1)
                continue
            yield line


def main():
    predictor = WebAnomalyPredictor()
    print(f"=== Canlı Web Anomali İzleyici Başlatıldı ===")
    print(f"İzlenen dosya : {LOG_PATH}")
    print(f"Uyarı kaydı   : {predictor.alert_log_path}")
    print("Durdurmak için Ctrl+C tuşlarına basın.\n")

    total = 0
    anomalies = 0

    try:
        for line in follow_log(LOG_PATH):
            res = predictor.evaluate_log_line(line)
            if res is None:
                continue

            total += 1
            if res["is_anomaly"]:
                anomalies += 1
                print(
                    f"{RED}[ALERT]{RESET} IP={res['ip']:<13} | {res['reason']}\n"
                    f"        C_Skor={res['content_score']:+.4f} | B_Skor={res['behavior_score']:+.4f} | "
                    f"Rate={res['request_rate']} (4xx={res['error_4xx_rate']}) | "
                    f"{res['method']} {res['url']} ({res['status']})"
                )
            else:
                print(
                    f"{GREEN}[OK]   {RESET} IP={res['ip']:<13} | "
                    f"C_Skor={res['content_score']:+.4f} | B_Skor={res['behavior_score']:+.4f} | "
                    f"{res['method']} {res['url']} ({res['status']})"
                )
    except KeyboardInterrupt:
        print("\n=== İzleme Durduruldu ===")
        print(f"Toplam İstek : {total}")
        print(f"Normal       : {total - anomalies}")
        print(f"Anomali      : {anomalies}")


if __name__ == "__main__":
    main()