"""
Apache/Nginx Access Log simülatörü.
- generate_training_logs: Davranış (Rate/Status) Isolation Forest modeli için normal ağırlıklı log üretir.
- stream_live_logs: Canlı izleme testi için Normal, SQLi, Dirb ve XSS trafiğini access.log dosyasına akıtır.
"""

import random
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

NORMAL_PATHS = [
    "/",
    "/index.html",
    "/urunler.php?kategori=kitap",
    "/urunler.php?id=12",
    "/hakkimizda.html",
    "/iletisim.html",
    "/giris.php",
    "/assets/style.css",
    "/assets/app.js",
    "/arama.php?q=defter",
]

SQLI_PAYLOADS = [
    "/urun.php?id=1' OR '1'='1'--",
    "/haber.php?id=10 UNION SELECT username,password FROM users--",
    "/giris.php?user=admin'--&pass=123",
    "/urun.php?id=5; DROP TABLE users;--",
    "/arama.php?q=test%27%20OR%201%3D1--",
]

XSS_PAYLOADS = [
    "/arama.php?q=<script>alert(1)</script>",
    "/yorum.php?mesaj=%3Cscript%3Ealert('xss')%3C/script%3E",
    "/profil.php?ad=<img src=x onerror=alert(document.cookie)>",
    "/arama.php?q=<svg onload=alert(1)>",
    "/iletisim.php?konu=javascript:alert(1)",
]

DIRB_PATHS = [
    "/admin", "/administrator", "/backup.zip", "/config.php", "/.env",
    "/phpmyadmin", "/wp-login.php", "/db.sql", "/secret", "/panel",
    "/old", "/test", "/.git/config", "/server-status", "/api/debug",
]


def format_log_line(
    ip: str,
    dt: datetime,
    method: str,
    url: str,
    status: int,
    size: int,
    user_agent: str = "Mozilla/5.0",
) -> str:
    """Apache/Nginx Combined Log Format satırı üretir."""
    ts = dt.strftime("%d/%b/%Y:%H:%M:%S %z")
    return f'{ip} - - [{ts}] "{method} {url} HTTP/1.1" {status} {size} "-" "{user_agent}"'


def generate_training_logs(
    output_path: str | Path = "data/logs/behavior_train.log",
    normal_count: int = 1500,
    dirb_burst_count: int = 75,
    seed: int = 42,
) -> Path:
    """
    Davranış modeli eğitimi için ~%95 normal trafik + ~%5 dizin tarama (Dirb)
    içeren Apache/Nginx access log dosyası oluşturur.
    """
    rng = random.Random(seed)
    tz = timezone(timedelta(hours=3))
    start_time = datetime(2026, 12, 26, 10, 0, 0, tzinfo=tz)

    normal_ips = [f"192.168.1.{i}" for i in range(10, 35)]
    events: list[tuple[datetime, str]] = []

    # 1) Normal kullanıcı trafiği (15 dakika içine yayılmış)
    for _ in range(normal_count):
        offset_sec = rng.uniform(0, 900)
        dt = start_time + timedelta(seconds=offset_sec)
        ip = rng.choice(normal_ips)
        url = rng.choice(NORMAL_PATHS)
        status = rng.choices([200, 304, 404], weights=[93, 5, 2])[0]
        size = rng.randint(500, 15000) if status == 200 else rng.randint(150, 400)
        events.append((dt, format_log_line(ip, dt, "GET", url, status, size)))

    # 2) Az sayıda (~%5) Dirb tarama patlaması (aynı IP'den saniyeler içinde peş peşe 404/403)
    scanner_ips = ["10.0.0.88", "10.0.0.99"]
    for i in range(dirb_burst_count):
        burst_start = 200 if i < dirb_burst_count // 2 else 600
        dt = start_time + timedelta(seconds=burst_start + (i % 38) * 0.25)
        ip = scanner_ips[0] if i < dirb_burst_count // 2 else scanner_ips[1]
        url = rng.choice(DIRB_PATHS)
        status = rng.choices([404, 403], weights=[85, 15])[0]
        events.append((dt, format_log_line(ip, dt, "GET", url, status, 162, "DirBuster/1.0")))

    # Zamana göre sırala ve dosyaya yaz
    events.sort(key=lambda item: item[0])
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        for _, line in events:
            f.write(line + "\n")

    return output_path


def stream_live_logs(log_path: str | Path = "data/logs/access.log") -> None:
    """
    Canlı izleme testi için access.log dosyasına sırasıyla:
    Normal trafik -> SQLi -> Normal -> Dirb -> Normal -> XSS yazar.
    """
    log_path = Path(log_path)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    tz = timezone(timedelta(hours=3))

    def write_line(ip: str, method: str, url: str, status: int, size: int, ua: str = "Mozilla/5.0"):
        line = format_log_line(ip, datetime.now(tz), method, url, status, size, ua)
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(line + "\n")
            f.flush()

    print(f"[Simülatör] Canlı trafik başlatılıyor -> {log_path}\n")

    print(">>> 1. Normal kullanıcı trafiği gönderiliyor...")
    for path in NORMAL_PATHS[:5]:
        write_line("192.168.1.15", "GET", path, 200, random.randint(1200, 8000))
        time.sleep(0.5)

    print(">>> 2. SENARYO A: SQL Injection (SQLi) saldırıları gönderiliyor...")
    for payload in SQLI_PAYLOADS:
        write_line("10.0.0.50", "GET", payload, 500, 512, "sqlmap/1.7")
        time.sleep(0.6)

    print(">>> 3. Normal kullanıcı trafiği gönderiliyor...")
    for path in NORMAL_PATHS[5:8]:
        write_line("192.168.1.22", "GET", path, 200, random.randint(1200, 8000))
        time.sleep(0.5)

    print(">>> 4. SENARYO B: Dizin Tarama (Dirb) saldırısı gönderiliyor...")
    for path in DIRB_PATHS:
        status = 403 if path in ("/config.php", "/.env", "/.git/config") else 404
        write_line("10.0.0.77", "GET", path, status, 162, "gobuster/3.6")
        time.sleep(0.15)

    print(">>> 5. Normal kullanıcı trafiği gönderiliyor...")
    for path in NORMAL_PATHS[8:]:
        write_line("192.168.1.30", "GET", path, 200, random.randint(1200, 8000))
        time.sleep(0.5)

    print(">>> 6. SENARYO C: Cross-Site Scripting (XSS) saldırıları gönderiliyor...")
    for payload in XSS_PAYLOADS:
        write_line("10.0.0.66", "GET", payload, 200, 2048, "Mozilla/5.0")
        time.sleep(0.6)

    print("\n[Simülatör] Tüm senaryolar tamamlandı!")


if __name__ == "__main__":
    stream_live_logs()