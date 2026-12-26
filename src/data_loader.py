"""
Veri okuma ve log ayrıştırma (parsing) modülü.
- CSIC 2010 HTTP veri setini temizleyerek yükler.
- Apache/Nginx Combined Log Format satırlarını Regex ile ayrıştırır.
"""

import re
from pathlib import Path
from typing import Optional

import pandas as pd

# Apache / Nginx Combined Log Format için derlenmiş Regex kalıbı
# Not: (?P<url>.+?) kalıbı, saldırı URL'si içinde boşluk olsa bile HTTP/1.1'e kadar tamamını yakalar.
ACCESS_LOG_PATTERN = re.compile(
    r'(?P<ip>\S+) \S+ \S+ '
    r'\[(?P<timestamp>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<url>.+?) HTTP/\d\.\d" '
    r'(?P<status>\d+) (?P<size>\S+)'
)


def clean_url(raw_url: str) -> str:
    """CSIC 2010 URL'sinden 'http://host:port' ve sondaki 'HTTP/1.1' kısımlarını temizler."""
    if not isinstance(raw_url, str):
        return ""
    url = raw_url.strip()
    url = re.sub(r"\s+HTTP/\d\.\d$", "", url)   # Sondaki HTTP sürümünü sil
    url = re.sub(r"^https?://[^/]+", "", url)   # Baştaki http://localhost:8080 kısmını sil
    return url


def load_csic_dataset(csv_path: str | Path) -> pd.DataFrame:
    """CSIC 2010 CSV dosyasını okur ve temizlenmiş bir DataFrame döndürür."""
    df = pd.read_csv(csv_path)

    cleaned = pd.DataFrame({
        "method": df["Method"].fillna("GET").astype(str).str.upper().str.strip(),
        "url": df["URL"].fillna("").apply(clean_url),
        "body": df["content"].fillna("").astype(str),
        "label": df["classification"].astype(int),  # 0: Normal, 1: Anomali
    })
    return cleaned


def parse_access_log_line(line: str) -> Optional[dict]:
    """Tek bir Apache/Nginx access log satırını ayrıştırır; uymuyorsa None döner."""
    match = ACCESS_LOG_PATTERN.match(line.strip())
    if not match:
        return None

    data = match.groupdict()
    return {
        "ip": data["ip"],
        "timestamp": data["timestamp"],
        "method": data["method"].upper(),
        "url": data["url"],
        "status": int(data["status"]),
        "size": int(data["size"]) if data["size"].isdigit() else 0,
        "body": "",  # Standart access log'da POST body bulunmaz
    }


def load_access_log(log_path: str | Path) -> pd.DataFrame:
    """Tüm bir Apache/Nginx access log dosyasını okuyup DataFrame'e dönüştürür."""
    records = []
    with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            parsed = parse_access_log_line(line)
            if parsed is not None:
                records.append(parsed)
    return pd.DataFrame(records)