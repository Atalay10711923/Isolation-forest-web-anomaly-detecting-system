"""
Öznitelik çıkarma (Feature Engineering) modülü — V2.
- extract_content_features: HTTP istek içeriğinden (URL, body, metod) sayısal özellik üretir.
- BehaviorFeatureTracker: Access log akışından IP bazlı istek sıklığı (rate) ve durum kodu özellikleri üretir.
"""

import re
from collections import defaultdict, deque
from datetime import datetime
from urllib.parse import unquote

import pandas as pd

# Yüksek riskli özel karakterler (~ yedek dosya taraması dahil)
SPECIAL_CHARS = {"'", '"', "<", ">", ";", "(", ")", "{", "}", "*", "|", "\\", "~"}
HEX_ENCODED_PATTERN = re.compile(r"%[0-9a-fA-F]{2}")

# Uygulama katmanı saldırılarında sık geçen anahtar kalıplar (küçük harf)
SUSPICIOUS_KEYWORDS = (
    "select", "union", "drop", "insert", "delete", "update",
    "script", "alert", "onerror", "onload", "javascript:",
    "passwd", "etc/", "or '1'='1", "or 1=1", "iframe", "eval(", "exec(",
)

CONTENT_FEATURE_COLUMNS = [
    "total_length",
    "special_char_count",
    "param_slash_count",
    "encoded_char_count",
    "special_char_ratio",
    "suspicious_keyword_count",
    "param_count",
    "is_GET",
    "is_POST",
    "is_PUT",
]

BEHAVIOR_FEATURE_COLUMNS = [
    "status_code",
    "response_size",
    "request_rate",
    "error_4xx_rate",
    "error_ratio",
]


def _extract_single_content(method: str, url: str, body: str) -> dict:
    """Tek bir HTTP isteğinden içerik özniteliklerini hesaplar."""
    raw_url = str(url) if url is not None else ""
    raw_body = str(body) if body is not None else ""
    raw_combined = raw_url + raw_body

    # %27 -> ', %3C -> <, %2F -> / gibi URL-encoded gizlemeleri çöz
    decoded_combined = unquote(raw_combined)
    decoded_lower = decoded_combined.lower()

    total_len = len(raw_url) + len(raw_body)

    # Riskli özel karakterler + SQL yorumu (--) + dizin atlama (..)
    special_count = sum(1 for ch in decoded_combined if ch in SPECIAL_CHARS)
    special_count += decoded_combined.count("--") * 2
    special_count += decoded_combined.count("..") * 2

    # Sadece query + body içindeki (decode edilmiş) '/' sayısı (path'teki '/' normaldir)
    query_part = raw_url.split("?", 1)[1] if "?" in raw_url else ""
    decoded_params = unquote(query_part + "&" + raw_body)
    param_slash_count = decoded_params.count("/")

    encoded_count = len(HEX_ENCODED_PATTERN.findall(raw_combined))
    special_ratio = (special_count + param_slash_count) / (total_len + 1)
    keyword_count = sum(decoded_lower.count(kw) for kw in SUSPICIOUS_KEYWORDS)
    param_count = query_part.count("=") + raw_body.count("=")

    method_upper = str(method).upper().strip()
    return {
        "total_length": total_len,
        "special_char_count": special_count,
        "param_slash_count": param_slash_count,
        "encoded_char_count": encoded_count,
        "special_char_ratio": round(special_ratio, 6),
        "suspicious_keyword_count": keyword_count,
        "param_count": param_count,
        "is_GET": 1 if method_upper == "GET" else 0,
        "is_POST": 1 if method_upper == "POST" else 0,
        "is_PUT": 1 if method_upper == "PUT" else 0,
    }

def extract_content_features(df: pd.DataFrame) -> pd.DataFrame:
    """Bir DataFrame (veya 1 satırlık canlı istek) için içerik öznitelik matrisini döndürür."""
    rows = [
        _extract_single_content(m, u, b)
        for m, u, b in zip(df["method"], df["url"], df["body"])
    ]
    return pd.DataFrame(rows, columns=CONTENT_FEATURE_COLUMNS)

def _parse_log_timestamp(ts_str: str) -> float:
    """Apache/Nginx zaman damgasını saniye cinsinden Unix zamanına çevirir."""
    try:
        dt = datetime.strptime(ts_str, "%d/%b/%Y:%H:%M:%S %z")
        return dt.timestamp()
    except (ValueError, TypeError):
        return datetime.now().timestamp()

class BehaviorFeatureTracker:
    """
    Her IP adresinin son `window_seconds` saniyedeki istek ve 4xx hata
    sıklığını (rate) kayan zaman penceresi ile takip eder.
    """

    def __init__(self, window_seconds: int = 10):
        self.window_seconds = window_seconds
        self._ip_requests: dict[str, deque] = defaultdict(deque)
        self._ip_errors: dict[str, deque] = defaultdict(deque)

    def update_and_extract(self, record: dict) -> dict:
        """Tek bir ayrıştırılmış access log kaydını işler ve davranış özelliklerini döndürür."""
        ip = record.get("ip", "0.0.0.0")
        status = int(record.get("status", 200))
        size = int(record.get("size", 0))
        now = _parse_log_timestamp(record.get("timestamp", ""))
        cutoff = now - self.window_seconds

        # Eski kayıtları zaman penceresinden düşür
        req_q = self._ip_requests[ip]
        req_q.append(now)
        while req_q and req_q[0] < cutoff:
            req_q.popleft()

        err_q = self._ip_errors[ip]
        if status in (401, 403, 404):
            err_q.append(now)
        while err_q and err_q[0] < cutoff:
            err_q.popleft()

        rate = len(req_q)
        err_rate = len(err_q)
        err_ratio = err_rate / rate if rate > 0 else 0.0

        return {
            "status_code": status,
            "response_size": size,
            "request_rate": rate,
            "error_4xx_rate": err_rate,
            "error_ratio": round(err_ratio, 6),
        }

    def extract_batch(self, df: pd.DataFrame) -> pd.DataFrame:
        """Toplu bir access log DataFrame'i için davranış öznitelik matrisini döndürür."""
        rows = [self.update_and_extract(rec) for rec in df.to_dict("records")]
        return pd.DataFrame(rows, columns=BEHAVIOR_FEATURE_COLUMNS)


