"""
Canlı doğrulama için hafif yerel HTTP web sunucusu (http://127.0.0.1:8080).
Gelen her gerçek HTTP isteğini Apache/Nginx Combined Log Formatında
data/logs/access.log dosyasına kaydeder.
"""

from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

LOG_PATH = Path("data/logs/access.log")
TZ = timezone(timedelta(hours=3))

VALID_PATHS = {"/", "/index.html", "/urunler.php", "/arama.php", "/hakkimizda.html", "/giris.php"}
FORBIDDEN_PATHS = {"/config.php", "/.env", "/.git/config"}


class DemoWebHandler(BaseHTTPRequestHandler):
    def _handle_request(self, method: str) -> None:
        parsed_path = urlparse(self.path).path

        if parsed_path in FORBIDDEN_PATHS:
            status = 403
            body = b"<h1>403 Forbidden</h1>"
        elif parsed_path in VALID_PATHS:
            status = 200
            body = f"<h1>Demo Web Sunucusu</h1><p>Istek alindi: {self.path}</p>".encode("utf-8")
        else:
            status = 404
            body = b"<h1>404 Not Found</h1>"

        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

        # Apache/Nginx Combined Log Formatında access.log'a yaz
        ts = datetime.now(TZ).strftime("%d/%b/%Y:%H:%M:%S %z")
        ua = self.headers.get("User-Agent", "-")
        log_line = (
            f'{self.client_address[0]} - - [{ts}] '
            f'"{method} {self.path} HTTP/1.1" {status} {len(body)} "-" "{ua}"\n'
        )
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(log_line)
            f.flush()

    def do_GET(self) -> None:
        self._handle_request("GET")

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", 0))
        if length > 0:
            self.rfile.read(length)
        self._handle_request("POST")

    def log_message(self, format: str, *args) -> None:
        # Varsayılan stderr çıktısını sustur, log dosyasını kendimiz yazıyoruz
        return


def main():
    host, port = "127.0.0.1", 8080
    server = ThreadingHTTPServer((host, port), DemoWebHandler)
    print(f"=== Yerel Test Web Sunucusu Çalışıyor: http://{host}:{port} ===")
    print(f"Log dosyası: {LOG_PATH}")
    print("Durdurmak için Ctrl+C tuşlarına basın.\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nSunucu kapatıldı.")
        server.server_close()


if __name__ == "__main__":
    main()