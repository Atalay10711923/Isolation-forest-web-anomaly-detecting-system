Uygulama Katmanı Log Analizi ve Isolation Forest ile Anomali Tespiti

Web uygulamalarının HTTP erişim loglarını (Apache/Nginx Combined Log Format) ve HTTP istek içeriklerini Isolation Forest algoritmasıyla analiz ederek SQL Injection (SQLi), Cross-Site Scripting (XSS) ve Dizin Tarama (Directory Brute-Forcing / Dirb) saldırılarını gerçek zamanlı tespit eden modüler Python sistemi.

Proje Mimarisi:


src/data_loader.py: CSIC 2010 veri seti yükleme/temizleme ve Apache/Nginx log ayrıştırma (Regex Parser).
src/feature_extractor.py: HTTP içerik öznitelikleri (uzunluk, özel karakter, URL-encoding, şüpheli kalıplar, One-Hot metod) ve kayan zaman penceresi (sliding window) ile IP bazlı istek/4xx hız takibi.
src/model.py: StandardScaler + IsolationForest boru hattı (Pipeline), skorlama, eşik tabanlı tahmin ve .joblib kayıt/yükleme.
src/predictor.py: İçerik ve Davranış modellerini birlikte çalıştıran canlı tahmin ve alerts.log kayıt motoru.
src/log_simulator.py: Davranış modeli eğitim verisi üretici ve canlı Normal/SQLi/Dirb/XSS trafik simülatörü.
train.py: Her iki Isolation Forest modelini eğitir ve models/ altına kaydeder.
evaluate.py: CSIC 2010 eşik analizi (Precision, Recall, F1-Score, FPR) ve 3 saldırı senaryosu doğrulama testini çalıştırır.
monitor.py: data/logs/access.log dosyasını gerçek zamanlı (tail -f mantığıyla) izler ve alarmları ekrana/dosyaya yazar.
Kurulum
bash
python3 -m venv venv
source venv/bin/activate        # Fish için: source venv/bin/activate.fish
pip install -r requirements.txt

CSIC 2010 veri setini (csic_database.csv) data/raw/csic_database.csv konumuna yerleştirin.

Kullanım
Modelleri eğit:
bash
python train.py
Başarı metriklerini ve saldırı senaryolarını değerlendir:
bash
python evaluate.py
Canlı izleme (iki ayrı terminalde):
bash
- Terminal 1 (İzleyici):
python monitor.py
- Terminal 2 (Canlı trafik + saldırı simülasyonu):
python -m src.log_simulator