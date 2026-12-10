from pathlib import Path

from src.data_generator import DATA_DIR, generate_failed_login_logs, generate_synthetic_passwords
from src.log_analyzer import run_log_analysis
from src.password_auditor import run_password_audit
from src.report_generator import CHARTS_DIR, generate_full_report


def main():
    print("=" * 68)
    print("  SMB PAROLA POLİTİKASI VE HESAP GÜVENLİĞİ DENETİM ARACI")
    print("=" * 68)

    # 1. Sentetik veri üretimi
    print("\n[1/4] Sentetik SMB hesapları ve Event ID 4625 logları üretiliyor...")
    accounts = generate_synthetic_passwords(DATA_DIR / "synthetic_passwords.csv")
    logs = generate_failed_login_logs(accounts, DATA_DIR / "failed_login_logs.json")
    print(f"      -> {len(accounts)} hesap ve {len(logs)} başarısız giriş kaydı hazır.")

    # 2. Çevrimdışı parola politikası denetimi
    print("\n[2/4] Çevrimdışı parola politikası ve entropi denetimi çalıştırılıyor...")
    audit_data = run_password_audit()
    ps = audit_data["summary"]
    print(
        f"      -> Uyumluluk: %{ps['compliance_rate_pct']} | "
        f"Kritik: {ps['risk_distribution']['KRİTİK']}, "
        f"Yüksek: {ps['risk_distribution']['YÜKSEK']}"
    )

    # 3. Başarısız giriş günlükleri analizi
    print("\n[3/4] Başarısız SMB giriş günlükleri (Event ID 4625) analiz ediliyor...")
    log_data = run_log_analysis()
    det = log_data["detections"]
    print(
        f"      -> Brute-Force: {len(det['brute_force'])} | "
        f"Password Spraying: {len(det['password_spraying'])} | "
        f"Enumeration: {len(det['user_enumeration'])} | "
        f"SMBv1/NTLMv1: {det['legacy_protocol_usage']['total_legacy_attempts']}"
    )

    # 4. Grafikler ve Markdown rapor üretimi
    print("\n[4/4] Analiz grafikleri ve Markdown denetim raporu üretiliyor...")
    report_path = generate_full_report(audit_data, log_data)
    print(f"      -> Grafikler : {CHARTS_DIR}")
    print(f"      -> Rapor     : {report_path}")

    print("\n" + "=" * 68)
    print("  DENETİM TAMAMLANDI! Raporu incelemek için: reports/audit_report.md")
    print("=" * 68)


if __name__ == "__main__":
    main()