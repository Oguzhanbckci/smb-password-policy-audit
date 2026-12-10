"""
SMB Parola Politikası ve Hesap Güvenliği Denetim Aracı — Ana Komut Satırı Arayüzü (CLI).
Sentetik veri üretimini, çevrimdışı NTLM parola denetimini, çoklu politika karşılaştırmasını,
MITRE ATT&CK log analizini ve Markdown/HTML/CSV raporlamayı uçtan uca orkestre eder.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from src.data_generator import DATA_DIR, generate_failed_login_logs, generate_synthetic_passwords
from src.log_analyzer import run_log_analysis
from src.password_auditor import run_password_audit
from src.policy_evaluator import run_policy_comparison
from src.report_generator import generate_full_report


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="SMB Parola Politikası, NTLM Kırılma Direnci ve Event ID 4625 Güvenlik Denetim Aracı"
    )
    parser.add_argument(
        "--skip-generate",
        action="store_true",
        help="Yeni sentetik veri üretmek yerine data/ dizinindeki mevcut CSV ve JSON dosyalarını kullanır.",
    )
    parser.add_argument(
        "--accounts-file",
        type=Path,
        default=DATA_DIR / "synthetic_passwords.csv",
        help="Denetlenecek SMB hesapları CSV dosya yolu.",
    )
    parser.add_argument(
        "--logs-file",
        type=Path,
        default=DATA_DIR / "failed_login_logs.json",
        help="İncelenecek SMB güvenlik günlükleri JSON dosya yolu.",
    )
    parser.add_argument(
        "--no-html",
        action="store_true",
        help="Etkileşimli HTML SOC paneli üretimini devre dışı bırakır.",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    print("=" * 76)
    print("  SMB PAROLA POLİTİKASI VE HESAP GÜVENLİĞİ KAPSAMLI DENETİM PLATFORMU v2.0")
    print("=" * 76)

    # 1. Sentetik Veri Üretimi
    if not args.skip_generate:
        print("\n[1/5] Sentetik kurumsal SMB hesapları ve güvenlik günlükleri üretiliyor...")
        accounts = generate_synthetic_passwords(args.accounts_file)
        logs = generate_failed_login_logs(accounts, args.logs_file)
        print(f"      -> {len(accounts)} SMB hesabı ve {len(logs)} güvenlik olayı (4625/4740/4624) hazır.")
    else:
        print("\n[1/5] Mevcut veri dosyaları kullanılıyor (--skip-generate aktif).")

    # 2. Çevrimdışı Parola, Entropi ve NTLM Kırılma Direnci Denetimi
    print("\n[2/5] Çevrimdışı NTLM parola denetimi ve kırılma süresi analizi çalıştırılıyor...")
    audit_data = run_password_audit(accounts_path=args.accounts_file)
    ps = audit_data["summary"]
    print(
        f"      -> NIST/CIS Uyumluluk: %{ps['compliance_rate_pct']} ({ps['compliant_accounts']}/{ps['total_accounts']}) | "
        f"NTLM <1 dk Kırılabilir: {ps['ntlm_cracked_under_1_min_count']} hesap (%{ps['ntlm_cracked_under_1_min_pct']})"
    )
    print(
        f"      -> Klasik AD Kör Noktası: {ps['classic_ad_blind_spot_count']} hesap | "
        f"NTLM Hash Tekrar Kümesi: {ps['password_reuse_cluster_count']} küme"
    )

    # 3. Çoklu Politika Profili Karşılaştırması
    print("\n[3/5] Kurumsal parola politikası profilleri (Legacy vs Klasik AD vs NIST/CIS) karşılaştırılıyor...")
    policy_data = run_policy_comparison(audit_data, accounts_path=args.accounts_file)
    for prof in policy_data["profiles_evaluated"]:
        print(
            f"      -> {prof['profile_name']:<52}: Yakalama %{prof['weak_password_catch_rate_pct']:>5} | "
            f"Kör Nokta: {prof['escaped_weak_accounts_count']:>2} hesap"
        )

    # 4. Başarısız Giriş Günlükleri (4625/4740/4624) ve Savunma Simülasyonu
    print("\n[4/5] SMB kimlik doğrulama günlükleri ve 4 katmanlı savunma simülasyonu çalıştırılıyor...")
    log_data = run_log_analysis(logs_path=args.logs_file)
    det = log_data["detections"]
    print(
        f"      -> Brute-Force: {len(det['brute_force'])} | Tekil Spraying: {len(det['password_spraying'])} | "
        f"Dağıtık Spraying: {len(det['distributed_spraying'])} | Sızma (4624): {len(det['post_attack_compromises'])}"
    )

    # 5. Görsel Raporlama, CSV ve HTML SOC Paneli
    print("\n[5/5] 6 analiz grafiği, CSV bulguları, Markdown rapor ve HTML SOC paneli üretiliyor...")
    outputs = generate_full_report(
        audit_data=audit_data,
        policy_data=policy_data,
        log_data=log_data,
        generate_html=not args.no_html,
    )
    for key, path in outputs.items():
        print(f"      -> {key:<16}: {path}")

    print("\n" + "=" * 76)
    print("  DENETİM BAŞARIYLA TAMAMLANDI!")
    print("=" * 76)


if __name__ == "__main__":
    main()
