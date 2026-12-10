import json
from datetime import datetime
from pathlib import Path

import matplotlib
matplotlib.use("Agg")  # GUI açmadan doğrudan PNG kaydetmek için
import matplotlib.pyplot as plt

BASE_DIR = Path(__file__).resolve().parent.parent
REPORTS_DIR = BASE_DIR / "reports"
CHARTS_DIR = REPORTS_DIR / "charts"


def load_json(filepath: Path) -> dict:
    with filepath.open("r", encoding="utf-8") as f:
        return json.load(f)


def plot_password_risk_distribution(audit_data: dict, output_path: Path) -> None:
    """SMB hesaplarının parola risk seviyesi dağılımını çubuk grafik olarak kaydeder."""
    dist = audit_data["summary"]["risk_distribution"]
    levels = ["KRİTİK", "YÜKSEK", "ORTA", "DÜŞÜK"]
    counts = [dist.get(lvl, 0) for lvl in levels]
    colors = ["#d62728", "#ff7f0e", "#f1c40f", "#2ca02c"]

    fig, ax = plt.subplots(figsize=(8, 4.8))
    bars = ax.bar(levels, counts, color=colors, width=0.55, edgecolor="#222222", linewidth=0.8)

    for bar, count in zip(bars, counts):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height() + 0.3,
            f"{count}",
            ha="center",
            va="bottom",
            fontsize=11,
            fontweight="bold",
        )

    ax.set_title("SMB Hesapları Parola Risk Seviyesi Dağılımı", fontsize=13, fontweight="bold", pad=12)
    ax.set_xlabel("Risk Seviyesi", fontsize=11)
    ax.set_ylabel("Hesap Sayısı", fontsize=11)
    ax.set_ylim(0, max(counts) + 3)
    ax.grid(axis="y", linestyle="--", alpha=0.4)

    plt.tight_layout()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    plt.savefig(output_path, dpi=150)
    plt.close(fig)


def plot_hourly_failed_logins(log_data: dict, output_path: Path) -> None:
    """Event ID 4625 başarısız girişlerinin saatlik dağılımını çizer."""
    hourly = log_data["summary"]["hourly_distribution"]
    hours = list(hourly.keys())
    counts = list(hourly.values())

    fig, ax = plt.subplots(figsize=(10, 4.8))
    ax.plot(hours, counts, marker="o", linewidth=2.2, color="#1f77b4", markersize=6)
    ax.fill_between(hours, counts, color="#1f77b4", alpha=0.15)

    for idx, val in enumerate(counts):
        if val >= 8:
            ax.annotate(
                str(val),
                (hours[idx], val),
                textcoords="offset points",
                xytext=(0, 8),
                ha="center",
                fontsize=9,
                fontweight="bold",
                color="#b22222",
            )

    ax.set_title("Saatlik Başarısız SMB Giriş Denemeleri (Event ID 4625)", fontsize=13, fontweight="bold", pad=12)
    ax.set_xlabel("Saat Aralığı", fontsize=11)
    ax.set_ylabel("Başarısız Deneme Sayısı", fontsize=11)
    ax.tick_params(axis="x", rotation=45)
    ax.grid(True, linestyle="--", alpha=0.4)

    plt.tight_layout()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    plt.savefig(output_path, dpi=150)
    plt.close(fig)


def plot_top_source_ips(log_data: dict, output_path: Path) -> None:
    """En çok başarısız giriş üreten kaynak IP adreslerini yatay çubuk grafik olarak çizer."""
    top_ips = log_data["summary"]["top_source_ips"]
    ips = [item[0] for item in top_ips][::-1]
    counts = [item[1] for item in top_ips][::-1]

    fig, ax = plt.subplots(figsize=(8.5, 4.8))
    bars = ax.barh(ips, counts, color="#8c564b", edgecolor="#222222", linewidth=0.8)

    for bar, count in zip(bars, counts):
        ax.text(
            bar.get_width() + 0.5,
            bar.get_y() + bar.get_height() / 2,
            f"{count}",
            va="center",
            fontsize=10,
            fontweight="bold",
        )

    ax.set_title("En Yoğun Başarısız SMB Girişi Üreten Kaynak IP Adresleri", fontsize=13, fontweight="bold", pad=12)
    ax.set_xlabel("Başarısız Deneme Sayısı", fontsize=11)
    ax.set_ylabel("Kaynak IP", fontsize=11)
    ax.set_xlim(0, max(counts) + 6)
    ax.grid(axis="x", linestyle="--", alpha=0.4)

    plt.tight_layout()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    plt.savefig(output_path, dpi=150)
    plt.close(fig)


def build_markdown_report(audit_data: dict, log_data: dict, output_path: Path) -> None:
    """Denetim bulgularını ve koruyucu SMB politika matrisini Markdown raporu olarak yazar."""
    ps = audit_data["summary"]
    ls = log_data["summary"]
    det = log_data["detections"]
    sim = log_data["lockout_policy_simulation"]
    overlap = log_data["targeted_weak_accounts"]

    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M")

    lines = [
        "# SMB Parola Politikası ve Hesap Güvenliği Denetim Raporu",
        "",
        f"**Rapor Tarihi:** {generated_at}  ",
        "**Kapsam:** Sentetik SMB (Server Message Block / Port 445) hesaplarının çevrimdışı parola politikası denetimi ve Event ID 4625 başarısız giriş günlüklerinin analizi.",
        "",
        "---",
        "",
        "## 1. Yönetici Özeti",
        "",
        "| Metrik | Değer |",
        "| :--- | :--- |",
        f"| Denetlenen Toplam SMB Hesabı | **{ps['total_accounts']}** |",
        f"| Parola Politikasına Uyumlu Hesap | **{ps['compliant_accounts']} (%{ps['compliance_rate_pct']})** |",
        f"| Kritik / Yüksek Riskli Hesap Sayısı | **{ps['risk_distribution']['KRİTİK']} Kritik, {ps['risk_distribution']['YÜKSEK']} Yüksek** |",
        f"| Ortalama Parola Entropisi | **{ps['average_pool_entropy_bits']} bit** |",
        f"| İncelenen Başarısız Giriş Olayı (Event ID 4625) | **{ls['total_failed_events']}** |",
        f"| Tespit Edilen Saldırı / Anomali Türü | **Brute-Force, Password Spraying, User Enumeration, SMBv1/NTLMv1** |",
        f"| Hem Zayıf Parolalı Hem Saldırıya Uğrayan Hesap | **{len(overlap)} hesap** |",
        "",
        "---",
        "",
        "## 2. Çevrimdışı Parola Politikası Denetim Bulguları",
        "",
        "![Parola Risk Dağılımı](charts/password_risk_distribution.png)",
        "",
        "### En Sık Görülen Politika İhlalleri",
        "",
        "| Politika İhlali | Etkilenen Hesap Sayısı |",
        "| :--- | :---: |",
    ]

    for violation, count in ps["top_violations"]:
        lines.append(f"| {violation} | {count} |")

    lines.extend([
        "",
        "### En Yüksek Riskli İlk 10 SMB Hesabı",
        "",
        "| Hesap Adı | Tür | Departman | SMB Paylaşımı | Uzunluk | Entropi (bit) | Risk Skoru | Seviye |",
        "| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :---: |",
    ])

    for acc in audit_data["accounts"][:10]:
        lines.append(
            f"| `{acc['username']}` | {acc['account_type']} | {acc['department']} | "
            f"`{acc['smb_share']}` | {acc['password_length']} | {acc['pool_entropy']} | "
            f"**{acc['risk_score']}/100** | **{acc['risk_level']}** |"
        )

    lines.extend([
        "",
        "---",
        "",
        "## 3. Başarısız Giriş Günlükleri (Event ID 4625) Analizi",
        "",
        "![Saatlik Başarısız Girişler](charts/hourly_failed_logins.png)",
        "",
        "![En Yoğun Kaynak IP'ler](charts/top_source_ips.png)",
        "",
        "### Tespit Edilen Saldırı ve Anomaliler",
        "",
    ])

    for bf in det["brute_force"]:
        lines.append(
            f"- **Brute-Force Saldırısı (`{bf['severity']}`):** `{bf['source_ip']}` ({bf['source_workstation']}) "
            f"kaynağından `{bf['target_username']}` hesabına (`{bf['target_share']}`) "
            f"**{bf['total_attempts']} deneme** tespit edildi ({bf['first_seen']} – {bf['last_seen']})."
        )

    for sp in det["password_spraying"]:
        lines.append(
            f"- **Password Spraying Saldırısı (`{sp['severity']}`):** `{sp['source_ip']}` ({sp['source_workstation']}) "
            f"kaynağından **{sp['unique_accounts_targeted']} farklı geçerli hesaba** toplam "
            f"**{sp['total_attempts']} deneme** (hesap başına ortalama {sp['avg_attempts_per_account']}) yapıldı."
        )

    for en in det["user_enumeration"]:
        lines.append(
            f"- **Kullanıcı Adı Keşfi / Enumeration (`{en['severity']}`):** `{en['source_ip']}` kaynağından "
            f"`{en['target_share']}` üzerinden **{en['invalid_usernames_tried']} geçersiz kullanıcı adına** "
            f"`0xC0000064 (STATUS_NO_SUCH_USER)` hatası üreten tarama tespit edildi."
        )

    lp = det["legacy_protocol_usage"]
    lines.append(
        f"- **Güvensiz Eski Protokol Kullanımı:** `{', '.join(lp['source_ips'])}` IP adresinden "
        f"`{', '.join(lp['protocols_seen'])}` kullanılarak **{lp['total_legacy_attempts']}** oturum denemesi yapıldı "
        f"(Hedefler: `{', '.join(lp['targeted_accounts'])}`)."
    )
    lines.append(
        f"- **Mesai Dışı Aktivite:** Çalışma saatleri dışında (19:00–08:00) toplam "
        f"**{det['off_hours_activity']['total_off_hours_attempts']}** başarısız giriş kaydedildi."
    )

    lines.extend([
        "",
        "### Hesap Kilitleme (Account Lockout) Politika Simülasyonu",
        "",
        f"- **Simüle Edilen Politika:** {sim['observation_window_minutes']} dakika içinde **{sim['policy_threshold']} başarısız deneme** sonrası geçici hesap kilitleme.",
        f"- **Engellenecek Ek Deneme Sayısı:** **{sim['attempts_blocked_by_policy']}** / {sim['total_wrong_password_attempts']} yanlış parola denemesi.",
        f"- **Kilitlenecek Hesaplar:** `{', '.join(sim['accounts_that_would_lock']) if sim['accounts_that_would_lock'] else 'Yok'}`",
        f"- **Kritik Gözlem:** {sim['spraying_bypass_note']}",
        "",
        "---",
        "",
        "## 4. Çapraz Risk Korelasyonu (Acil Müdahale Gerektiren Hesaplar)",
        "",
        "Aşağıdaki hesaplar hem çevrimdışı parola denetiminde **KRİTİK/YÜKSEK** risk almış hem de loglarda aktif saldırı hedefi olmuştur:",
        "",
        "| Hesap Adı | Hesap Türü | Parola Risk Skoru | Risk Seviyesi | Başarısız Giriş Sayısı |",
        "| :--- | :--- | :---: | :---: | :---: |",
    ])

    for item in overlap[:10]:
        lines.append(
            f"| `{item['username']}` | {item['account_type']} | "
            f"{item['password_risk_score']}/100 | **{item['password_risk_level']}** | {item['failed_login_attempts']} |"
        )

    lines.extend([
        "",
        "---",
        "",
        "## 5. Koruyucu Politika Değerlendirmesi ve SMB Sertleştirme Önerileri",
        "",
        "| Tespit Edilen Risk | Koruyucu Politika / Kontrol | Teknik Uygulama (Windows GPO / Linux Samba) | Beklenen Etki |",
        "| :--- | :--- | :--- | :--- |",
        "| Kısa, sözlük tabanlı ve kurumsal kalıplı parolalar | **Güçlü Parola ve Kara Liste Politikası** (NIST SP 800-63B) | Minimum 12 karakter (admin/servis için 14+), parola karmaşıklığı, yasaklı parola filtresi (`Azure AD Password Protection` / Samba `check password script`) | Çevrimdışı NTLMv2 kırma ve Password Spraying başarısını kökten azaltır |",
        "| Tek hesaba yoğun Brute-Force (`Administrator`) | **Account Lockout Policy** + Ayrıcalıklı Hesap Koruması | GPO: `Account lockout threshold = 5`, `duration = 15 min`, `reset = 15 min`; yerleşik `Administrator` hesabını yeniden adlandırma | Brute-Force saldırılarını ilk 5 denemede keser |",
        "| Çoklu hesaba Password Spraying & Enumeration | **IP Hız Sınırlama, SIEM Korelasyonu ve Ağ Segmentasyonu** | Event ID `4625` (Logon Type 3) ve `4740` için SIEM korelasyon kuralı; TCP/445 portunun sadece yetkili iç VLAN'lara açılması | Lockout eşiğini aşmayan düşük frekanslı saldırıları IP bazında durdurur |",
        "| `SMBv1` ve `NTLMv1` kullanımı | **Protokol Sertleştirme (SMBv3 + Kerberos/NTLMv2)** | Windows: `Disable-WindowsOptionalFeature -FeatureName SMB1Protocol`, GPO `LmCompatibilityLevel = 5`; Samba: `server min protocol = SMB3`, `ntlm auth = disabled` | Pass-the-Hash, NTLM Relay ve SMBv1 zafiyetlerini (EternalBlue) ortadan kaldırır |",
        "| `guest` ve süresiz (`Password Never Expires`) servis hesapları | **En Az Ayrıcalık ve Hesap Hijyeni** | `Guest` hesabını devre dışı bırakma, anonim `IPC$` erişimini kapatma (`RestrictAnonymous = 2`), servis hesapları için **gMSA** (Group Managed Service Accounts) kullanımı | Yetkisiz paylaşım erişimini ve eski servis parolalarının istismarını önler |",
        "| Ağ trafiğinde kimlik bilgisi dinleme riski | **SMB İmzalama ve Şifreleme** | GPO / Samba: `RequireSecuritySignature = 1` ve SMBv3 `EncryptData = $true` | Ortadaki adam (MitM) ve oturum ele geçirme saldırılarını engeller |",
        "",
    ])

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines), encoding="utf-8")


def generate_full_report(
    audit_data: dict | None = None,
    log_data: dict | None = None,
) -> Path:
    """Tüm grafikleri ve nihai Markdown raporunu üretir."""
    audit_data = audit_data or load_json(REPORTS_DIR / "password_audit_results.json")
    log_data = log_data or load_json(REPORTS_DIR / "log_analysis_results.json")

    plot_password_risk_distribution(audit_data, CHARTS_DIR / "password_risk_distribution.png")
    plot_hourly_failed_logins(log_data, CHARTS_DIR / "hourly_failed_logins.png")
    plot_top_source_ips(log_data, CHARTS_DIR / "top_source_ips.png")

    report_path = REPORTS_DIR / "audit_report.md"
    build_markdown_report(audit_data, log_data, report_path)
    return report_path


def main():
    report_path = generate_full_report()
    print(f"[OK] 3 analiz grafiği oluşturuldu -> {CHARTS_DIR}")
    print(f"[OK] Otomatik denetim raporu oluşturuldu -> {report_path}")


if __name__ == "__main__":
    main()