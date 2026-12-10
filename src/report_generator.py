"""
Kapsamlı Görsel Analiz (6 Grafik), Akademik Markdown Denetim Raporu, CSV Dışa Aktarımı
ve Etkileşimli HTML SOC Denetim Paneli (Dashboard) Üreticisi.
"""

from __future__ import annotations

import base64
import csv
import html
import json
from datetime import datetime
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

BASE_DIR = Path(__file__).resolve().parent.parent
REPORTS_DIR = BASE_DIR / "reports"
CHARTS_DIR = REPORTS_DIR / "charts"


def load_json(filepath: Path) -> dict:
    with filepath.open("r", encoding="utf-8") as f:
        return json.load(f)


def plot_password_risk_distribution(audit_data: dict, output_path: Path) -> None:
    """1. Grafik: SMB hesaplarının parola risk seviyesi dağılımı."""
    dist = audit_data["summary"]["risk_distribution"]
    levels = ["KRİTİK", "YÜKSEK", "ORTA", "DÜŞÜK"]
    counts = [dist.get(lvl, 0) for lvl in levels]
    colors = ["#dc2626", "#ea580c", "#eab308", "#16a34a"]

    fig, ax = plt.subplots(figsize=(8.2, 4.8))
    bars = ax.bar(levels, counts, color=colors, width=0.52, edgecolor="#1e293b", linewidth=0.9)

    total = max(audit_data["summary"]["total_accounts"], 1)
    for bar, count in zip(bars, counts):
        pct = (count / total) * 100
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height() + 0.8,
            f"{count} (%{pct:.1f})",
            ha="center",
            va="bottom",
            fontsize=10.5,
            fontweight="bold",
        )

    ax.set_title("SMB Hesapları Parola Risk Seviyesi Dağılımı (N=120)", fontsize=13, fontweight="bold", pad=12)
    ax.set_xlabel("Risk Seviyesi", fontsize=11)
    ax.set_ylabel("Hesap Sayısı", fontsize=11)
    ax.set_ylim(0, max(counts) + 8)
    ax.grid(axis="y", linestyle="--", alpha=0.35)

    plt.tight_layout()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    plt.savefig(output_path, dpi=150)
    plt.close(fig)


def plot_policy_comparison(policy_data: dict, output_path: Path) -> None:
    """2. Grafik: 3 Kurumsal Politika Profilinin Zayıf Parola Yakalama vs Kör Nokta Karşılaştırması."""
    profiles = policy_data["profiles_evaluated"]
    labels = ["Gevşek / Legacy\n(>=6 krk)", "Varsayılan AD\n(>=8 krk, 3 Sınıf)", "NIST & CIS SMB\n(>=12/15 + Kara Liste)"]
    catch_rates = [p["weak_password_catch_rate_pct"] for p in profiles]
    blind_spots = [p["escaped_weak_accounts_count"] for p in profiles]

    fig, ax1 = plt.subplots(figsize=(9, 5))
    x = range(len(labels))
    width = 0.36

    bars1 = ax1.bar(
        [i - width / 2 for i in x],
        catch_rates,
        width=width,
        color="#2563eb",
        edgecolor="#1e293b",
        label="Zayıf Parolaları Engelleme Oranı (%)",
    )
    ax1.set_ylabel("Engelleme Oranı (%)", fontsize=11, color="#1d4ed8")
    ax1.set_ylim(0, 118)
    ax1.set_xticks(list(x))
    ax1.set_xticklabels(labels, fontsize=10.5, fontweight="bold")
    ax1.grid(axis="y", linestyle="--", alpha=0.35)

    ax2 = ax1.twinx()
    bars2 = ax2.bar(
        [i + width / 2 for i in x],
        blind_spots,
        width=width,
        color="#e11d48",
        edgecolor="#1e293b",
        label="Gözden Kaçan Zayıf Hesap (Kör Nokta)",
    )
    ax2.set_ylabel("Gözden Kaçan Zayıf Hesap Sayısı", fontsize=11, color="#be123c")
    ax2.set_ylim(0, max(blind_spots) + 15)

    for b in bars1:
        ax1.text(
            b.get_x() + b.get_width() / 2,
            b.get_height() + 1.8,
            f"%{b.get_height():.1f}",
            ha="center",
            fontsize=10,
            fontweight="bold",
            color="#1e40af",
        )
    for b in bars2:
        ax2.text(
            b.get_x() + b.get_width() / 2,
            b.get_height() + 1.0,
            f"{int(b.get_height())} hesap",
            ha="center",
            fontsize=10,
            fontweight="bold",
            color="#9f1239",
        )

    lines1, labels1 = ax1.get_legend_handles_labels()
    lines2, labels2 = ax2.get_legend_handles_labels()
    ax1.legend(lines1 + lines2, labels1 + labels2, loc="upper center", frameon=True, fontsize=9.5)
    ax1.set_title("Kurumsal Parola Politikası Profillerinin Etkinlik Karşılaştırması", fontsize=13, fontweight="bold", pad=14)

    plt.tight_layout()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    plt.savefig(output_path, dpi=150)
    plt.close(fig)


def plot_entropy_vs_length(audit_data: dict, output_path: Path) -> None:
    """3. Grafik: Parola Uzunluğu vs. Etkin Entropi (bit) ve NIST 60-bit Güvenlik Eşiği."""
    accounts = audit_data["accounts"]
    role_styles = {
        "admin": ("#dc2626", "D", "Admin (Ayrıcalıklı)"),
        "service": ("#9333ea", "s", "Servis Hesabı"),
        "standard": ("#2563eb", "o", "Standart Kullanıcı"),
        "guest": ("#ea580c", "^", "Misafir / Varsayılan"),
    }

    fig, ax = plt.subplots(figsize=(9.2, 5.0))
    for role, (color, marker, label) in role_styles.items():
        subset = [a for a in accounts if a["account_type"] == role]
        if not subset:
            continue
        xs = [a["password_length"] for a in subset]
        ys = [a["effective_entropy"] for a in subset]
        ax.scatter(xs, ys, c=color, marker=marker, s=58, alpha=0.82, edgecolors="#0f172a", linewidth=0.6, label=label)

    ax.axhline(60, color="#16a34a", linestyle="--", linewidth=1.8, label="NIST/CIS Güvenli Entropi Eşiği (60 bit)")
    ax.axvline(12, color="#64748b", linestyle=":", linewidth=1.5, label="Min. Önerilen Uzunluk (12 Karakter)")

    ax.set_title("SMB Hesaplarında Parola Uzunluğu ve Etkin Entropi İlişkisi", fontsize=13, fontweight="bold", pad=12)
    ax.set_xlabel("Parola Uzunluğu (Karakter)", fontsize=11)
    ax.set_ylabel("Desen Cezalı Etkin Entropi (Bit)", fontsize=11)
    ax.grid(True, linestyle="--", alpha=0.35)
    ax.legend(loc="upper left", fontsize=9, frameon=True)

    plt.tight_layout()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    plt.savefig(output_path, dpi=150)
    plt.close(fig)


def plot_hourly_failed_logins(log_data: dict, output_path: Path) -> None:
    """4. Grafik: Saatlik Başarısız SMB Girişleri (Event ID 4625) Zaman Çizelgesi."""
    hourly = log_data["summary"]["hourly_distribution"]
    hours = list(hourly.keys())
    counts = list(hourly.values())

    fig, ax = plt.subplots(figsize=(10.2, 4.8))
    ax.plot(hours, counts, marker="o", linewidth=2.3, color="#0284c7", markersize=6)
    ax.fill_between(hours, counts, color="#0284c7", alpha=0.16)

    for idx, val in enumerate(counts):
        if val >= 18:
            ax.annotate(
                str(val),
                (hours[idx], val),
                textcoords="offset points",
                xytext=(0, 8),
                ha="center",
                fontsize=9.5,
                fontweight="bold",
                color="#b91c1c",
            )

    ax.set_title("Saatlik Başarısız SMB Giriş Denemeleri ve Saldırı Dalgaları (Event ID 4625)", fontsize=13, fontweight="bold", pad=12)
    ax.set_xlabel("Saat Aralığı (24 Saat)", fontsize=11)
    ax.set_ylabel("Başarısız Deneme Sayısı", fontsize=11)
    ax.tick_params(axis="x", rotation=45)
    ax.set_ylim(0, max(counts) + 16)
    ax.grid(True, linestyle="--", alpha=0.35)

    plt.tight_layout()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    plt.savefig(output_path, dpi=150)
    plt.close(fig)


def plot_top_source_ips(log_data: dict, output_path: Path) -> None:
    """5. Grafik: En Yoğun Başarısız SMB Girişi Üreten Kaynak IP Adresleri."""
    top_ips = log_data["summary"]["top_source_ips"]
    ips = [item[0] for item in top_ips][::-1]
    counts = [item[1] for item in top_ips][::-1]

    fig, ax = plt.subplots(figsize=(8.8, 4.8))
    bars = ax.barh(ips, counts, color="#7c3aed", edgecolor="#1e293b", linewidth=0.8)

    for bar, count in zip(bars, counts):
        ax.text(
            bar.get_width() + 1.0,
            bar.get_y() + bar.get_height() / 2,
            f"{count}",
            va="center",
            fontsize=10,
            fontweight="bold",
        )

    ax.set_title("En Yoğun Başarısız SMB Girişi Üreten Kaynak IP Adresleri", fontsize=13, fontweight="bold", pad=12)
    ax.set_xlabel("Başarısız Oturum Denemesi (Event ID 4625)", fontsize=11)
    ax.set_ylabel("Kaynak IP Adresi", fontsize=11)
    ax.set_xlim(0, max(counts) + 12)
    ax.grid(axis="x", linestyle="--", alpha=0.35)

    plt.tight_layout()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    plt.savefig(output_path, dpi=150)
    plt.close(fig)


def plot_defense_layers_effectiveness(log_data: dict, output_path: Path) -> None:
    """6. Grafik: 4 Katmanlı Savunma Simülasyonunun Saldırı ve Sızma Engelleme Etkinliği."""
    scenarios = log_data["defense_layer_simulation"]["scenarios"]
    short_names = [
        "1. Gevşek\nPolitika",
        "2. Klasik AD\n(Lockout 10/30)",
        "3. Sıkı Lockout\n(5/15) + SMBv3",
        "4. Tam Savunma\n(NIST + IP Ban)",
    ]
    traffic_blocked = [s["attack_traffic_blocked_pct"] for s in scenarios]
    breach_prevented = [s["compromise_prevention_pct"] for s in scenarios]

    fig, ax = plt.subplots(figsize=(9.2, 5.0))
    x = range(len(short_names))
    w = 0.36

    b1 = ax.bar(
        [i - w / 2 for i in x],
        traffic_blocked,
        width=w,
        color="#0ea5e9",
        edgecolor="#1e293b",
        label="Saldırı Trafiği Engelleme (%)",
    )
    b2 = ax.bar(
        [i + w / 2 for i in x],
        breach_prevented,
        width=w,
        color="#16a34a",
        edgecolor="#1e293b",
        label="Hesap Ele Geçirmeyi (4624) Önleme (%)",
    )

    for b in list(b1) + list(b2):
        ax.text(
            b.get_x() + b.get_width() / 2,
            b.get_height() + 1.5,
            f"%{b.get_height():.1f}",
            ha="center",
            fontsize=9.5,
            fontweight="bold",
        )

    ax.set_xticks(list(x))
    ax.set_xticklabels(short_names, fontsize=10, fontweight="bold")
    ax.set_ylim(0, 116)
    ax.set_ylabel("Koruma Etkinliği (%)", fontsize=11)
    ax.set_title("Koruyucu SMB Politikalarının Saldırı ve Sızma Önleme Simülasyonu", fontsize=13, fontweight="bold", pad=12)
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend(loc="upper left", frameon=True, fontsize=9.5)

    plt.tight_layout()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    plt.savefig(output_path, dpi=150)
    plt.close(fig)


def export_findings_csv(audit_data: dict, output_path: Path) -> None:
    """Tüm hesapların denetim bulgularını Excel/SIEM uyumlu CSV olarak dışa aktarır."""
    rows = []
    for acc in audit_data["accounts"]:
        rows.append({
            "account_id": acc["account_id"],
            "username": acc["username"],
            "account_type": acc["account_type"],
            "department": acc["department"],
            "smb_share": acc["smb_share"],
            "account_enabled": acc["account_enabled"],
            "password_length": acc["password_length"],
            "char_classes": acc["char_classes"],
            "pool_entropy_bits": acc["pool_entropy"],
            "effective_entropy_bits": acc["effective_entropy"],
            "ntlm_crack_estimate": acc["ntlm_crack_display"],
            "net_ntlmv2_crack_estimate": acc["net_ntlmv2_crack_display"],
            "passes_classic_ad": acc["passes_classic_ad_complexity"],
            "policy_compliant_nist": acc["policy_compliant"],
            "risk_score": acc["risk_score"],
            "risk_level": acc["risk_level"],
            "violation_count": len(acc["violations"]),
            "violations": " | ".join(acc["violations"]),
        })

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)


def build_markdown_report(
    audit_data: dict,
    policy_data: dict,
    log_data: dict,
    output_path: Path,
) -> None:
    """Akademik derinlikte Markdown SMB güvenlik denetim raporunu oluşturur."""
    ps = audit_data["summary"]
    ls = log_data["summary"]
    det = log_data["detections"]
    sim = log_data["defense_layer_simulation"]
    overlap = log_data["targeted_weak_accounts"]
    reuse_clusters = audit_data["ntlm_hash_reuse_clusters"]

    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M")

    lines = [
        "# SMB Parola Politikası ve Hesap Güvenliği Kapsamlı Denetim Raporu",
        "",
        f"**Rapor Tarihi:** {generated_at}  ",
        "**Denetim Kapsamı:** 120 kurumsal SMB (Server Message Block / TCP 445) hesabının çevrimdışı NTLM kırılma direnci analizi, 3 kurumsal politika profilinin karşılaştırmalı değerlendirmesi ve Windows Güvenlik Günlüklerinin (Event ID `4625`, `4740`, `4624`) MITRE ATT&CK çerçevesinde incelenmesi.",
        "",
        "---",
        "",
        "## 1. Yönetici Özeti (Executive Summary)",
        "",
        "| Denetim Metriği | Ölçülen Değer | Güvenlik Yorumu |",
        "| :--- | :--- | :--- |",
        f"| Denetlenen Toplam SMB Hesabı | **{ps['total_accounts']}** ({ps['enabled_accounts']} aktif, {ps['disabled_accounts']} pasif) | {ps['dormant_enabled_accounts']} aktif hesap >90 gündür atıl durumda |",
        f"| NIST SP 800-63B & CIS Uyumluluk Oranı | **{ps['compliant_accounts']} / {ps['total_accounts']} (%{ps['compliance_rate_pct']})** | Kurumsal parola hijyeni kritik eşiğin altında |",
        f"| Risk Seviyesi Dağılımı | **{ps['risk_distribution']['KRİTİK']} Kritik, {ps['risk_distribution']['YÜKSEK']} Yüksek**, {ps['risk_distribution']['ORTA']} Orta, {ps['risk_distribution']['DÜŞÜK']} Düşük | Ayrıcalıklı ve servis hesaplarında acil aksiyon gerekli |",
        f"| NTLM Hash'i < 1 Dakikada Kırılabilir Hesap | **{ps['ntlm_cracked_under_1_min_count']} hesap (%{ps['ntlm_cracked_under_1_min_pct']})** | Tek RTX 4090 GPU (120 GH/s) referans alınmıştır |",
        f"| **Klasik AD Kör Noktası** (8+ krk & 3 sınıfı geçip <1 dk kırılan) | **{ps['classic_ad_blind_spot_count']} hesap** | Sezonluk/kurumsal kalıplar (`Sirket2026!`) klasik politikayı atlatıyor |",
        f"| Parola Tekrar Kullanımı (Aynı NTLM Hash) | **{ps['password_reuse_cluster_count']} küme ({ps['password_reuse_affected_accounts']} hesap)** | Admin-Standart hesap parola paylaşımı (Pass-the-Hash riski!) |",
        f"| İncelenen Güvenlik Günlüğü (`4625`/`4740`/`4624`) | **{ls['total_security_events']} olay** ({ls['total_failed_events_4625']} başarısız) | 7 farklı tehdit ve anomali senaryosu incelendi |",
        f"| **Saldırı Sonrası Ele Geçirilen Hesap (`4625` → `4624`)** | **{ls['total_post_attack_compromises_4624']} hesap** | Password Spraying ile kilitlenmeden düşen zayıf hesaplar |",
        "",
        "---",
        "",
        "## 2. Çevrimdışı Parola Politikası ve NTLM Kırılma Direnci Analizi",
        "",
        "![Parola Risk Dağılımı](charts/password_risk_distribution.png)",
        "",
        "![Uzunluk ve Etkin Entropi](charts/entropy_vs_crack_time.png)",
        "",
        "### 2.1. Kurumsal Politika Profillerinin Karşılaştırması (Policy Evaluation)",
        "",
        "![Politika Karşılaştırması](charts/policy_comparison_chart.png)",
        "",
        "| Politika Profili | Uzunluk Kuralı | Lockout Kuralı | Politikayı Geçen Hesap | Zayıf Parola Yakalama (%) | Gözden Kaçan Zayıf Hesap (Kör Nokta) | Kabul Edilen Ort. Entropi |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]

    for p in policy_data["profiles_evaluated"]:
        lines.append(
            f"| **{p['profile_name']}** | {p['min_length_rule']} | {p['lockout_rule']} | "
            f"{p['accepted_accounts']} | **%{p['weak_password_catch_rate_pct']}** | "
            f"**{p['escaped_weak_accounts_count']}** | {p['avg_entropy_of_accepted_bits']} bit |"
        )

    lines.extend([
        "",
        "> **Akademik Bulgu (Klasik AD Kör Noktası):** Varsayılan Windows Active Directory karmaşıklık kuralı (en az 8 karakter ve büyük harf, küçük harf, rakam, sembol sınıflarından en az 3'ü) sızıntı sözlüğü kontrolü yapmadığı için `Sirket2026!`, `Finans2026!`, `Ankara06!` ve `P@ssw0rd123` gibi **"
        f"{ps['classic_ad_blind_spot_count']} zayıf parolayı güvenli kabul etmektedir**. Bu parolaların tamamı çevrimdışı NTLM kırma saldırısında **1 saniyenin altında** kırılmakta ve Password Spraying saldırısında hesapların ele geçirilmesine yol açmaktadır.",
        "",
        "### 2.2. NTLM Parola Özeti Tekrar Kullanımı (Pass-the-Hash & Yanal Hareket Riski)",
        "",
        "Windows NTLM (`MD4(UTF-16LE(parola))`) tuzsuz (*unsalted*) bir algoritma olduğundan aynı parolayı kullanan hesaplar birebir aynı NTLM özetini üretir:",
        "",
        "| NTLM Hash (MD4) | Ortak Kullanan Hesaplar | Hesap Türleri | Yetki Yükseltme / Yanal Hareket Riski |",
        "| :--- | :--- | :--- | :---: |",
    ])

    for cl in reuse_clusters:
        esc = "EVET (KRİTİK - Ayrıcalıklı/Standart Paylaşımı)" if cl["cross_privilege_escalation_risk"] else "Yatay Hareket (YÜKSEK)"
        lines.append(
            f"| `{cl['ntlm_hash']}` | `{', '.join(cl['usernames'])}` | {', '.join(cl['account_types'])} | **{esc}** |"
        )

    lines.extend([
        "",
        "### 2.3. En Sık Görülen Politika İhlalleri",
        "",
        "| Politika İhlali | Etkilenen Hesap Sayısı |",
        "| :--- | :---: |",
    ])
    for violation, count in ps["top_violations"]:
        lines.append(f"| {violation} | {count} |")

    lines.extend([
        "",
        "### 2.4. En Yüksek Riskli İlk 12 SMB Hesabı ve Kırılma Süreleri",
        "",
        "| Hesap Adı | Tür | Departman | Paylaşım | Uzn. | Etkin Entropi | NTLM Kırılma (120 GH/s) | Net-NTLMv2 Kırılma | Skor | Seviye |",
        "| :--- | :--- | :--- | :--- | :---: | :---: | :--- | :--- | :---: | :---: |",
    ])
    for acc in audit_data["accounts"][:12]:
        lines.append(
            f"| `{acc['username']}` | {acc['account_type']} | {acc['department']} | `{acc['smb_share']}` | "
            f"{acc['password_length']} | {acc['effective_entropy']} bit | {acc['ntlm_crack_display']} | "
            f"{acc['net_ntlmv2_crack_display']} | **{acc['risk_score']}/100** | **{acc['risk_level']}** |"
        )

    lines.extend([
        "",
        "---",
        "",
        "## 3. SMB Güvenlik Günlükleri (Event ID 4625 / 4740 / 4624) ve MITRE ATT&CK Analizi",
        "",
        "![Saatlik Başarısız Girişler](charts/hourly_failed_logins.png)",
        "",
        "![En Yoğun Kaynak IP'ler](charts/top_source_ips.png)",
        "",
        "### 3.1. MITRE ATT&CK Eşleştirmeli Saldırı Bulguları",
        "",
    ])

    for bf in det["brute_force"]:
        lines.append(
            f"- **[{bf['mitre_technique']}] Brute-Force (`{bf['severity']}`):** `{bf['source_ip']}` (`{bf['source_workstation']}`) "
            f"→ `{bf['target_username']}` (`{bf['target_share']}`) üzerinde **{bf['total_attempts']} deneme** "
            f"(Event 4740 kilitlenme: {bf['event_4740_lockouts']}, 0xC0000234 yanıtı: {bf['lockout_4625_hits']})."
        )

    for sp in det["password_spraying"]:
        lines.append(
            f"- **[{sp['mitre_technique']}] Tekil Password Spraying (`{sp['severity']}`):** `{sp['source_ip']}` (`{sp['source_workstation']}`) "
            f"→ **{sp['unique_accounts_targeted']} farklı hesaba** {sp['total_attempts']} düşük frekanslı deneme "
            f"(hesap başına ort. {sp['avg_attempts_per_account']} deneme — Lockout eşiğini tetiklemez!)."
        )

    for dsp in det["distributed_spraying"]:
        lines.append(
            f"- **[{dsp['mitre_technique']}] Dağıtık Çoklu-IP Password Spraying (`{dsp['severity']}`):** `{dsp['source_subnet']}` alt ağındaki "
            f"`{', '.join(dsp['participating_ips'])}` vekil düğümlerinden koordineli olarak **{dsp['unique_accounts_targeted']} hesaba** "
            f"{dsp['total_attempts']} deneme gerçekleştirildi."
        )

    for en in det["user_enumeration"]:
        lines.append(
            f"- **[{en['mitre_technique']}] IPC$ Null-Session & Kullanıcı Keşfi (`{en['severity']}`):** `{en['source_ip']}` kaynağından "
            f"**{en['null_session_attempts']} anonim `IPC$` yoklaması** (`0xC0000022`) ve **{en['invalid_usernames_tried']} geçersiz kullanıcı adı** (`0xC0000064`) tarandı."
        )

    for st in det["disabled_account_probing"]:
        lines.append(
            f"- **[{st['mitre_technique']}] Devre Dışı/Eski Hesap Yoklaması (`{st['severity']}`):** `{st['source_ip']}` üzerinden "
            f"işten ayrılmış veya süresi dolmuş `{', '.join(st['targeted_accounts'])}` hesaplarına **{st['total_attempts']}** sızıntı parola denemesi yapıldı."
        )

    lp = det["legacy_protocol_usage"]
    lines.append(
        f"- **[{lp['mitre_technique']}] Güvensiz Eski Protokol (`SMBv1 / NTLMv1`):** `{', '.join(lp['source_ips'])}` kaynağından gece mesai dışında "
        f"**{lp['total_legacy_attempts']}** adet `{', '.join(lp['protocols_seen'])}` oturum denemesi yakalandı."
    )

    lines.extend([
        "",
        "### 3.2. Saldırı Sonrası Başarılı Sızma Korelasyonu (`Event ID 4625` → `Event ID 4624`)",
        "",
        "Password Spraying dalgası sırasında hesap kilitleme eşiğine takılmadan **başarıyla ele geçirilen (compromised)** SMB hesapları:",
        "",
        "| Zaman Damgası | Saldırgan IP | Ele Geçirilen Hesap | Rol | Erişilen SMB Paylaşımı | Klasik AD Uyumlu muydu? | Parola Risk Skoru |",
        "| :--- | :--- | :--- | :--- | :--- | :---: | :---: |",
    ])

    for comp in det["post_attack_compromises"]:
        ad_flag = "Evet (Kör Nokta!)" if comp["passes_classic_ad"] else "Hayır"
        lines.append(
            f"| `{comp['timestamp']}` | `{comp['source_ip']}` | **`{comp['compromised_username']}`** | "
            f"{comp['account_type']} | `{comp['accessed_share']}` | {ad_flag} | **{comp['account_risk_score']}/100** |"
        )

    lines.extend([
        "",
        "---",
        "",
        "## 4. Çok Katmanlı Koruyucu Politika Simülasyonu (What-If Analizi)",
        "",
        "![Savunma Katmanları Simülasyonu](charts/defense_layers_effectiveness.png)",
        "",
        "| Savunma Katmanı / Politika Senaryosu | Engellenen Saldırı Trafiği | Saldırı Engelleme (%) | Kilitlenen Hesap | Yasaklanan Saldırgan IP | Gerçekleşen Sızma (`4624`) | Sızma Önleme (%) |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
    ])

    for sc in sim["scenarios"]:
        lines.append(
            f"| **{sc['layer_name']}** | {sc['blocked_attack_events']} / {sc['total_attack_events']} | "
            f"**%{sc['attack_traffic_blocked_pct']}** | {sc['locked_accounts_count']} | "
            f"{sc['banned_attacker_ips_count']} | **{sc['successful_compromises_remaining']}** | "
            f"**%{sc['compromise_prevention_pct']}** |"
        )

    lines.extend([
        "",
        f"> **Simülasyon Sonucu:** {sim['key_finding']}",
        "",
        "---",
        "",
        "## 5. Çapraz Risk Korelasyonu (Hem Zayıf Parolalı Hem Saldırı Hedefi Hesaplar)",
        "",
        "| Hesap Adı | Tür | Departman | Risk Skoru | NTLM Kırılma Süresi | Başarısız Giriş (4625) | Sızma Durumu (4624) |",
        "| :--- | :--- | :--- | :---: | :--- | :---: | :---: |",
    ])

    for item in overlap[:12]:
        breach_txt = "ELE GEÇİRİLDİ!" if item["was_compromised_4624"] else "Hedef Alındı"
        lines.append(
            f"| `{item['username']}` | {item['account_type']} | {item['department']} | "
            f"**{item['password_risk_score']}/100 ({item['password_risk_level']})** | {item['ntlm_crack_display']} | "
            f"{item['failed_login_attempts']} | **{breach_txt}** |"
        )

    lines.extend([
        "",
        "---",
        "",
        "## 6. SMB Sertleştirme ve Koruyucu Politika Uygulama Matrisi",
        "",
        "Projede yer alan hazır yapılandırma şablonları: `hardening/windows_smb_hardening.ps1`, `hardening/smb.conf.hardened` ve `hardening/sigma_smb_auth_attacks.yml`.",
        "",
        "| Tespit Edilen Zafiyet | Koruyucu Politika | Teknik Uygulama (Windows GPO / Samba) | Güvenlik Etkisi |",
        "| :--- | :--- | :--- | :--- |",
        "| Klasik AD politikasını aşan sezonluk parolalar (`Sirket2026!`) | **NIST SP 800-63B Uzunluk + Dinamik Kara Liste** | Min. 12 karakter (Admin/Servis 15+), `Azure AD Password Protection` / özel parola filtresi DLL | Çevrimdışı NTLM kırma ve Password Spraying başarısını ortadan kaldırır |",
        "| Admin ve standart hesap arası aynı NTLM hash kullanımı | **Hesap Ayrımı (Tiered Admin) & LAPS / gMSA** | Yöneticiler için ayrı `adm_` hesapları, yerel adminler için **Windows LAPS**, servisler için **gMSA** | Standart iş istasyonu ele geçirildiğinde Domain/SMB Admin'e Pass-the-Hash geçişini keser |",
        "| Tekil ve Dağıtık Password Spraying (`T1110.003`) | **Akıllı Lockout + IP/Alt Ağ Hız Sınırlama + MFA/IPsec** | GPO `Lockout = 5 / 15 dk` + Güvenlik duvarı/SOAR üzerinde Event ID `4625` IP/Subnet bloklama; yönetim paylaşımlarına IPsec/VPN zorunluluğu | Lockout altında kalan düşük hızlı parola püskürtme dalgalarını ağ katmanında durdurur |",
        "| `SMBv1`, `NTLMv1` ve SMB Signing eksikliği | **SMBv3 Zorunluluğu, NTLM Kısıtlama ve İmzalama** | `Disable-WindowsOptionalFeature SMB1Protocol`, `LmCompatibilityLevel = 5`, `RequireSecuritySignature = 1`, `EncryptData = $true` | EternalBlue, NTLM Relay (Responder/ntlmrelayx) ve MitM saldırılarını tamamen kapatır |",
        "| Anonim `IPC$` Null-Session ve Kullanıcı Keşfi | **Anonim Paylaşım Kısıtlaması & Ağ Segmentasyonu** | `RestrictAnonymous = 2`, `RestrictAnonymousSAM = 1`, `EveryoneIncludesAnonymous = 0`; TCP 445 portunun yalnızca yetkili VLAN'lara açılması | Saldırganın geçerli SMB kullanıcı listesini toplamasını (Enumeration) engeller |",
        "",
    ])

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines), encoding="utf-8")


def _encode_image_b64(img_path: Path) -> str:
    if not img_path.exists():
        return ""
    data = base64.b64encode(img_path.read_bytes()).decode("ascii")
    return f"data:image/png;base64,{data}"


def build_html_dashboard(
    audit_data: dict,
    policy_data: dict,
    log_data: dict,
    output_path: Path,
) -> None:
    """Grafikleri Base64 gömülü, arama/filtreleme destekli bağımsız HTML SOC Denetim Paneli üretir."""
    ps = audit_data["summary"]
    ls = log_data["summary"]
    det = log_data["detections"]
    sim = log_data["defense_layer_simulation"]
    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M")

    chart_files = {
        "risk": CHARTS_DIR / "password_risk_distribution.png",
        "policy": CHARTS_DIR / "policy_comparison_chart.png",
        "entropy": CHARTS_DIR / "entropy_vs_crack_time.png",
        "hourly": CHARTS_DIR / "hourly_failed_logins.png",
        "ips": CHARTS_DIR / "top_source_ips.png",
        "defense": CHARTS_DIR / "defense_layers_effectiveness.png",
    }
    imgs = {k: _encode_image_b64(v) for k, v in chart_files.items()}

    badge_colors = {
        "KRİTİK": "#ef4444",
        "YÜKSEK": "#f97316",
        "ORTA": "#eab308",
        "DÜŞÜK": "#22c55e",
    }

    account_rows_html = []
    for acc in audit_data["accounts"]:
        lvl = acc["risk_level"]
        b_col = badge_colors.get(lvl, "#64748b")
        viol_str = html.escape("; ".join(acc["violations"]) if acc["violations"] else "Uyumlu (İhlal Yok)")
        account_rows_html.append(
            f"<tr data-level='{lvl}' data-role='{html.escape(acc['account_type'])}'>"
            f"<td><code>{html.escape(acc['username'])}</code></td>"
            f"<td>{html.escape(acc['account_type'])}</td>"
            f"<td>{html.escape(acc['department'])}</td>"
            f"<td><code>{html.escape(acc['smb_share'])}</code></td>"
            f"<td>{acc['password_length']}</td>"
            f"<td>{acc['effective_entropy']} bit</td>"
            f"<td>{html.escape(acc['ntlm_crack_display'])}</td>"
            f"<td><strong>{acc['risk_score']}</strong></td>"
            f"<td><span class='badge' style='background:{b_col}'>{lvl}</span></td>"
            f"<td class='viol'>{viol_str}</td>"
            f"</tr>"
        )

    compromise_rows = []
    for c in det["post_attack_compromises"]:
        compromise_rows.append(
            f"<tr>"
            f"<td><code>{html.escape(c['timestamp'])}</code></td>"
            f"<td><code>{html.escape(c['source_ip'])}</code> ({html.escape(c['source_workstation'])})</td>"
            f"<td><strong><code>{html.escape(c['compromised_username'])}</code></strong></td>"
            f"<td>{html.escape(c['account_type'])}</td>"
            f"<td><code>{html.escape(c['accessed_share'])}</code></td>"
            f"<td>{'Evet (Kör Nokta)' if c['passes_classic_ad'] else 'Hayır'}</td>"
            f"<td><span class='badge' style='background:#ef4444'>{c['account_risk_score']}/100</span></td>"
            f"</tr>"
        )

    sim_rows = []
    for sc in sim["scenarios"]:
        sim_rows.append(
            f"<tr>"
            f"<td><strong>{html.escape(sc['layer_name'])}</strong></td>"
            f"<td>{sc['blocked_attack_events']} / {sc['total_attack_events']}</td>"
            f"<td><strong>%{sc['attack_traffic_blocked_pct']}</strong></td>"
            f"<td>{sc['locked_accounts_count']}</td>"
            f"<td>{sc['banned_attacker_ips_count']}</td>"
            f"<td><strong>{sc['successful_compromises_remaining']}</strong></td>"
            f"<td><span class='badge' style='background:{'#22c55e' if sc['compromise_prevention_pct']==100 else '#ef4444'}'>%{sc['compromise_prevention_pct']}</span></td>"
            f"</tr>"
        )

    html_doc = f"""<!DOCTYPE html>
<html lang="tr">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>SMB Parola Politikası ve Hesap Güvenliği SOC Denetim Paneli</title>
  <style>
    :root {{
      --bg: #0f172a;
      --card: #1e293b;
      --border: #334155;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --accent: #38bdf8;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }}
    header {{
      background: linear-gradient(135deg, #0f172a 0%, #1e3a8a 100%);
      padding: 28px 36px;
      border-bottom: 1px solid var(--border);
    }}
    header h1 {{ margin: 0 0 6px 0; font-size: 1.65rem; }}
    header p {{ margin: 0; color: #cbd5e1; font-size: 0.95rem; }}
    .container {{ max-width: 1380px; margin: 0 auto; padding: 26px 28px 60px; }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(205px, 1fr));
      gap: 16px;
      margin-bottom: 28px;
    }}
    .kpi {{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 18px 20px;
    }}
    .kpi .label {{ color: var(--muted); font-size: 0.83rem; text-transform: uppercase; letter-spacing: 0.04em; }}
    .kpi .value {{ font-size: 1.85rem; font-weight: 800; margin: 6px 0 2px; }}
    .kpi .sub {{ font-size: 0.82rem; color: #cbd5e1; }}
    .section {{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 22px 24px;
      margin-bottom: 26px;
    }}
    .section h2 {{
      margin-top: 0;
      font-size: 1.22rem;
      border-bottom: 1px solid var(--border);
      padding-bottom: 10px;
      color: var(--accent);
    }}
    .chart-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(420px, 1fr));
      gap: 20px;
    }}
    .chart-box {{
      background: #ffffff;
      border-radius: 10px;
      padding: 10px;
      text-align: center;
    }}
    .chart-box img {{ max-width: 100%; height: auto; border-radius: 6px; }}
    table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 0.88rem;
    }}
    th, td {{
      padding: 10px 12px;
      border-bottom: 1px solid var(--border);
      text-align: left;
    }}
    th {{ background: #0f172a; color: #cbd5e1; position: sticky; top: 0; }}
    tr:hover {{ background: rgba(56, 189, 248, 0.07); }}
    code {{
      background: rgba(15, 23, 42, 0.75);
      padding: 2px 6px;
      border-radius: 4px;
      color: #7dd3fc;
      font-size: 0.84rem;
    }}
    .badge {{
      display: inline-block;
      padding: 3px 9px;
      border-radius: 999px;
      font-weight: 700;
      font-size: 0.76rem;
      color: #fff;
    }}
    .controls {{
      display: flex;
      gap: 12px;
      flex-wrap: wrap;
      margin-bottom: 14px;
    }}
    input, select {{
      background: #0f172a;
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 8px 12px;
      font-size: 0.9rem;
    }}
    .table-scroll {{ max-height: 480px; overflow-y: auto; border: 1px solid var(--border); border-radius: 8px; }}
    .viol {{ color: #cbd5e1; font-size: 0.82rem; max-width: 360px; }}
    .alert-box {{
      background: rgba(239, 68, 68, 0.14);
      border-left: 4px solid #ef4444;
      padding: 12px 16px;
      border-radius: 6px;
      margin-bottom: 16px;
      font-size: 0.92rem;
    }}
  </style>
</head>
<body>
  <header>
    <h1>SMB Parola Politikası ve Hesap Güvenliği — SOC Denetim Paneli</h1>
    <p>Çevrimdışı NTLM Kırılma Direnci, Politika Profili Karşılaştırması ve Event ID 4625/4740/4624 MITRE ATT&amp;CK Analizi | Üretim: {generated_at}</p>
  </header>

  <div class="container">
    <div class="kpi-grid">
      <div class="kpi">
        <div class="label">Denetlenen SMB Hesabı</div>
        <div class="value">{ps['total_accounts']}</div>
        <div class="sub">{ps['enabled_accounts']} Aktif / {ps['dormant_enabled_accounts']} Atıl (&gt;90 gün)</div>
      </div>
      <div class="kpi">
        <div class="label">NIST/CIS Politika Uyumu</div>
        <div class="value" style="color:#38bdf8">%{ps['compliance_rate_pct']}</div>
        <div class="sub">{ps['compliant_accounts']} uyumlu / {ps['non_compliant_accounts']} ihlalli</div>
      </div>
      <div class="kpi">
        <div class="label">NTLM &lt; 1 Dk Kırılabilir</div>
        <div class="value" style="color:#ef4444">{ps['ntlm_cracked_under_1_min_count']} Hesap</div>
        <div class="sub">Toplamın %{ps['ntlm_cracked_under_1_min_pct']}'i (120 GH/s GPU)</div>
      </div>
      <div class="kpi">
        <div class="label">Klasik AD Kör Noktası</div>
        <div class="value" style="color:#f97316">{ps['classic_ad_blind_spot_count']} Hesap</div>
        <div class="sub">8+ krk &amp; 3 sınıfı geçip anında kırılan</div>
      </div>
      <div class="kpi">
        <div class="label">İncelenen SMB Günlüğü</div>
        <div class="value">{ls['total_security_events']}</div>
        <div class="sub">4625: {ls['total_failed_events_4625']} | 4740: {ls['total_lockout_events_4740']}</div>
      </div>
      <div class="kpi">
        <div class="label">Ele Geçirilen Hesap (4624)</div>
        <div class="value" style="color:#ef4444">{ls['total_post_attack_compromises_4624']}</div>
        <div class="sub">Password Spraying sonrası başarılı giriş</div>
      </div>
    </div>

    <div class="section">
      <h2>1. Görsel Analiz ve Politika Karşılaştırma Grafikleri</h2>
      <div class="chart-grid">
        <div class="chart-box"><img src="{imgs['risk']}" alt="Risk Dağılımı" /></div>
        <div class="chart-box"><img src="{imgs['policy']}" alt="Politika Karşılaştırması" /></div>
        <div class="chart-box"><img src="{imgs['entropy']}" alt="Entropi Analizi" /></div>
        <div class="chart-box"><img src="{imgs['defense']}" alt="Savunma Katmanları" /></div>
        <div class="chart-box"><img src="{imgs['hourly']}" alt="Saatlik Başarısız Girişler" /></div>
        <div class="chart-box"><img src="{imgs['ips']}" alt="En Yoğun Kaynak IP'ler" /></div>
      </div>
    </div>

    <div class="section">
      <h2>2. Saldırı Sonrası Başarılı Sızma Korelasyonu (Event ID 4625 &rarr; 4624)</h2>
      <div class="alert-box">
        <strong>Kritik SOC Uyarısı (MITRE T1110.003 &rarr; T1078):</strong> Tekil Password Spraying saldırganı (<code>10.0.50.23</code>), hesap kilitleme eşiğinin altında kalarak kurumsal sezonluk parola (<code>Sirket2026!</code>) kullanan 4 SMB hesabında başarılı oturum açmıştır.
      </div>
      <table>
        <thead>
          <tr>
            <th>Zaman</th><th>Saldırgan Kaynak</th><th>Ele Geçirilen Hesap</th><th>Hesap Türü</th><th>Erişilen SMB Paylaşımı</th><th>Klasik AD Geçiyor mu?</th><th>Parola Riski</th>
          </tr>
        </thead>
        <tbody>
          {''.join(compromise_rows)}
        </tbody>
      </table>
    </div>

    <div class="section">
      <h2>3. Çok Katmanlı Koruyucu Politika Simülasyonu (What-If Matrisi)</h2>
      <table>
        <thead>
          <tr>
            <th>Savunma Katmanı / Politika</th><th>Engellenen Olay</th><th>Saldırı Engelleme</th><th>Kilitlenen Hesap</th><th>Yasaklanan IP</th><th>Kalan Sızma (4624)</th><th>Sızma Önleme Başarısı</th>
          </tr>
        </thead>
        <tbody>
          {''.join(sim_rows)}
        </tbody>
      </table>
    </div>

    <div class="section">
      <h2>4. Tüm SMB Hesapları Çevrimdışı Denetim Tablosu (Aranabilir / Filtrelenebilir)</h2>
      <div class="controls">
        <input type="text" id="searchInput" placeholder="Kullanıcı adı, departman veya ihlal ara..." oninput="filterTable()" style="min-width:290px;" />
        <select id="levelFilter" onchange="filterTable()">
          <option value="ALL">Tüm Risk Seviyeleri</option>
          <option value="KRİTİK">Sadece KRİTİK</option>
          <option value="YÜKSEK">Sadece YÜKSEK</option>
          <option value="ORTA">Sadece ORTA</option>
          <option value="DÜŞÜK">Sadece DÜŞÜK</option>
        </select>
        <select id="roleFilter" onchange="filterTable()">
          <option value="ALL">Tüm Hesap Türleri</option>
          <option value="admin">Admin (Ayrıcalıklı)</option>
          <option value="service">Service (Servis)</option>
          <option value="standard">Standard (Kullanıcı)</option>
          <option value="guest">Guest (Misafir)</option>
        </select>
      </div>
      <div class="table-scroll">
        <table id="accountsTable">
          <thead>
            <tr>
              <th>Hesap</th><th>Tür</th><th>Departman</th><th>Paylaşım</th><th>Uzn.</th><th>Etkin Entropi</th><th>NTLM Kırılma</th><th>Skor</th><th>Seviye</th><th>Tespit Edilen Politika İhlalleri</th>
            </tr>
          </thead>
          <tbody>
            {''.join(account_rows_html)}
          </tbody>
        </table>
      </div>
    </div>
  </div>

  <script>
    function filterTable() {{
      const q = document.getElementById('searchInput').value.toLowerCase();
      const lvl = document.getElementById('levelFilter').value;
      const role = document.getElementById('roleFilter').value;
      const rows = document.querySelectorAll('#accountsTable tbody tr');
      rows.forEach(r => {{
        const textMatch = r.innerText.toLowerCase().includes(q);
        const lvlMatch = (lvl === 'ALL' || r.dataset.level === lvl);
        const roleMatch = (role === 'ALL' || r.dataset.role === role);
        r.style.display = (textMatch && lvlMatch && roleMatch) ? '' : 'none';
      }});
    }}
  </script>
</body>
</html>
"""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(html_doc, encoding="utf-8")


def generate_full_report(
    audit_data: dict | None = None,
    policy_data: dict | None = None,
    log_data: dict | None = None,
    generate_html: bool = True,
) -> dict[str, Path]:
    """6 grafiği, CSV dışa aktarımını, Markdown raporunu ve HTML SOC panelini üretir."""
    audit_data = audit_data or load_json(REPORTS_DIR / "password_audit_results.json")
    policy_data = policy_data or load_json(REPORTS_DIR / "policy_comparison_results.json")
    log_data = log_data or load_json(REPORTS_DIR / "log_analysis_results.json")

    plot_password_risk_distribution(audit_data, CHARTS_DIR / "password_risk_distribution.png")
    plot_policy_comparison(policy_data, CHARTS_DIR / "policy_comparison_chart.png")
    plot_entropy_vs_length(audit_data, CHARTS_DIR / "entropy_vs_crack_time.png")
    plot_hourly_failed_logins(log_data, CHARTS_DIR / "hourly_failed_logins.png")
    plot_top_source_ips(log_data, CHARTS_DIR / "top_source_ips.png")
    plot_defense_layers_effectiveness(log_data, CHARTS_DIR / "defense_layers_effectiveness.png")

    csv_path = REPORTS_DIR / "account_findings.csv"
    export_findings_csv(audit_data, csv_path)

    md_path = REPORTS_DIR / "audit_report.md"
    build_markdown_report(audit_data, policy_data, log_data, md_path)

    outputs = {
        "markdown_report": md_path,
        "csv_findings": csv_path,
        "charts_dir": CHARTS_DIR,
    }

    if generate_html:
        html_path = REPORTS_DIR / "audit_dashboard.html"
        build_html_dashboard(audit_data, policy_data, log_data, html_path)
        outputs["html_dashboard"] = html_path

    return outputs


def main() -> None:
    outputs = generate_full_report()
    print(f"[OK] 6 analiz grafiği üretildi  -> {outputs['charts_dir']}")
    print(f"[OK] CSV denetim bulguları      -> {outputs['csv_findings']}")
    print(f"[OK] Markdown denetim raporu    -> {outputs['markdown_report']}")
    if "html_dashboard" in outputs:
        print(f"[OK] Etkileşimli HTML SOC Paneli -> {outputs['html_dashboard']}")


if __name__ == "__main__":
    main()
