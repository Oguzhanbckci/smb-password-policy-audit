# SMB Parola Politikası ve Hesap Güvenliği Denetim Platformu

![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-2563eb?logo=python&logoColor=white)
![Security Audit](https://img.shields.io/badge/Odak-SMB%20%26%20Active%20Directory%20G%C3%BCvenli%C4%9Fi-dc2626)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-T1110%20%7C%20T1087%20%7C%20T1078-7c3aed)
![Standards](https://img.shields.io/badge/Standartlar-NIST%20SP%20800--63B%20%26%20CIS-16a34a)

**Ağ ve Bilgi Güvenliği** dersi proje çalışması kapsamında geliştirilen bu platform; kurumsal **SMB (Server Message Block / Port 445)** dosya paylaşım ortamlarındaki **zayıf parola risklerini**, **NTLM özet (hash) kırılma direncini**, **kimlik doğrulama saldırılarını (Event ID 4625 / 4740 / 4624)** ve **koruyucu güvenlik politikalarının etkinliğini** çevrimdışı (*offline*) ve tekrarlanabilir (*deterministic*) bir simülasyon mimarisiyle uçtan uca analiz eder.

---

## Projenin Amacı ve Kapsamı

- **Amaç:** Kurumsal SMB hesaplarında zayıf/sezonluk parola kullanımından doğan riskleri nicel metriklerle ölçmek ve tek katmanlı politikaların (ör. yalnızca *Varsayılan AD Karmaşıklığı* veya yalnızca *Account Lockout*) sınırlarını ortaya koyarak çok katmanlı koruyucu politikaları değerlendirmek.
- **Yöntem:**
  1. **Sentetik Kurumsal Veri Üretimi:** 10 departman ve 4 rol (Admin, Servis, Standart, Guest) genelinde **120 SMB hesabı** (gerçek RFC 1320 `NTLM` hash'leri ile) ve 7 saldırı/anomali senaryosu içeren **SMB güvenlik günlükleri (`Event ID 4625`, `4740`, `4624`)** üretilir.
  2. **Çevrimdışı Parola ve Kırılma Direnci Denetimi:** Shannon, Keyspace ve desen cezalı **Etkin Entropi**, sızıntı sözlüğü + *leetspeak* analizi, **NTLM (`120 GH/s`) vs. Net-NTLMv2 (`2.5 MH/s`) kırılma süresi tahmini** ve **NTLM Hash Tekrar Kullanımı (Pass-the-Hash yanal hareket riski)** denetlenir.
  3. **Çoklu Politika Profili Karşılaştırması:** Aynı veri seti *Gevşek/Legacy*, *Varsayılan Windows AD (8 krk + 3 sınıf)* ve *NIST SP 800-63B & CIS Sertleştirilmiş SMB* profillerinden geçirilerek **"Klasik AD Kör Noktası"** kanıtlanır.
  4. **MITRE ATT&CK Log Analizi ve 4 Katmanlı Savunma Simülasyonu:** Brute-Force (`T1110.001`), Tekil ve Dağıtık Password Spraying (`T1110.003`), `IPC$` Null-Session & Enumeration (`T1087.002`), `SMBv1/NTLMv1` kullanımı ve saldırı sonrası başarılı sızmalar (`4625` → `4624`) tespit edilerek 4 savunma katmanının saldırı engelleme başarısı simüle edilir.

---

## Sistem Mimarisi ve İş Akışı

```mermaid
flowchart LR
    A["Sentetik Veri Üretici<br/>(120 SMB Hesabı + 4625/4740/4624 Log)"] --> B["Çevrimdışı Parola & NTLM Denetçisi<br/>(Entropi, Kırılma Süresi, Hash Tekrarı)"]
    A --> D["MITRE ATT&CK Log Analizcisi<br/>(Brute-Force, Spraying, 4624 Sızma)"]
    B --> C["Çoklu Politika Motoru<br/>(Legacy vs Klasik AD vs NIST/CIS)"]
    B --> D
    C --> E["Raporlama & Görselleştirme<br/>(6 PNG Grafik, Markdown, CSV, HTML SOC Paneli)"]
    D --> E
    E --> F["Sertleştirme Şablonları<br/>(PowerShell GPO, Samba smb.conf, Sigma SIEM)"]
```

---

## Öne Çıkan Nicel Denetim Bulguları

| Araştırma Sorusu / Bulgu | Ölçülen Sonuç | Güvenlik Çıkarımı |
| :--- | :--- | :--- |
| **Klasik AD Kör Noktası** | **26 hesap** klasik `8+ krk & 3 sınıf` karmaşıklığını geçtiği halde **< 1 saniyede** kırılıyor | Varsayılan AD politikası zayıf parolaların `%78.5`'ini yakalarken (`14` kör nokta), **NIST/CIS profili `%100`'ünü** yakalar |
| **NTLM Hash Tekrarı (Pass-the-Hash)** | **5 kümede 12 hesap** (`smb_admin`, `domain_ops_adm`, `legacy_dom_adm` dahil) aynı NTLM özetini paylaşıyor | Tuzsuz MD4/NTLM nedeniyle standart bir iş istasyonunun ele geçirilmesi doğrudan SMB Admin yetki yükseltmesine yol açar |
| **Tek Başına Account Lockout Sınırı** | `5 deneme / 15 dk` kuralı Brute-Force'u durdururken Password Spraying'i **%0 engeller** | Saldırgan hesap başına 1-2 deneme yaparak kilitlemeye takılmadan **4 SMB hesabını (`4624`)** ele geçirmiştir |
| **Katmanlı Savunma (Defense-in-Depth)** | NIST Kara Liste + Lockout (5/15) + IP/Alt Ağ Hız Sınırı + SMBv3 | Saldırı trafiğinin **%80.6'sını** keser ve başarılı hesap sızmalarını **4'ten 0'a (%100 önleme)** indirir |

---

## Üretilen Görsel Analizler

Denetim hattı çalıştırıldığında `reports/charts/` altında 6 yüksek çözünürlüklü grafik üretilir:

| Parola Risk Dağılımı | Politika Profilleri Karşılaştırması |
| :---: | :---: |
| ![Risk Dağılımı](reports/charts/password_risk_distribution.png) | ![Politika Karşılaştırması](reports/charts/policy_comparison_chart.png) |

| Parola Uzunluğu ve Etkin Entropi | 4 Katmanlı Savunma Simülasyonu |
| :---: | :---: |
| ![Entropi Analizi](reports/charts/entropy_vs_crack_time.png) | ![Savunma Katmanları](reports/charts/defense_layers_effectiveness.png) |

| Saatlik Başarısız SMB Girişleri (4625) | En Yoğun Saldırgan Kaynak IP'ler |
| :---: | :---: |
| ![Saatlik Girişler](reports/charts/hourly_failed_logins.png) | ![Kaynak IP'ler](reports/charts/top_source_ips.png) |

---

## Proje Dizin Yapısı

```text
smb-password-policy-audit/
├── .github/workflows/
│   └── ci.yml                         # Otomatik birim testi ve denetim hattı (GitHub Actions)
├── configs/
│   └── policy_profiles.json           # Legacy, Klasik AD ve NIST/CIS SMB politika tanımları
├── data/
│   ├── common_passwords.txt           # Kurumsal Türkçe + küresel sızdırılmış parola sözlüğü
│   ├── synthetic_passwords.csv        # 120 sentetik SMB hesabı ve gerçek NTLM özetleri
│   └── failed_login_logs.json         # Çok senaryolu Event ID 4625, 4740 ve 4624 günlükleri
├── docs/
│   └── methodology.md                 # Akademik metodoloji, NTLM kriptografisi ve entropi formülleri
├── hardening/
│   ├── windows_smb_hardening.ps1      # Windows Server SMBv3, Signing, LSA ve Lockout betiği
│   ├── smb.conf.hardened              # Sertleştirilmiş kurumsal Linux Samba yapılandırması
│   └── sigma_smb_auth_attacks.yml     # SIEM (Splunk/Elastic/Wazuh) için Sigma tespit kuralı
├── reports/
│   ├── charts/                        # 6 adet PNG analiz ve simülasyon grafiği
│   ├── account_findings.csv           # Tüm 120 hesabın Excel/SIEM uyumlu denetim çıktısı
│   ├── audit_dashboard.html           # Tek tıkla açılan etkileşimli HTML SOC Denetim Paneli
│   ├── audit_report.md                # Kapsamlı Markdown teknik denetim raporu
│   ├── log_analysis_results.json      # MITRE ATT&CK log analizi ve savunma simülasyonu çıktısı
│   ├── password_audit_results.json    # Hesap bazlı parola ve kırılma süresi JSON çıktısı
│   └── policy_comparison_results.json # 3 kurumsal politika profilinin karşılaştırma verisi
├── src/
│   ├── ntlm_utils.py                  # Saf Python RFC 1320 MD4, NTLM hash ve kırılma süresi motoru
│   ├── data_generator.py              # Sentetik kurumsal SMB hesap ve olay günlüğü üreticisi
│   ├── password_auditor.py            # Çevrimdışı parola, entropi ve hash tekrar denetçisi
│   ├── policy_evaluator.py            # Çoklu politika profili karşılaştırma motoru
│   ├── log_analyzer.py                # Event ID 4625/4740/4624 MITRE ATT&CK analizcisi
│   └── report_generator.py            # Grafik, CSV, Markdown ve HTML SOC paneli üreticisi
├── tests/
│   └── test_audit_pipeline.py         # Kriptografi, denetim ve uçtan uca entegrasyon testleri
├── main.py                            # Argparse destekli ana CLI orkestrasyon aracı
└── requirements.txt                   # Proje bağımlılıkları (matplotlib)
```

---

## Kurulum ve Kullanım

### 1. Ortamı Hazırlama
```bash
git clone https://github.com/Oguzhanbckci/smb-password-policy-audit.git
cd smb-password-policy-audit

python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# Linux / macOS:
# source .venv/bin/activate

pip install -r requirements.txt
```

### 2. Tüm Denetim Hattını Çalıştırma
```bash
python main.py
```
Komut tamamlandığında:
- Teknik raporu okumak için: [`reports/audit_report.md`](reports/audit_report.md)
- Etkileşimli görsel SOC panelini tarayıcıda açmak için: `reports/audit_dashboard.html`
- Hesap bazlı tabloyu incelemek için: `reports/account_findings.csv`

Özelleştirilmiş CLI seçenekleri:
```bash
python main.py --help
python main.py --skip-generate            # Mevcut CSV/JSON verileri üzerinde çalıştır
python main.py --accounts-file ozel.csv   # Kendi sentetik CSV dosyanızı denetleyin
```

### 3. Birim ve Entegrasyon Testlerini Çalıştırma
```bash
python -m unittest discover -s tests -v
```

---

## Etik ve Güvenlik Notu

Bu projede yer alan tüm kullanıcı adları, parolalar, NTLM özetleri, IP adresleri ve sunucu isimleri (`\\FILESRV01\...`) eğitim ve akademik analiz amacıyla **tamamen sentetik** olarak üretilmiştir (`RANDOM_SEED = 42`). Herhangi bir gerçek kurum, kişi veya ağ sistemine ait veri içermez; aktif ağ taraması veya parola kırma saldırısı gerçekleştirmez.
