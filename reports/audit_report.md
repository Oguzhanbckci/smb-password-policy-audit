# SMB Parola Politikası ve Hesap Güvenliği Kapsamlı Denetim Raporu

**Rapor Tarihi:** 2026-12-10 15:54  
**Denetim Kapsamı:** 120 kurumsal SMB (Server Message Block / TCP 445) hesabının çevrimdışı NTLM kırılma direnci analizi, 3 kurumsal politika profilinin karşılaştırmalı değerlendirmesi ve Windows Güvenlik Günlüklerinin (Event ID `4625`, `4740`, `4624`) MITRE ATT&CK çerçevesinde incelenmesi.

---

## 1. Yönetici Özeti (Executive Summary)

| Denetim Metriği | Ölçülen Değer | Güvenlik Yorumu |
| :--- | :--- | :--- |
| Denetlenen Toplam SMB Hesabı | **120** (116 aktif, 4 pasif) | 5 aktif hesap >90 gündür atıl durumda |
| NIST SP 800-63B & CIS Uyumluluk Oranı | **50 / 120 (%41.7)** | Kurumsal parola hijyeni kritik eşiğin altında |
| Risk Seviyesi Dağılımı | **57 Kritik, 8 Yüksek**, 5 Orta, 50 Düşük | Ayrıcalıklı ve servis hesaplarında acil aksiyon gerekli |
| NTLM Hash'i < 1 Dakikada Kırılabilir Hesap | **62 hesap (%51.7)** | Tek RTX 4090 GPU (120 GH/s) referans alınmıştır |
| **Klasik AD Kör Noktası** (8+ krk & 3 sınıfı geçip <1 dk kırılan) | **26 hesap** | Sezonluk/kurumsal kalıplar (`Sirket2026!`) klasik politikayı atlatıyor |
| Parola Tekrar Kullanımı (Aynı NTLM Hash) | **5 küme (12 hesap)** | Admin-Standart hesap parola paylaşımı (Pass-the-Hash riski!) |
| İncelenen Güvenlik Günlüğü (`4625`/`4740`/`4624`) | **337 olay** (332 başarısız) | 7 farklı tehdit ve anomali senaryosu incelendi |
| **Saldırı Sonrası Ele Geçirilen Hesap (`4625` → `4624`)** | **4 hesap** | Password Spraying ile kilitlenmeden düşen zayıf hesaplar |

---

## 2. Çevrimdışı Parola Politikası ve NTLM Kırılma Direnci Analizi

![Parola Risk Dağılımı](charts/password_risk_distribution.png)

![Uzunluk ve Etkin Entropi](charts/entropy_vs_crack_time.png)

### 2.1. Kurumsal Politika Profillerinin Karşılaştırması (Policy Evaluation)

![Politika Karşılaştırması](charts/policy_comparison_chart.png)

| Politika Profili | Uzunluk Kuralı | Lockout Kuralı | Politikayı Geçen Hesap | Zayıf Parola Yakalama (%) | Gözden Kaçan Zayıf Hesap (Kör Nokta) | Kabul Edilen Ort. Entropi |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Gevşek / Eski Kurumsal Politika (Legacy)** | 6 (Admin/Servis: 8) | Yok (Devre Dışı) | 103 | **%26.2** | **48** | 75.91 bit |
| **Varsayılan Windows AD Karmaşıklık Politikası** | 8 (Admin/Servis: 10) | 10 deneme / 30 dk | 65 | **%78.5** | **14** | 103.86 bit |
| **Sertleştirilmiş SMB Politikası (NIST SP 800-63B & CIS)** | 12 (Admin/Servis: 15) | 5 deneme / 15 dk | 50 | **%100.0** | **0** | 128.42 bit |

> **Akademik Bulgu (Klasik AD Kör Noktası):** Varsayılan Windows Active Directory karmaşıklık kuralı (en az 8 karakter ve büyük harf, küçük harf, rakam, sembol sınıflarından en az 3'ü) sızıntı sözlüğü kontrolü yapmadığı için `Sirket2026!`, `Finans2026!`, `Ankara06!` ve `P@ssw0rd123` gibi **26 zayıf parolayı güvenli kabul etmektedir**. Bu parolaların tamamı çevrimdışı NTLM kırma saldırısında **1 saniyenin altında** kırılmakta ve Password Spraying saldırısında hesapların ele geçirilmesine yol açmaktadır.

### 2.2. NTLM Parola Özeti Tekrar Kullanımı (Pass-the-Hash & Yanal Hareket Riski)

Windows NTLM (`MD4(UTF-16LE(parola))`) tuzsuz (*unsalted*) bir algoritma olduğundan aynı parolayı kullanan hesaplar birebir aynı NTLM özetini üretir:

| NTLM Hash (MD4) | Ortak Kullanan Hesaplar | Hesap Türleri | Yetki Yükseltme / Yanal Hareket Riski |
| :--- | :--- | :--- | :---: |
| `CE5CE07ECB5EB57A52630875230CA0A4` | `smb_admin, burak.koc, selma.acar, okan.yavuz` | admin, standard | **EVET (KRİTİK - Ayrıcalıklı/Standart Paylaşımı)** |
| `2DCDB1598B196F69786479BAC5479891` | `domain_ops_adm, mert.kaya` | admin, standard | **EVET (KRİTİK - Ayrıcalıklı/Standart Paylaşımı)** |
| `DE26CCE0356891A4A020E7C4957AFC72` | `legacy_dom_adm, berk.uzun` | admin, standard | **EVET (KRİTİK - Ayrıcalıklı/Standart Paylaşımı)** |
| `32ED87BDB5FDC5E9CBA88547376818D4` | `svc_old_fax, smb_test` | service, standard | **EVET (KRİTİK - Ayrıcalıklı/Standart Paylaşımı)** |
| `259745CB123A52AA2E693AAACCA2DB52` | `toplanti_odasi, emre.ozturk` | guest, standard | **Yatay Hareket (YÜKSEK)** |

### 2.3. En Sık Görülen Politika İhlalleri

| Politika İhlali | Etkilenen Hesap Sayısı |
| :--- | :---: |
| Yaygın/sızdırılmış parola kara listesinde eşleşme | 55 |
| Önerilen kurumsal uzunluğun altında (< 12 karakter) | 40 |
| Tahmin edilebilir kurumsal/sezonluk/kültürel kalıp kullanımı | 35 |
| Yetersiz karakter sınıfı çeşitliliği (2/4 sınıf) | 21 |
| Parola süresiz (Password Never Expires) olarak yapılandırılmış | 20 |
| Parola kullanıcı adını/soyadını içeriyor | 15 |
| Ardışık rakam veya klavye dizilimi içeriyor | 13 |
| Yetersiz karakter sınıfı çeşitliliği (1/4 sınıf) | 10 |

### 2.4. En Yüksek Riskli İlk 12 SMB Hesabı ve Kırılma Süreleri

| Hesap Adı | Tür | Departman | Paylaşım | Uzn. | Etkin Entropi | NTLM Kırılma (120 GH/s) | Net-NTLMv2 Kırılma | Skor | Seviye |
| :--- | :--- | :--- | :--- | :---: | :---: | :--- | :--- | :---: | :---: |
| `svc_old_fax` | service | Operasyon | `\\FILESRV01\Tarama` | 6 | 4.38 bit | < 1 milisaniye (Anında) | 20 milisaniye | **100/100** | **KRİTİK** |
| `smb_test` | standard | BT | `\\FILESRV01\Public` | 6 | 4.38 bit | < 1 milisaniye (Anında) | 20 milisaniye | **100/100** | **KRİTİK** |
| `svc_printer_mfp` | service | Genel | `\\FILESRV01\Tarama` | 5 | 5.17 bit | < 1 milisaniye (Anında) | 20 milisaniye | **100/100** | **KRİTİK** |
| `guest` | guest | Genel | `\\FILESRV01\Public` | 5 | 5.17 bit | < 1 milisaniye (Anında) | 20 milisaniye | **100/100** | **KRİTİK** |
| `toplanti_odasi` | guest | Genel | `\\FILESRV01\Sunumlar` | 8 | 5.85 bit | < 1 milisaniye (Anında) | 20 milisaniye | **100/100** | **KRİTİK** |
| `emre.ozturk` | standard | Satis | `\\FILESRV01\Satis` | 8 | 5.85 bit | < 1 milisaniye (Anında) | 20 milisaniye | **100/100** | **KRİTİK** |
| `kemal.dogan` | standard | Operasyon | `\\FILESRV01\Operasyon` | 9 | 6.58 bit | < 1 milisaniye (Anında) | 20 milisaniye | **100/100** | **KRİTİK** |
| `depo_kiosk` | standard | Lojistik | `\\FILESRV01\Lojistik` | 7 | 7.96 bit | < 1 milisaniye (Anında) | 20 milisaniye | **100/100** | **KRİTİK** |
| `svc_sql_dump` | service | BT | `\\FILESRV01\DB_Backup` | 8 | 9.1 bit | < 1 milisaniye (Anında) | 20 milisaniye | **100/100** | **KRİTİK** |
| `hakan.polat` | standard | Operasyon | `\\FILESRV01\Operasyon` | 8 | 9.1 bit | < 1 milisaniye (Anında) | 20 milisaniye | **100/100** | **KRİTİK** |
| `esra.kocak` | standard | Satis | `\\FILESRV01\Satis` | 8 | 9.1 bit | < 1 milisaniye (Anında) | 20 milisaniye | **100/100** | **KRİTİK** |
| `tarik.menguc` | standard | Operasyon | `\\FILESRV01\Operasyon` | 8 | 9.1 bit | < 1 milisaniye (Anında) | 20 milisaniye | **100/100** | **KRİTİK** |

---

## 3. SMB Güvenlik Günlükleri (Event ID 4625 / 4740 / 4624) ve MITRE ATT&CK Analizi

![Saatlik Başarısız Girişler](charts/hourly_failed_logins.png)

![En Yoğun Kaynak IP'ler](charts/top_source_ips.png)

### 3.1. MITRE ATT&CK Eşleştirmeli Saldırı Bulguları

- **[T1110.001 - Brute Force: Password Guessing] Brute-Force (`KRİTİK`):** `192.168.10.145` (`UNKNOWN-HOST`) → `Administrator` (`\\FILESRV01\ADMIN$`) üzerinde **65 deneme** (Event 4740 kilitlenme: 1, 0xC0000234 yanıtı: 15).
- **[T1110.001 - Brute Force: Password Guessing] Brute-Force (`KRİTİK`):** `192.168.10.145` (`UNKNOWN-HOST`) → `backup_admin` (`\\FILESRV01\Yedekler`) üzerinde **28 deneme** (Event 4740 kilitlenme: 0, 0xC0000234 yanıtı: 0).
- **[T1110.003 - Brute Force: Password Spraying] Tekil Password Spraying (`KRİTİK`):** `10.0.50.23` (`KALI-VPN-GW`) → **48 farklı hesaba** 48 düşük frekanslı deneme (hesap başına ort. 1.0 deneme — Lockout eşiğini tetiklemez!).
- **[T1110.003 - Distributed Password Spraying] Dağıtık Çoklu-IP Password Spraying (`KRİTİK`):** `172.16.80.0/24` alt ağındaki `172.16.80.11, 172.16.80.12, 172.16.80.13, 172.16.80.14, 172.16.80.15, 172.16.80.16, 172.16.80.17, 172.16.80.18` vekil düğümlerinden koordineli olarak **32 hesaba** 32 deneme gerçekleştirildi.
- **[T1087.002 - Account Discovery & T1021.002 - SMB Admin Shares] IPC$ Null-Session & Kullanıcı Keşfi (`YÜKSEK`):** `192.168.10.201` kaynağından **6 anonim `IPC$` yoklaması** (`0xC0000022`) ve **26 geçersiz kullanıcı adı** (`0xC0000064`) tarandı.
- **[T1078.002 - Valid Accounts: Domain Accounts] Devre Dışı/Eski Hesap Yoklaması (`YÜKSEK`):** `10.0.50.99` üzerinden işten ayrılmış veya süresi dolmuş `DefaultAccount, danisman.ext, eskipersonel.ali, eskipersonel.eda, svc_old_fax, uzunizin.cem` hesaplarına **18** sızıntı parola denemesi yapıldı.
- **[T1078.002 - Valid Accounts: Domain Accounts] Devre Dışı/Eski Hesap Yoklaması (`YÜKSEK`):** `192.168.10.199` üzerinden işten ayrılmış veya süresi dolmuş `DefaultAccount, svc_old_fax` hesaplarına **8** sızıntı parola denemesi yapıldı.
- **[T1557.001 / Downgrade & NTLMv1 Relay Risk] Güvensiz Eski Protokol (`SMBv1 / NTLMv1`):** `192.168.10.199` kaynağından gece mesai dışında **24** adet `SMBv1 / NTLMv1` oturum denemesi yakalandı.

### 3.2. Saldırı Sonrası Başarılı Sızma Korelasyonu (`Event ID 4625` → `Event ID 4624`)

Password Spraying dalgası sırasında hesap kilitleme eşiğine takılmadan **başarıyla ele geçirilen (compromised)** SMB hesapları:

| Zaman Damgası | Saldırgan IP | Ele Geçirilen Hesap | Rol | Erişilen SMB Paylaşımı | Klasik AD Uyumlu muydu? | Parola Risk Skoru |
| :--- | :--- | :--- | :--- | :--- | :---: | :---: |
| `2026-12-09T16:51:02` | `10.0.50.23` | **`smb_admin`** | admin | `\\FILESRV01\C$` | Evet (Kör Nokta!) | **100/100** |
| `2026-12-09T16:57:58` | `10.0.50.23` | **`burak.koc`** | standard | `\\FILESRV01\Satis` | Evet (Kör Nokta!) | **100/100** |
| `2026-12-09T16:58:16` | `10.0.50.23` | **`selma.acar`** | standard | `\\FILESRV01\Pazarlama` | Evet (Kör Nokta!) | **100/100** |
| `2026-12-09T16:58:35` | `10.0.50.23` | **`okan.yavuz`** | standard | `\\FILESRV01\Lojistik` | Evet (Kör Nokta!) | **100/100** |

---

## 4. Çok Katmanlı Koruyucu Politika Simülasyonu (What-If Analizi)

![Savunma Katmanları Simülasyonu](charts/defense_layers_effectiveness.png)

| Savunma Katmanı / Politika Senaryosu | Engellenen Saldırı Trafiği | Saldırı Engelleme (%) | Kilitlenen Hesap | Yasaklanan Saldırgan IP | Gerçekleşen Sızma (`4624`) | Sızma Önleme (%) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **1. Gevşek Politika (Lockout Yok, SMBv1 Açık)** | 0 / 247 | **%0.0** | 0 | 0 | **4** | **%0.0** |
| **2. Klasik AD (Lockout 10/30dk + SMBv1 Kapalı)** | 97 / 247 | **%39.3** | 2 | 0 | **4** | **%0.0** |
| **3. Sıkı Lockout (5/15dk) + Protokol Sertleştirme** | 113 / 247 | **%45.7** | 2 | 0 | **4** | **%0.0** |
| **4. Tam Savunma (NIST Parola + Lockout 5/15 + IP Hız Sınırı)** | 199 / 247 | **%80.6** | 1 | 12 | **0** | **%100.0** |

> **Simülasyon Sonucu:** Tek başına Hesap Kilitleme (5 deneme / 15 dk) Brute-Force saldırısını durdururken, hesap başına 1-2 deneme yapan Password Spraying saldırısını %0 oranında engellemekte ve sezonluk parolalı 4 hesabın ele geçirilmesini önleyememektedir. NIST/CIS yasaklı parola filtresi ve IP hız sınırlaması eklendiğinde sızmalar %100 önlenmektedir.

---

## 5. Çapraz Risk Korelasyonu (Hem Zayıf Parolalı Hem Saldırı Hedefi Hesaplar)

| Hesap Adı | Tür | Departman | Risk Skoru | NTLM Kırılma Süresi | Başarısız Giriş (4625) | Sızma Durumu (4624) |
| :--- | :--- | :--- | :---: | :--- | :---: | :---: |
| `burak.koc` | standard | Satis | **100/100 (KRİTİK)** | < 1 milisaniye (Anında) | 3 | **ELE GEÇİRİLDİ!** |
| `okan.yavuz` | standard | Lojistik | **100/100 (KRİTİK)** | < 1 milisaniye (Anında) | 3 | **ELE GEÇİRİLDİ!** |
| `selma.acar` | standard | Pazarlama | **100/100 (KRİTİK)** | < 1 milisaniye (Anında) | 2 | **ELE GEÇİRİLDİ!** |
| `smb_admin` | admin | BT | **100/100 (KRİTİK)** | < 1 milisaniye (Anında) | 1 | **ELE GEÇİRİLDİ!** |
| `Administrator` | admin | BT | **100/100 (KRİTİK)** | < 1 milisaniye (Anında) | 65 | **Hedef Alındı** |
| `backup_admin` | admin | BT | **100/100 (KRİTİK)** | < 1 milisaniye (Anında) | 29 | **Hedef Alındı** |
| `svc_old_fax` | service | Operasyon | **100/100 (KRİTİK)** | < 1 milisaniye (Anında) | 7 | **Hedef Alındı** |
| `DefaultAccount` | guest | Genel | **96/100 (KRİTİK)** | < 1 milisaniye (Anında) | 7 | **Hedef Alındı** |
| `deniz.kurt` | standard | Operasyon | **100/100 (KRİTİK)** | < 1 milisaniye (Anında) | 5 | **Hedef Alındı** |
| `danisman.ext` | standard | Hukuk | **100/100 (KRİTİK)** | < 1 milisaniye (Anında) | 5 | **Hedef Alındı** |
| `svc_backup` | service | BT | **100/100 (KRİTİK)** | < 1 milisaniye (Anında) | 5 | **Hedef Alındı** |
| `svc_scanner` | service | Operasyon | **100/100 (KRİTİK)** | < 1 milisaniye (Anında) | 5 | **Hedef Alındı** |

---

## 6. SMB Sertleştirme ve Koruyucu Politika Uygulama Matrisi

Projede yer alan hazır yapılandırma şablonları: `hardening/windows_smb_hardening.ps1`, `hardening/smb.conf.hardened` ve `hardening/sigma_smb_auth_attacks.yml`.

| Tespit Edilen Zafiyet | Koruyucu Politika | Teknik Uygulama (Windows GPO / Samba) | Güvenlik Etkisi |
| :--- | :--- | :--- | :--- |
| Klasik AD politikasını aşan sezonluk parolalar (`Sirket2026!`) | **NIST SP 800-63B Uzunluk + Dinamik Kara Liste** | Min. 12 karakter (Admin/Servis 15+), `Azure AD Password Protection` / özel parola filtresi DLL | Çevrimdışı NTLM kırma ve Password Spraying başarısını ortadan kaldırır |
| Admin ve standart hesap arası aynı NTLM hash kullanımı | **Hesap Ayrımı (Tiered Admin) & LAPS / gMSA** | Yöneticiler için ayrı `adm_` hesapları, yerel adminler için **Windows LAPS**, servisler için **gMSA** | Standart iş istasyonu ele geçirildiğinde Domain/SMB Admin'e Pass-the-Hash geçişini keser |
| Tekil ve Dağıtık Password Spraying (`T1110.003`) | **Akıllı Lockout + IP/Alt Ağ Hız Sınırlama + MFA/IPsec** | GPO `Lockout = 5 / 15 dk` + Güvenlik duvarı/SOAR üzerinde Event ID `4625` IP/Subnet bloklama; yönetim paylaşımlarına IPsec/VPN zorunluluğu | Lockout altında kalan düşük hızlı parola püskürtme dalgalarını ağ katmanında durdurur |
| `SMBv1`, `NTLMv1` ve SMB Signing eksikliği | **SMBv3 Zorunluluğu, NTLM Kısıtlama ve İmzalama** | `Disable-WindowsOptionalFeature SMB1Protocol`, `LmCompatibilityLevel = 5`, `RequireSecuritySignature = 1`, `EncryptData = $true` | EternalBlue, NTLM Relay (Responder/ntlmrelayx) ve MitM saldırılarını tamamen kapatır |
| Anonim `IPC$` Null-Session ve Kullanıcı Keşfi | **Anonim Paylaşım Kısıtlaması & Ağ Segmentasyonu** | `RestrictAnonymous = 2`, `RestrictAnonymousSAM = 1`, `EveryoneIncludesAnonymous = 0`; TCP 445 portunun yalnızca yetkili VLAN'lara açılması | Saldırganın geçerli SMB kullanıcı listesini toplamasını (Enumeration) engeller |
