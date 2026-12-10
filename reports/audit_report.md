# SMB Parola Politikası ve Hesap Güvenliği Denetim Raporu

**Rapor Tarihi:** 2026-12-10 15:14  
**Kapsam:** Sentetik SMB (Server Message Block / Port 445) hesaplarının çevrimdışı parola politikası denetimi ve Event ID 4625 başarısız giriş günlüklerinin analizi.

---

## 1. Yönetici Özeti

| Metrik | Değer |
| :--- | :--- |
| Denetlenen Toplam SMB Hesabı | **30** |
| Parola Politikasına Uyumlu Hesap | **7 (%23.3)** |
| Kritik / Yüksek Riskli Hesap Sayısı | **13 Kritik, 4 Yüksek** |
| Ortalama Parola Entropisi | **73.39 bit** |
| İncelenen Başarısız Giriş Olayı (Event ID 4625) | **99** |
| Tespit Edilen Saldırı / Anomali Türü | **Brute-Force, Password Spraying, User Enumeration, SMBv1/NTLMv1** |
| Hem Zayıf Parolalı Hem Saldırıya Uğrayan Hesap | **16 hesap** |

---

## 2. Çevrimdışı Parola Politikası Denetim Bulguları

![Parola Risk Dağılımı](charts/password_risk_distribution.png)

### En Sık Görülen Politika İhlalleri

| Politika İhlali | Etkilenen Hesap Sayısı |
| :--- | :---: |
| Önerilen uzunluğun altında (< 12 karakter) | 15 |
| Tahmin edilebilir kurumsal/sezonluk kalıp kullanımı | 11 |
| Yaygın/sızdırılmış parola kara listesinde eşleşme | 10 |
| Parola kullanıcı adını içeriyor | 7 |
| Parola süresiz (Password Never Expires) olarak işaretli | 7 |
| Yetersiz karakter çeşitliliği (2/4 sınıf) | 6 |

### En Yüksek Riskli İlk 10 SMB Hesabı

| Hesap Adı | Tür | Departman | SMB Paylaşımı | Uzunluk | Entropi (bit) | Risk Skoru | Seviye |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :---: |
| `svc_backup` | service | BT | `\\FILESRV01\Yedekler` | 9 | 46.53 | **100/100** | **KRİTİK** |
| `guest` | guest | Genel | `\\FILESRV01\Public` | 5 | 23.5 | **100/100** | **KRİTİK** |
| `smb_test` | standard | BT | `\\FILESRV01\Public` | 6 | 19.93 | **100/100** | **KRİTİK** |
| `fatma.celik` | standard | IK | `\\FILESRV01\IK_Ozluk` | 9 | 46.53 | **100/100** | **KRİTİK** |
| `emre.ozturk` | standard | Satis | `\\FILESRV01\Satis` | 8 | 26.58 | **100/100** | **KRİTİK** |
| `hakan.polat` | standard | Operasyon | `\\FILESRV01\Operasyon` | 8 | 41.36 | **100/100** | **KRİTİK** |
| `onur.kilic` | standard | Muhasebe | `\\FILESRV01\Finans` | 11 | 56.87 | **100/100** | **KRİTİK** |
| `svc_scanner` | service | Operasyon | `\\FILESRV01\Tarama` | 8 | 47.63 | **93/100** | **KRİTİK** |
| `ahmet.yilmaz` | standard | Finans | `\\FILESRV01\Finans` | 8 | 41.36 | **88/100** | **KRİTİK** |
| `tugba.kara` | standard | Yonetim | `\\FILESRV01\Yonetim` | 11 | 56.87 | **88/100** | **KRİTİK** |

---

## 3. Başarısız Giriş Günlükleri (Event ID 4625) Analizi

![Saatlik Başarısız Girişler](charts/hourly_failed_logins.png)

![En Yoğun Kaynak IP'ler](charts/top_source_ips.png)

### Tespit Edilen Saldırı ve Anomaliler

- **Brute-Force Saldırısı (`KRİTİK`):** `192.168.10.145` (UNKNOWN-HOST) kaynağından `Administrator` hesabına (`\\FILESRV01\ADMIN$`) **32 deneme** tespit edildi (2026-12-09T14:10:01 – 2026-12-09T14:12:35).
- **Brute-Force Saldırısı (`KRİTİK`):** `192.168.10.199` (LEGACY-SRV) kaynağından `svc_backup` hesabına (`\\FILESRV01\Yedekler`) **6 deneme** tespit edildi (2026-12-10T03:15:00 – 2026-12-10T03:16:10).
- **Password Spraying Saldırısı (`KRİTİK`):** `10.0.50.23` (KALI-VPN-GW) kaynağından **18 farklı geçerli hesaba** toplam **18 deneme** (hesap başına ortalama 1.0) yapıldı.
- **Kullanıcı Adı Keşfi / Enumeration (`YÜKSEK`):** `192.168.10.201` kaynağından `\\FILESRV01\IPC$` üzerinden **15 geçersiz kullanıcı adına** `0xC0000064 (STATUS_NO_SUCH_USER)` hatası üreten tarama tespit edildi.
- **Güvensiz Eski Protokol Kullanımı:** `192.168.10.199` IP adresinden `SMBv1 / NTLMv1` kullanılarak **10** oturum denemesi yapıldı (Hedefler: `guest, onur.kilic, svc_backup`).
- **Mesai Dışı Aktivite:** Çalışma saatleri dışında (19:00–08:00) toplam **10** başarısız giriş kaydedildi.

### Hesap Kilitleme (Account Lockout) Politika Simülasyonu

- **Simüle Edilen Politika:** 15 dakika içinde **5 başarısız deneme** sonrası geçici hesap kilitleme.
- **Engellenecek Ek Deneme Sayısı:** **21** / 75 yanlış parola denemesi.
- **Kilitlenecek Hesaplar:** `Administrator, svc_backup`
- **Kritik Gözlem:** Password Spraying hesap başına 1-2 deneme yaptığı için tek başına hesap kilitleme politikasına takılmaz; IP tabanlı hız sınırlama ve güçlü parola gerekir.

---

## 4. Çapraz Risk Korelasyonu (Acil Müdahale Gerektiren Hesaplar)

Aşağıdaki hesaplar hem çevrimdışı parola denetiminde **KRİTİK/YÜKSEK** risk almış hem de loglarda aktif saldırı hedefi olmuştur:

| Hesap Adı | Hesap Türü | Parola Risk Skoru | Risk Seviyesi | Başarısız Giriş Sayısı |
| :--- | :--- | :---: | :---: | :---: |
| `Administrator` | admin | 75/100 | **KRİTİK** | 32 |
| `svc_backup` | service | 100/100 | **KRİTİK** | 7 |
| `emre.ozturk` | standard | 100/100 | **KRİTİK** | 5 |
| `smb_test` | standard | 100/100 | **KRİTİK** | 2 |
| `berk.uzun` | standard | 83/100 | **KRİTİK** | 2 |
| `tugba.kara` | standard | 88/100 | **KRİTİK** | 2 |
| `fatma.celik` | standard | 100/100 | **KRİTİK** | 2 |
| `ayse.kaya` | standard | 53/100 | **YÜKSEK** | 2 |
| `ahmet.yilmaz` | standard | 88/100 | **KRİTİK** | 2 |
| `onur.kilic` | standard | 100/100 | **KRİTİK** | 2 |

---

## 5. Koruyucu Politika Değerlendirmesi ve SMB Sertleştirme Önerileri

| Tespit Edilen Risk | Koruyucu Politika / Kontrol | Teknik Uygulama (Windows GPO / Linux Samba) | Beklenen Etki |
| :--- | :--- | :--- | :--- |
| Kısa, sözlük tabanlı ve kurumsal kalıplı parolalar | **Güçlü Parola ve Kara Liste Politikası** (NIST SP 800-63B) | Minimum 12 karakter (admin/servis için 14+), parola karmaşıklığı, yasaklı parola filtresi (`Azure AD Password Protection` / Samba `check password script`) | Çevrimdışı NTLMv2 kırma ve Password Spraying başarısını kökten azaltır |
| Tek hesaba yoğun Brute-Force (`Administrator`) | **Account Lockout Policy** + Ayrıcalıklı Hesap Koruması | GPO: `Account lockout threshold = 5`, `duration = 15 min`, `reset = 15 min`; yerleşik `Administrator` hesabını yeniden adlandırma | Brute-Force saldırılarını ilk 5 denemede keser |
| Çoklu hesaba Password Spraying & Enumeration | **IP Hız Sınırlama, SIEM Korelasyonu ve Ağ Segmentasyonu** | Event ID `4625` (Logon Type 3) ve `4740` için SIEM korelasyon kuralı; TCP/445 portunun sadece yetkili iç VLAN'lara açılması | Lockout eşiğini aşmayan düşük frekanslı saldırıları IP bazında durdurur |
| `SMBv1` ve `NTLMv1` kullanımı | **Protokol Sertleştirme (SMBv3 + Kerberos/NTLMv2)** | Windows: `Disable-WindowsOptionalFeature -FeatureName SMB1Protocol`, GPO `LmCompatibilityLevel = 5`; Samba: `server min protocol = SMB3`, `ntlm auth = disabled` | Pass-the-Hash, NTLM Relay ve SMBv1 zafiyetlerini (EternalBlue) ortadan kaldırır |
| `guest` ve süresiz (`Password Never Expires`) servis hesapları | **En Az Ayrıcalık ve Hesap Hijyeni** | `Guest` hesabını devre dışı bırakma, anonim `IPC$` erişimini kapatma (`RestrictAnonymous = 2`), servis hesapları için **gMSA** (Group Managed Service Accounts) kullanımı | Yetkisiz paylaşım erişimini ve eski servis parolalarının istismarını önler |
| Ağ trafiğinde kimlik bilgisi dinleme riski | **SMB İmzalama ve Şifreleme** | GPO / Samba: `RequireSecuritySignature = 1` ve SMBv3 `EncryptData = $true` | Ortadaki adam (MitM) ve oturum ele geçirme saldırılarını engeller |
