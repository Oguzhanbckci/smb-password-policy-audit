# Akademik Metodoloji ve Teknik Arka Plan

Bu doküman, **Ağ ve Bilgi Güvenliği** dersi kapsamında geliştirilen **SMB Parola Politikası ve Hesap Güvenliği Denetim Platformu**'nun teorik temellerini, kriptografik hesaplamalarını ve tehdit modelleme metodolojisini açıklar.

---

## 1. SMB Kimlik Doğrulama Mimarisi ve Zayıf Parola Riski

**SMB (Server Message Block - TCP/445)**, kurumsal ağlarda dosya paylaşımı, yazıcı erişimi ve uzak sistem yönetimi (`ADMIN$`, `C$`, `IPC$`) için kullanılan temel uygulama katmanı protokolüdür. Windows ve Samba ortamlarında SMB kimlik doğrulaması başlıca iki mekanizma üzerinden yürütülür:

1. **NTLM (NT LAN Manager) Ailesi:**
   - **Depolanan NTLM Özeti (`SAM` / Active Directory `NTDS.dit`):** Parolanın `UTF-16LE` kodlaması üzerinden tuzsuz (*unsalted*) **MD4** özeti alınarak hesaplanır:
     $$\text{NTLM}(P) = \text{MD4}(\text{UTF-16LE}(P))$$
     *Güvenlik Riski:* Tuz (*salt*) kullanılmadığı için aynı parolayı seçen iki farklı kullanıcının NTLM özeti birebir aynıdır ve tek bir modern GPU (örn. RTX 4090) saniyede **~120 milyar (`120 GH/s`)** aday deneyebilir. Ayrıca saldırgan parolayı kırmadan doğrudan özeti kullanarak **Pass-the-Hash (PtH)** saldırısı gerçekleştirebilir.
   - **Ağ Üzerindeki Net-NTLMv2 (Challenge-Response):** İstemci ve sunucu arasında `HMAC-MD5` tabanlı meydan okuma/yanıt mekanizması çalışır. Ağ trafiği dinlenerek (örn. *Responder* / LLMNR zehirlemesi) yakalanan bir Net-NTLMv2 paketi çevrimdışı olarak saniyede **~2.5 milyon (`2.5 MH/s`)** hızla kırılabilir veya **SMB Signing** kapalıysa doğrudan başka bir sunucuya **NTLM Relay** ile iletilebilir.
   - **LM ve NTLMv1 (Eski/Kırık Protokoller):** `DES` tabanlı yapısı nedeniyle gökkuşağı tablolarıyla (*rainbow tables*) saniyeler içinde çözülebilir; modern ağlarda tamamen kapatılmalıdır (`LmCompatibilityLevel = 5`).
2. **Kerberos (Önerilen Standart):** Bilet (*ticket*) tabanlı karşılıklı kimlik doğrulama sağlar ve NTLM ailesine kıyasla Relay saldırılarına çok daha dayanıklıdır.

---

## 2. Parola Entropisi ve Çevrimdışı Kırılma Süresi Modeli

Projede her sentetik parola için üç ayrı entropi metriği hesaplanmaktadır:

### 2.1. Shannon Bilgi Entropisi ($H_{\text{Shannon}}$)
Parola içindeki karakter tekrarlarını ölçer:
$$H_{\text{Shannon}} = -L \sum_{i=1}^{k} p_i \log_2(p_i)$$
Burada $L$ parola uzunluğunu, $p_i$ ise $i$. karakterin parola içindeki göreli frekansını temsil eder.

### 2.2. Karakter Uzayı (Keyspace / Pool) Entropisi ($H_{\text{Pool}}$)
Kaba kuvvet (*pure brute-force*) saldırısına karşı teorik üst sınırı verir:
$$H_{\text{Pool}} = L \cdot \log_2(N)$$
Karakter havuzu $N$; küçük harf (`+26`), büyük harf (`+26`), rakam (`+10`) ve özel sembol (`+32`) sınıflarının birleşiminden oluşur (maksimum $N = 94$).

### 2.3. Desen Cezalı Etkin Entropi ($H_{\text{Effective}}$) ve Kırılma Süresi
Gerçek dünyada saldırganlar saf kaba kuvvet yerine **sözlük + maske + kural tabanlı (Hashcat Rule-Based)** saldırılar uygular. Örneğin `Sirket2026!` parolası teorik olarak $11 \cdot \log_2(94) \approx 72.1\text{ bit}$ görünse de kurumsal kelime + yıl + ünlem maskesi (`?u?l?l?l?l?l2026!`) nedeniyle milisaniyeler içinde kırılır. Bu nedenle denetim motorumuz;
- Sızıntı kara listesi ve *leetspeak* (`@->a`, `0->o`, `1->i`, `$->s`) eşleşmelerine,
- Kurumsal/sezonluk/şehir kalıplarına ve yıl eklerine (`19xx`, `20xx`),
- Kullanıcı adı / departman adı içeriklerine ve klavye dizilimlerine (`qwerty`, `1q2w3e`)
ceza katsayısı uygulayarak gerçekçi $H_{\text{Effective}}$ değerini ve ortalama (%50 anahtar uzayı) kırılma süresini hesaplar:
$$T_{\text{ort}} = \frac{0.5 \times 2^{H_{\text{Effective}}}}{R_{\text{donanım}}}$$

---

## 3. Windows SMB Güvenlik Günlükleri ve NTSTATUS Kodları

Denetim motoru, Windows Dosya Sunucusu ve Domain Controller üzerinde oluşan üç kritik olay kimliğini korele eder:

| Event ID | Logon Type | Açıklama | Denetimdeki Rolü |
| :---: | :---: | :--- | :--- |
| **`4625`** | `3` (Network) | Başarısız SMB ağ oturumu denemesi | Brute-Force, Password Spraying, Enumeration ve NTLMv1 tespiti |
| **`4740`** | - | Kullanıcı hesabının kilitlenmesi (Lockout) | Yoğun Brute-Force etkisi ve DoS (hesap kilitleme) analizi |
| **`4624`** | `3` (Network) | Başarılı SMB ağ oturumu | Şüpheli `4625` dalgası sonrasında gerçekleştiğinde **Hesap Ele Geçirme (Breach)** göstergesi |

### İncelenen `4625` Alt Durum (`NTSTATUS`) Kodları

| NTSTATUS Kodu | Sembolik Adı | Anlamı ve Güvenlik Yorumu |
| :---: | :--- | :--- |
| `0xC000006A` | `STATUS_WRONG_PASSWORD` | Geçerli kullanıcı adı, yanlış parola (Brute-Force / Password Spraying) |
| `0xC0000064` | `STATUS_NO_SUCH_USER` | Sistemde olmayan kullanıcı adı (Kullanıcı Adı Keşfi / Enumeration) |
| `0xC0000234` | `STATUS_ACCOUNT_LOCKED_OUT` | Kilitlenmiş hesaba devam eden saldırı denemeleri |
| `0xC0000072` | `STATUS_ACCOUNT_DISABLED` | Devre dışı bırakılmış (örn. eski personel / Guest) hesaba erişim girişimi |
| `0xC0000071` | `STATUS_PASSWORD_EXPIRED` | Süresi dolmuş parolayla oturum açma girişimi (Sızıntı veri kullanımı) |
| `0xC0000193` | `STATUS_ACCOUNT_EXPIRED` | Süresi dolmuş geçici/danışman hesabına erişim girişimi |
| `0xC0000022` | `STATUS_ACCESS_DENIED` | Anonim `IPC$` Null-Session erişim yoklaması |

---

## 4. MITRE ATT&CK Tehdit Eşleştirmesi

Log analiz modülü tespit ettiği tüm anomalileri uluslararası **MITRE ATT&CK Enterprise** matrisiyle etiketler:
- **`T1110.001` — Brute Force: Password Guessing:** Tek bir SMB hesabına (`Administrator`, `backup_admin`) kısa zaman penceresinde yüksek frekanslı deneme.
- **`T1110.003` — Brute Force: Password Spraying:** Hesap kilitleme eşiğine (`Lockout Threshold = 5`) takılmamak için tek veya dağıtık (`/24` vekil alt ağı) IP adreslerinden onlarca hesaba 1-2 kez yaygın kurumsal parola (`Sirket2026!`) denemesi.
- **`T1087.002` & `T1021.002` — Account Discovery & SMB/Windows Admin Shares:** `IPC$` paylaşımı üzerinden anonim oturum ve geçersiz kullanıcı taraması.
- **`T1078` — Valid Accounts:** Password Spraying sonucunda kırılan hesaplarla açılan yetkisiz başarılı SMB oturumları (`4625` → `4624` korelasyonu).
- **`T1557.001` — Adversary-in-the-Middle / NTLMv1 Downgrade:** Mesai saatleri dışında `SMBv1` ve `NTLMv1` zorlama girişimleri.
