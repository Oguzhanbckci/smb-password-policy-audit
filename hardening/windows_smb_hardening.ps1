<#
.SYNOPSIS
    Windows Server / Active Directory SMB Parola Politikası ve Protokol Sertleştirme Betiği
.DESCRIPTION
    Ağ ve Bilgi Güvenliği Projesi kapsamında tespit edilen zayıf parola, Brute-Force,
    SMBv1/NTLMv1 downgrade, NTLM Relay ve anonim IPC$ Null-Session zafiyetlerini kapatmak için
    CIS Microsoft Windows Server Benchmark L2 ve NIST SP 800-63B referanslı sertleştirme şablonu.
.NOTES
    Üretim ortamında çalıştırmadan önce test sunucusunda / GPO (Group Policy) üzerinde doğrulayın.
#>

#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"

Write-Host "[1/6] SMBv1 Protokolü tamamen devre dışı bırakılıyor (EternalBlue / Downgrade Koruması)..." -ForegroundColor Cyan
Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart -ErrorAction SilentlyContinue

Write-Host "[2/6] SMBv3 Paket İmzalama (Signing) ve Şifreleme (Encryption) zorunlu kılınıyor (NTLM Relay Koruması)..." -ForegroundColor Cyan
Set-SmbServerConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -EncryptData $true -RejectUnencryptedAccess $true -Force
Set-SmbClientConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -Force

Write-Host "[3/6] LM ve NTLMv1 kimlik doğrulaması kapatılıyor (Yalnızca NTLMv2 / Kerberos - LmCompatibilityLevel = 5)..." -ForegroundColor Cyan
$LsaPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"
Set-ItemProperty -Path $LsaPath -Name "LmCompatibilityLevel" -Value 5 -Type DWord
Set-ItemProperty -Path $LsaPath -Name "NoLMHash" -Value 1 -Type DWord

Write-Host "[4/6] Anonim IPC$ Null-Session ve SAM kullanıcı keşfi (Enumeration) engelleniyor..." -ForegroundColor Cyan
Set-ItemProperty -Path $LsaPath -Name "RestrictAnonymous" -Value 2 -Type DWord
Set-ItemProperty -Path $LsaPath -Name "RestrictAnonymousSAM" -Value 1 -Type DWord
Set-ItemProperty -Path $LsaPath -Name "EveryoneIncludesAnonymous" -Value 0 -Type DWord

Write-Host "[5/6] Yerleşik Guest (Misafir) hesabı devre dışı bırakılıyor..." -ForegroundColor Cyan
Disable-LocalUser -Name "Guest" -ErrorAction SilentlyContinue

Write-Host "[6/6] NIST/CIS uyumlu Parola Uzunluğu (14+) ve Hesap Kilitleme (5 deneme / 15 dk) uygulanıyor..." -ForegroundColor Cyan
net accounts /minpwlen:14 /maxpwage:180 /minpwage:1 /uniquepw:24 /lockoutthreshold:5 /lockoutduration:30 /lockoutwindow:15

Write-Host "[TAMAMLANDI] SMB sunucu ve hesap güvenliği sertleştirme adımları başarıyla uygulandı." -ForegroundColor Green
