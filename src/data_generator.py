import csv
import json
import random
from datetime import datetime, timedelta
from pathlib import Path

# Tekrarlanabilirlik için sabit seed
RANDOM_SEED = 42
DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def generate_synthetic_passwords(output_path: Path) -> list[dict]:
    """Kurgusal bir SMB dosya sunucusu için sentetik hesap ve parola veri seti üretir."""
    random.seed(RANDOM_SEED)

    accounts = [
        # Ayrıcalıklı (Admin) hesaplar
        ("Administrator", "admin", "BT", r"\\FILESRV01\ADMIN$", "Admin123!", 410, True),
        ("smb_admin", "admin", "BT", r"\\FILESRV01\C$", "Sirket2026!", 195, False),
        ("bt_yonetici", "admin", "BT", r"\\FILESRV01\BT_Arsiv", "Kastamonu!47#MaviBulut", 25, False),

        # Servis hesapları
        ("svc_backup", "service", "BT", r"\\FILESRV01\Yedekler", "backup123", 620, True),
        ("svc_scanner", "service", "Operasyon", r"\\FILESRV01\Tarama", "Scan2025", 500, True),
        ("svc_erp", "service", "Finans", r"\\FILESRV01\Finans", "Erp#Sync92!Kaya84", 110, True),

        # Misafir / Test hesapları
        ("guest", "guest", "Genel", r"\\FILESRV01\Public", "guest", 900, True),
        ("smb_test", "standard", "BT", r"\\FILESRV01\Public", "123456", 340, True),

        # Standart kullanıcılar (zayıf, orta, güçlü karışık)
        ("ahmet.yilmaz", "standard", "Finans", r"\\FILESRV01\Finans", "ahmet123", 215, False),
        ("ayse.kaya", "standard", "Finans", r"\\FILESRV01\Finans", "Finans2026!", 95, False),
        ("mehmet.demir", "standard", "Finans", r"\\FILESRV01\Finans", "Kirmizi-Cay-74!Soguk", 18, False),
        ("fatma.celik", "standard", "IK", r"\\FILESRV01\IK_Ozluk", "parola123", 300, False),
        ("mustafa.sahin", "standard", "IK", r"\\FILESRV01\IK_Ozluk", "Qwerty1234!", 130, False),
        ("zeynep.arslan", "standard", "IK", r"\\FILESRV01\IK_Ozluk", "MaviPencere92$Deniz", 40, False),
        ("emre.ozturk", "standard", "Satis", r"\\FILESRV01\Satis", "12345678", 275, False),
        ("elif.aydin", "standard", "Satis", r"\\FILESRV01\Satis", "Elif.2026", 150, False),
        ("burak.koc", "standard", "Satis", r"\\FILESRV01\Satis", "Sirket2026", 88, False),
        ("selin.yildiz", "standard", "Satis", r"\\FILESRV01\Satis", "Tuzlu#Kahve81!Sabah", 12, False),
        ("can.aksoy", "standard", "Operasyon", r"\\FILESRV01\Operasyon", "can.aksoy1", 180, False),
        ("deniz.kurt", "standard", "Operasyon", r"\\FILESRV01\Operasyon", "Operasyon1!", 70, False),
        ("hakan.polat", "standard", "Operasyon", r"\\FILESRV01\Operasyon", "1q2w3e4r", 260, False),
        ("merve.dogan", "standard", "Operasyon", r"\\FILESRV01\Operasyon", "YesilOrman!63#Ruzgar", 31, False),
        ("onur.kilic", "standard", "Muhasebe", r"\\FILESRV01\Finans", "muhasebe123", 400, True),
        ("gizem.aslan", "standard", "Muhasebe", r"\\FILESRV01\Finans", "Gizem99!", 115, False),
        ("serkan.cetin", "standard", "Muhasebe", r"\\FILESRV01\Finans", "Buzlu_Cinar_48%Gece", 22, False),
        ("tugba.kara", "standard", "Yonetim", r"\\FILESRV01\Yonetim", "istanbul123", 310, False),
        ("volkan.tas", "standard", "Yonetim", r"\\FILESRV01\Yonetim", "Yonetim2026*", 65, False),
        ("berk.uzun", "standard", "BT", r"\\FILESRV01\BT_Arsiv", "p@ssw0rd", 240, False),
        ("ece.yalcin", "standard", "Pazarlama", r"\\FILESRV01\Public", "Pazar2026!", 54, False),
        ("kaan.erdogan", "standard", "Pazarlama", r"\\FILESRV01\Public", "SariTren77@Istasyon!", 15, False),
    ]

    records = []
    for idx, (username, acc_type, dept, share, pwd, age_days, never_exp) in enumerate(accounts, start=1):
        records.append({
            "account_id": f"SMB-{idx:03d}",
            "username": username,
            "account_type": acc_type,
            "department": dept,
            "smb_share": share,
            "password": pwd,
            "password_age_days": age_days,
            "password_never_expires": never_exp,
        })

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=records[0].keys())
        writer.writeheader()
        writer.writerows(records)

    return records


def generate_failed_login_logs(accounts: list[dict], output_path: Path) -> list[dict]:
    """
    Windows Event ID 4625 (Logon Type 3 - Network / SMB) yapısını modelleyen
    sentetik başarısız giriş günlükleri üretir.
    """
    random.seed(RANDOM_SEED)
    logs = []
    base_day = datetime(2026, 12, 9, 8, 30, 0)

    valid_usernames = [a["username"] for a in accounts]
    share_map = {a["username"]: a["smb_share"] for a in accounts}

    def add_log(
        ts: datetime,
        src_ip: str,
        workstation: str,
        username: str,
        share: str,
        ntstatus: str,
        reason: str,
        smb_version: str = "SMBv3",
        auth_pkg: str = "NTLMv2",
    ):
        logs.append({
            "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%S"),
            "event_id": 4625,
            "logon_type": 3,
            "logon_type_desc": "Network (SMB)",
            "smb_version": smb_version,
            "auth_package": auth_pkg,
            "source_ip": src_ip,
            "source_workstation": workstation,
            "target_username": username,
            "target_share": share,
            "ntstatus_code": ntstatus,
            "failure_reason": reason,
        })

    # 1. Normal mesai içi kullanıcı yazım hataları (24 kayıt)
    standard_users = [a["username"] for a in accounts if a["account_type"] == "standard"]
    for _ in range(24):
        user = random.choice(standard_users)
        ts = base_day + timedelta(minutes=random.randint(0, 540), seconds=random.randint(0, 59))
        host_num = random.randint(10, 60)
        add_log(
            ts=ts,
            src_ip=f"192.168.10.{host_num}",
            workstation=f"PC-OFIS-{host_num:02d}",
            username=user,
            share=share_map[user],
            ntstatus="0xC000006A",
            reason="STATUS_WRONG_PASSWORD",
            smb_version="SMBv3",
            auth_pkg=random.choice(["Kerberos", "NTLMv2"]),
        )

    # 2. Brute-Force Saldırısı: 192.168.10.145 -> Administrator (32 hızlı deneme, 3 dk içinde)
    bf_start = datetime(2026, 12, 9, 14, 10, 0)
    for i in range(32):
        ts = bf_start + timedelta(seconds=i * 5 + random.randint(0, 2))
        # İlk 25 deneme yanlış parola, sonrası kilitli hesap uyarısı (simülasyon)
        if i < 25:
            status, reason = "0xC000006A", "STATUS_WRONG_PASSWORD"
        else:
            status, reason = "0xC0000234", "STATUS_ACCOUNT_LOCKED_OUT"
        add_log(
            ts=ts,
            src_ip="192.168.10.145",
            workstation="UNKNOWN-HOST",
            username="Administrator",
            share=r"\\FILESRV01\ADMIN$",
            ntstatus=status,
            reason=reason,
            smb_version="SMBv2",
            auth_pkg="NTLMv2",
        )

    # 3. Password Spraying Saldırısı: 10.0.50.23 -> 18 farklı hesaba 1-2 deneme (12 dk içinde)
    spray_start = datetime(2026, 12, 9, 16, 45, 0)
    spray_targets = [u for u in valid_usernames if u not in ("guest", "Administrator")][:18]
    for idx, user in enumerate(spray_targets):
        ts = spray_start + timedelta(seconds=idx * 35 + random.randint(0, 10))
        add_log(
            ts=ts,
            src_ip="10.0.50.23",
            workstation="KALI-VPN-GW",
            username=user,
            share=r"\\FILESRV01\IPC$",
            ntstatus="0xC000006A",
            reason="STATUS_WRONG_PASSWORD",
            smb_version="SMBv2",
            auth_pkg="NTLMv2",
        )

    # 4. Kullanıcı Adı Keşfi (Enumeration): 192.168.10.201 -> Var olmayan hesaplar (15 deneme)
    enum_start = datetime(2026, 12, 9, 11, 20, 0)
    fake_users = [
        "root", "admin1", "sqladmin", "yedek", "backup", "test1", "ftpuser",
        "sa", "support", "helpdesk", "manager", "ceo", "hr_admin", "smbuser", "oracle",
    ]
    for idx, fake_user in enumerate(fake_users):
        ts = enum_start + timedelta(seconds=idx * 8)
        add_log(
            ts=ts,
            src_ip="192.168.10.201",
            workstation="LAPTOP-MISAFIR",
            username=fake_user,
            share=r"\\FILESRV01\IPC$",
            ntstatus="0xC0000064",
            reason="STATUS_NO_SUCH_USER",
            smb_version="SMBv2",
            auth_pkg="NTLMv2",
        )

    # 5. Mesai Dışı Eski Protokol Anomalisi (SMBv1 + NTLMv1) - Gece 03:15
    night_start = datetime(2026, 12, 10, 3, 15, 0)
    night_targets = [
        ("svc_backup", r"\\FILESRV01\Yedekler"),
        ("svc_backup", r"\\FILESRV01\Yedekler"),
        ("svc_backup", r"\\FILESRV01\Yedekler"),
        ("svc_backup", r"\\FILESRV01\Yedekler"),
        ("svc_backup", r"\\FILESRV01\Yedekler"),
        ("svc_backup", r"\\FILESRV01\Yedekler"),
        ("onur.kilic", r"\\FILESRV01\Finans"),
        ("onur.kilic", r"\\FILESRV01\Finans"),
        ("guest", r"\\FILESRV01\Public"),
        ("guest", r"\\FILESRV01\Public"),
    ]
    for idx, (user, share) in enumerate(night_targets):
        ts = night_start + timedelta(seconds=idx * 14)
        status = "0xC0000072" if user == "guest" else "0xC000006A"
        reason = "STATUS_ACCOUNT_DISABLED" if user == "guest" else "STATUS_WRONG_PASSWORD"
        add_log(
            ts=ts,
            src_ip="192.168.10.199",
            workstation="LEGACY-SRV",
            username=user,
            share=share,
            ntstatus=status,
            reason=reason,
            smb_version="SMBv1",
            auth_pkg="NTLMv1",
        )

    # Kayıtları zamana göre sırala
    logs.sort(key=lambda x: x["timestamp"])

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as f:
        json.dump(logs, f, indent=2, ensure_ascii=False)

    return logs


def main():
    passwords_file = DATA_DIR / "synthetic_passwords.csv"
    logs_file = DATA_DIR / "failed_login_logs.json"

    accounts = generate_synthetic_passwords(passwords_file)
    logs = generate_failed_login_logs(accounts, logs_file)

    print(f"[OK] {len(accounts)} sentetik SMB hesabı üretildi -> {passwords_file}")
    print(f"[OK] {len(logs)} başarısız giriş günlüğü (Event ID 4625) üretildi -> {logs_file}")


if __name__ == "__main__":
    main()