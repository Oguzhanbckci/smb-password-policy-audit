"""
Kurumsal SMB (Server Message Block) dosya sunucusu için gerçekçi sentetik veri üretici:
- 120 SMB hesabı (Admin, Servis, Misafir/Test, 9 departmanda standart kullanıcılar, NTLM hash, parola tekrarı ve atıl hesap senaryoları)
- Windows Güvenlik Günlüğü olayları: Event ID 4625 (Başarısız SMB Girişi), 4740 (Hesap Kilitleme) ve 4624 (Saldırı Sonrası Başarılı Sızma Korelasyonu)
"""

from __future__ import annotations

import csv
import json
import random
from datetime import datetime, timedelta
from pathlib import Path

from src.ntlm_utils import compute_ntlm_hash

RANDOM_SEED = 42
DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def generate_synthetic_passwords(output_path: Path | None = None) -> list[dict]:
    """120 hesaplık kapsamlı kurumsal SMB hesap ve parola veri seti üretir."""
    random.seed(RANDOM_SEED)
    output_path = output_path or (DATA_DIR / "synthetic_passwords.csv")

    # (username, account_type, department, smb_share, password, age_days, never_expires, enabled, last_logon_days, smb_signing)
    core_accounts = [
        # 1. Ayrıcalıklı (Admin) Hesaplar (8 hesap)
        ("Administrator", "admin", "BT", r"\\FILESRV01\ADMIN$", "Admin123!", 410, True, True, 1, True),
        ("smb_admin", "admin", "BT", r"\\FILESRV01\C$", "Sirket2026!", 195, False, True, 0, True),
        ("bt_yonetici", "admin", "BT", r"\\FILESRV01\BT_Arsiv", "Kastamonu!47#MaviBulut", 25, False, True, 0, True),
        ("domain_ops_adm", "admin", "BT", r"\\FILESRV01\ADMIN$", "Mert.Kaya2025!", 140, False, True, 2, True),  # Standart hesabıyla aynı parolayı kullanıyor!
        ("backup_admin", "admin", "BT", r"\\FILESRV01\Yedekler", "Yedek2026!", 220, True, True, 5, False),
        ("sec_auditor_adm", "admin", "BT", r"\\FILESRV01\LogArsiv", "9v$Qm2!xLp7@Zr4#Wt", 14, False, True, 1, True),
        ("storage_admin", "admin", "BT", r"\\FILESRV01\SAN_Root", "Karadeniz#61!Firtina2026", 32, False, True, 3, True),
        ("legacy_dom_adm", "admin", "BT", r"\\FILESRV01\ADMIN$", "p@ssw0rd", 540, True, True, 125, False),

        # 2. Servis Hesapları (12 hesap - gMSA adayları ve eski servisler)
        ("svc_backup", "service", "BT", r"\\FILESRV01\Yedekler", "backup123", 620, True, True, 0, False),
        ("svc_scanner", "service", "Operasyon", r"\\FILESRV01\Tarama", "Scan2025", 500, True, True, 0, False),
        ("svc_erp", "service", "Finans", r"\\FILESRV01\Finans", "Erp#Sync92!Kaya84", 110, True, True, 0, True),
        ("svc_printer_mfp", "service", "Genel", r"\\FILESRV01\Tarama", "ricoh", 780, True, True, 1, False),
        ("svc_sql_dump", "service", "BT", r"\\FILESRV01\DB_Backup", "sa123456", 450, True, True, 0, False),
        ("svc_nas_repl", "service", "BT", r"\\FILESRV01\Yedekler", "7Kp!9mW$2xLz#4nQ8vR!", 45, False, True, 0, True),
        ("svc_hr_portal", "service", "IK", r"\\FILESRV01\IK_Ozluk", "Ik2026!", 210, True, True, 0, True),
        ("svc_crm_sync", "service", "Satis", r"\\FILESRV01\Satis", "Crm!Sync#88$Bulut24", 60, False, True, 0, True),
        ("svc_av_deploy", "service", "BT", r"\\FILESRV01\BT_Arsiv", "welcome123", 390, True, True, 110, False),
        ("svc_sftp_bridge", "service", "Lojistik", r"\\FILESRV01\Lojistik", "Lojistik123", 305, True, True, 2, False),
        ("svc_bi_etl", "service", "Yonetim", r"\\FILESRV01\Raporlar", "Etl$Pipeline94! Veri#26", 28, False, True, 0, True),
        ("svc_old_fax", "service", "Operasyon", r"\\FILESRV01\Tarama", "123456", 910, True, False, 400, False),

        # 3. Misafir / Varsayılan / Ortak Paylaşım Hesapları (6 hesap)
        ("guest", "guest", "Genel", r"\\FILESRV01\Public", "guest", 900, True, True, 12, False),
        ("DefaultAccount", "guest", "Genel", r"\\FILESRV01\Public", "default", 900, True, False, 900, False),
        ("smb_test", "standard", "BT", r"\\FILESRV01\Public", "123456", 340, True, True, 98, False),
        ("stajyer_ortak", "standard", "IK", r"\\FILESRV01\Public", "stajyer123", 280, True, True, 4, False),
        ("depo_kiosk", "standard", "Lojistik", r"\\FILESRV01\Lojistik", "depo123", 415, True, True, 0, False),
        ("toplanti_odasi", "guest", "Genel", r"\\FILESRV01\Sunumlar", "12345678", 520, True, True, 15, False),
    ]

    # 4. 94 Standart Kurumsal Kullanıcı (Gerçekçi dağılım: zayıf sözlük, klasik AD uyumlu sezonluk, parola tekrarı, güçlü passphrase)
    standard_users_spec = [
        # Parola tekrar kullanımı (domain_ops_adm ile aynı parolayı kullanan BT personeli -> Lateral Movement riski!)
        ("mert.kaya", "BT", r"\\FILESRV01\BT_Arsiv", "Mert.Kaya2025!", 140, False, True, 1, True),
        # Sirket2026! ortak kurumsal başlangıç parolasını değiştirmeyenler (Password Spraying kurbanları!)
        ("burak.koc", "Satis", r"\\FILESRV01\Satis", "Sirket2026!", 88, False, True, 1, True),
        ("selma.acar", "Pazarlama", r"\\FILESRV01\Pazarlama", "Sirket2026!", 76, False, True, 2, False),
        ("okan.yavuz", "Lojistik", r"\\FILESRV01\Lojistik", "Sirket2026!", 102, False, True, 0, False),
        # Klasik 8+ karakter & 3 sınıf AD politikasını GEÇEN ama gerçekte çok zayıf sezonluk/kurumsal parolalar
        ("ayse.kaya", "Finans", r"\\FILESRV01\Finans", "Finans2026!", 95, False, True, 0, True),
        ("mustafa.sahin", "IK", r"\\FILESRV01\IK_Ozluk", "Qwerty1234!", 130, False, True, 1, True),
        ("elif.aydin", "Satis", r"\\FILESRV01\Satis", "Elif.2026!", 150, False, True, 3, False),
        ("deniz.kurt", "Operasyon", r"\\FILESRV01\Operasyon", "Operasyon1!", 70, False, True, 0, True),
        ("gizem.aslan", "Muhasebe", r"\\FILESRV01\Finans", "Gizem1995!", 115, False, True, 2, True),
        ("volkan.tas", "Yonetim", r"\\FILESRV01\Yonetim", "Yonetim2026*", 65, False, True, 1, True),
        ("ece.yalcin", "Pazarlama", r"\\FILESRV01\Pazarlama", "Pazar2026!", 54, False, True, 0, False),
        ("sinan.erdem", "Finans", r"\\FILESRV01\Finans", "Bahar2026!", 42, False, True, 1, True),
        ("dilara.keskin", "Hukuk", r"\\FILESRV01\Hukuk", "Ankara06!", 84, False, True, 2, True),
        ("tolga.ari", "ArGe", r"\\FILESRV01\ArGe", "Istanbul34!", 112, False, True, 0, True),
        ("buse.akin", "IK", r"\\FILESRV01\IK_Ozluk", "Welcome2026!", 63, False, True, 4, True),
        ("cagri.bulut", "Satis", r"\\FILESRV01\Satis", "Galatasaray1905!", 175, False, True, 1, False),
        ("eren.kaplan", "Operasyon", r"\\FILESRV01\Operasyon", "Fenerbahce1907!", 190, False, True, 3, False),
        ("melis.soylu", "Muhasebe", r"\\FILESRV01\Finans", "Muhasebe2026!", 77, False, True, 0, True),
        ("koray.tekin", "Lojistik", r"\\FILESRV01\Lojistik", "Kocaeli41*", 128, False, True, 2, False),
        ("yasemin.oz", "Yonetim", r"\\FILESRV01\Yonetim", "Turkiye2026!", 51, False, True, 1, True),
        ("baris.tuna", "BT", r"\\FILESRV01\BT_Arsiv", "P@ssw0rd123", 164, False, True, 0, True),
        ("hande.guler", "Pazarlama", r"\\FILESRV01\Pazarlama", "Kis2026!Ofis", 39, False, True, 5, False),
        ("ufuk.cicek", "ArGe", r"\\FILESRV01\ArGe", "Arge2026#Test", 91, False, True, 1, True),
        ("seda.bozkurt", "Hukuk", r"\\FILESRV01\Hukuk", "Seda1234!", 145, False, True, 2, True),

        # Doğrudan sızdırılmış / çok zayıf sözlük ve klavye parolaları
        ("ahmet.yilmaz", "Finans", r"\\FILESRV01\Finans", "ahmet123", 215, False, True, 0, True),
        ("fatma.celik", "IK", r"\\FILESRV01\IK_Ozluk", "parola123", 300, False, True, 7, False),
        ("emre.ozturk", "Satis", r"\\FILESRV01\Satis", "12345678", 275, False, True, 1, False),
        ("can.aksoy", "Operasyon", r"\\FILESRV01\Operasyon", "can.aksoy1", 180, False, True, 2, False),
        ("hakan.polat", "Operasyon", r"\\FILESRV01\Operasyon", "1q2w3e4r", 260, False, True, 4, False),
        ("onur.kilic", "Muhasebe", r"\\FILESRV01\Finans", "muhasebe123", 400, True, True, 1, False),
        ("tugba.kara", "Yonetim", r"\\FILESRV01\Yonetim", "istanbul123", 310, False, True, 6, True),
        ("berk.uzun", "BT", r"\\FILESRV01\BT_Arsiv", "p@ssw0rd", 240, False, True, 3, False),  # legacy_dom_adm ile aynı hash!
        ("murat.avci", "Lojistik", r"\\FILESRV01\Lojistik", "qwerty123", 295, False, True, 2, False),
        ("esra.kocak", "Satis", r"\\FILESRV01\Satis", "sifre123", 220, False, True, 5, False),
        ("kemal.dogan", "Operasyon", r"\\FILESRV01\Operasyon", "123456789", 350, False, True, 14, False),
        ("aylin.sezer", "Pazarlama", r"\\FILESRV01\Pazarlama", "merhaba123", 198, False, True, 8, False),
        ("halil.ural", "Lojistik", r"\\FILESRV01\Lojistik", "trabzon61", 270, False, True, 1, False),
        ("gamze.ipek", "IK", r"\\FILESRV01\IK_Ozluk", "asdfghjkl", 230, False, True, 11, False),
        ("orhan.veli", "Muhasebe", r"\\FILESRV01\Finans", "fatura123", 185, False, True, 0, False),
        ("cansu.dere", "Pazarlama", r"\\FILESRV01\Pazarlama", "iloveyou", 320, False, True, 19, False),
        ("tarik.menguc", "Operasyon", r"\\FILESRV01\Operasyon", "zaq12wsx", 205, False, True, 3, False),
        ("sibell.can", "Satis", r"\\FILESRV01\Satis", "satis123", 245, False, True, 2, False),

        # İşten ayrılmış / Atıl (Dormant veya Devre Dışı) hesaplar
        ("eskipersonel.ali", "standard", r"\\FILESRV01\Satis", "sirket2024", 680, False, False, 320, False),
        ("eskipersonel.eda", "standard", r"\\FILESRV01\Finans", "finans2025", 430, False, False, 210, False),
        ("uzunizin.cem", "IK", r"\\FILESRV01\IK_Ozluk", "parola2025", 370, False, True, 165, False),
        ("danisman.ext", "Hukuk", r"\\FILESRV01\Hukuk", "temp1234", 290, True, True, 142, False),

        # Orta seviye parolalar (10-12 karakter, sözlükte yok ama NIST 12/60-bit sınırında)
        ("levent.kiran", "Finans", r"\\FILESRV01\Finans", "Kiran#45Fin", 64, False, True, 1, True),
        ("nalan.erturk", "Hukuk", r"\\FILESRV01\Hukuk", "MaviDosya!92", 48, False, True, 0, True),
        ("oguz.ergin", "ArGe", r"\\FILESRV01\ArGe", " Tensor#84Lab", 37, False, True, 0, True),
        ("pelin.su", "Pazarlama", r"\\FILESRV01\Pazarlama", "Kahve!Molasi7", 55, False, True, 2, True),
        ("ramazan.isik", "Lojistik", r"\\FILESRV01\Lojistik", "Liman_Kargo82", 73, False, True, 1, True),
        ("sevgi.mutlu", "IK", r"\\FILESRV01\IK_Ozluk", "Bahce*Cicek34", 82, False, True, 3, True),
        ("tamer.yigit", "Operasyon", r"\\FILESRV01\Operasyon", "Vardiya#Gece9", 94, False, True, 0, True),
        ("umut.sarac", "Satis", r"\\FILESRV01\Satis", "Hedef!Ceyrek4", 41, False, True, 1, True),

        # Güçlü NIST SP 800-63B & CIS Uyumlu Parolalar / Parola İfadeleri (Passphrases - 40 hesap)
        ("mehmet.demir", "Finans", r"\\FILESRV01\Finans", "Kirmizi-Cay-74!Soguk", 18, False, True, 0, True),
        ("zeynep.arslan", "IK", r"\\FILESRV01\IK_Ozluk", "MaviPencere92$Deniz", 40, False, True, 1, True),
        ("selin.yildiz", "Satis", r"\\FILESRV01\Satis", "Tuzlu#Kahve81!Sabah", 12, False, True, 0, True),
        ("merve.dogan", "Operasyon", r"\\FILESRV01\Operasyon", "YesilOrman!63#Ruzgar", 31, False, True, 2, True),
        ("serkan.cetin", "Muhasebe", r"\\FILESRV01\Finans", "Buzlu_Cinar_48%Gece", 22, False, True, 0, True),
        ("kaan.erdogan", "Pazarlama", r"\\FILESRV01\Pazarlama", "SariTren77@Istasyon!", 15, False, True, 1, True),
        ("alper.gungor", "BT", r"\\FILESRV01\BT_Arsiv", "Kuzey$Yildizi53#Fener", 27, False, True, 0, True),
        ("betul.karaca", "Hukuk", r"\\FILESRV01\Hukuk", "Adalet!Terazi89@Kitap", 34, False, True, 1, True),
        ("cemil.meric", "ArGe", r"\\FILESRV01\ArGe", "Kuantum_Dalga_67!Atom", 19, False, True, 0, True),
        ("defne.sam", "Finans", r"\\FILESRV01\Finans", "Bakir#Cezve42$Köpük!", 46, False, True, 2, True),
        ("engin.altan", "Yonetim", r"\\FILESRV01\Yonetim", "Derin_Vadiler_91#Kartal", 58, False, True, 1, True),
        ("feride.hilal", "IK", r"\\FILESRV01\IK_Ozluk", "MorSalkim!38@BaharDal", 23, False, True, 0, True),
        ("gokhan.töre", "Lojistik", r"\\FILESRV01\Lojistik", "DemirKöprü#75!NehirAk", 67, False, True, 3, True),
        ("hazal.filiz", "Pazarlama", r"\\FILESRV01\Pazarlama", "Gunesli_Sahil_29$Kum!", 14, False, True, 0, True),
        ("ilker.kaleli", "ArGe", r"\\FILESRV01\ArGe", "Foton!Mercek83#Tayf2", 52, False, True, 1, True),
        ("jale.arikan", "Muhasebe", r"\\FILESRV01\Finans", "Keten_Defter_64@Kalem!", 38, False, True, 0, True),
        ("kerem.bursin", "Satis", r"\\FILESRV01\Satis", "Ruzgar#Yelken57!Ada9", 29, False, True, 2, True),
        ("alev.ozkan", "Hukuk", r"\\FILESRV01\Hukuk", "Mühürlü_Zarf_86!Belge", 44, False, True, 1, True),
        ("melih.gok", "BT", r"\\FILESRV01\BT_Arsiv", "4x!P9m#Qv7$Lk2@Wz8Rn", 11, False, True, 0, True),
        ("nesrin.cavad", "Operasyon", r"\\FILESRV01\Operasyon", "Turuncu_Baret_71#Saha!", 61, False, True, 1, True),
        ("ozan.guven", "ArGe", r"\\FILESRV01\ArGe", "Silikon#Vadi96!Devre4", 33, False, True, 0, True),
        ("pinar.deniz", "Hukuk", r"\\FILESRV01\Hukuk", "Zeytin_Dali_54@Baris!", 26, False, True, 2, True),
        ("ridvan.dilmen", "Lojistik", r"\\FILESRV01\Lojistik", "UzunYol#39!KuzeyRota", 49, False, True, 1, True),
        ("sarp.apak", "Pazarlama", r"\\FILESRV01\Pazarlama", "Sinema_Perde_82#Isik!", 17, False, True, 0, True),
        ("tuba.buyuk", "Yonetim", r"\\FILESRV01\Yonetim", "Kristal#Avize68!Salon", 72, False, True, 4, True),
        ("ugur.yucel", "Finans", r"\\FILESRV01\Finans", "Gümüs_Pusula_93$Yön!", 35, False, True, 1, True),
        ("vedat.milor", "Yonetim", r"\\FILESRV01\Yonetim", "Sıcak_Ekmek_47#Zeytin!", 21, False, True, 2, True),
        ("yigit.ozsener", "ArGe", r"\\FILESRV01\ArGe", "Kutup!Yildizi79@Gece3", 56, False, True, 0, True),
        ("zuhal.olcay", "IK", r"\\FILESRV01\IK_Ozluk", "Piyano_Nota_62#Sahne!", 43, False, True, 1, True),
        ("arda.turan", "Satis", r"\\FILESRV01\Satis", "Celik#Kalkan85!Kale4", 28, False, True, 0, True),
        ("beril.pozam", "Muhasebe", r"\\FILESRV01\Finans", "cam_Kavanoz_51$Reçel!", 66, False, True, 3, True),
        ("cihan.unal", "Hukuk", r"\\FILESRV01\Hukuk", "Antik_Sütun_73#Mermer!", 30, False, True, 1, True),
        ("damla.sonmez", "Pazarlama", r"\\FILESRV01\Pazarlama", "Yagmur#Damla69!Toprak", 16, False, True, 0, True),
        ("ekin.koc", "BT", r"\\FILESRV01\BT_Arsiv", "6z#Tn4!Wp9@Bv2$Km7Qx", 9, False, True, 0, True),
        ("furkan.andic", "Operasyon", r"\\FILESRV01\Operasyon", "Bakir_Kablo_88#Enerji!", 53, False, True, 2, True),
        ("gonca.vuslateri", "IK", r"\\FILESRV01\IK_Ozluk", "İpek_Kumas_46@Desen!", 39, False, True, 1, True),
        ("halit.ergenc", "Yonetim", r"\\FILESRV01\Yonetim", "Büyük_Çınar_95#Gölge!", 24, False, True, 0, True),
        ("irem.helvaci", "Satis", r"\\FILESRV01\Satis", "Serin#Yayla78!Bulut6", 47, False, True, 1, True),
        ("kaan.urganci", "Finans", r"\\FILESRV01\Finans", "Altin_Anahtar_65$Kasa!", 32, False, True, 0, True),
        ("lale.mansur", "ArGe", r"\\FILESRV01\ArGe", "Derin#Uzay97!Teleskop", 20, False, True, 1, True),
    ]

    all_raw = list(core_accounts)
    for username, dept, share, pwd, age, never_exp, enabled, last_logon, signing in standard_users_spec:
        dept_clean = "Satis" if dept == "standard" else dept
        all_raw.append((username, "standard", dept_clean, share, pwd, age, never_exp, enabled, last_logon, signing))

    records = []
    for idx, (
        username,
        acc_type,
        dept,
        share,
        pwd,
        age_days,
        never_exp,
        enabled,
        last_logon_days,
        smb_signing,
    ) in enumerate(all_raw, start=1):
        clean_pwd = pwd.strip()
        records.append({
            "account_id": f"SMB-{idx:03d}",
            "username": username,
            "account_type": acc_type,
            "department": dept,
            "smb_share": share,
            "password": clean_pwd,
            "ntlm_hash": compute_ntlm_hash(clean_pwd),
            "password_age_days": age_days,
            "password_never_expires": never_exp,
            "account_enabled": enabled,
            "last_logon_days": last_logon_days,
            "smb_signing_required": smb_signing,
        })

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=records[0].keys())
        writer.writeheader()
        writer.writerows(records)

    return records


def generate_failed_login_logs(accounts: list[dict], output_path: Path | None = None) -> list[dict]:
    """
    Windows Güvenlik Günlüğü (Event ID 4625, 4740 ve saldırı sonrası 4624 sızma korelasyonu)
    yapısını modelleyen çok senaryolu SMB kimlik doğrulama kayıtları üretir.
    """
    random.seed(RANDOM_SEED)
    output_path = output_path or (DATA_DIR / "failed_login_logs.json")
    logs: list[dict] = []
    base_day = datetime(2026, 12, 9, 8, 0, 0)

    active_accounts = [a for a in accounts if a["account_enabled"]]
    valid_usernames = [a["username"] for a in active_accounts]
    share_map = {a["username"]: a["smb_share"] for a in accounts}

    def add_event(
        ts: datetime,
        event_id: int,
        src_ip: str,
        workstation: str,
        username: str,
        share: str,
        ntstatus: str,
        reason: str,
        smb_version: str = "SMBv3",
        auth_pkg: str = "NTLMv2",
        scenario_tag: str = "baseline",
    ) -> None:
        logs.append({
            "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%S"),
            "event_id": event_id,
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
            "scenario_tag": scenario_tag,
        })

    # 1. Normal mesai içi kullanıcı parola yazım hataları (85 kayıt, 40 farklı iş istasyonu)
    standard_users = [a["username"] for a in active_accounts if a["account_type"] == "standard"]
    for _ in range(85):
        user = random.choice(standard_users)
        ts = base_day + timedelta(minutes=random.randint(0, 630), seconds=random.randint(0, 59))
        host_num = random.randint(10, 55)
        add_event(
            ts=ts,
            event_id=4625,
            src_ip=f"192.168.10.{host_num}",
            workstation=f"PC-OFIS-{host_num:02d}",
            username=user,
            share=share_map[user],
            ntstatus="0xC000006A",
            reason="STATUS_WRONG_PASSWORD",
            smb_version="SMBv3",
            auth_pkg=random.choice(["Kerberos", "Kerberos", "NTLMv2"]),
            scenario_tag="benign_typo",
        )

    # 2. Yüksek Hızlı Brute-Force Saldırısı: 192.168.10.145 -> Administrator & backup_admin
    bf_start = datetime(2026, 12, 9, 14, 10, 0)
    for i in range(65):
        ts = bf_start + timedelta(seconds=i * 3 + random.randint(0, 1))
        if i < 50:
            status, reason = "0xC000006A", "STATUS_WRONG_PASSWORD"
        else:
            status, reason = "0xC0000234", "STATUS_ACCOUNT_LOCKED_OUT"
        add_event(
            ts=ts,
            event_id=4625,
            src_ip="192.168.10.145",
            workstation="UNKNOWN-HOST",
            username="Administrator",
            share=r"\\FILESRV01\ADMIN$",
            ntstatus=status,
            reason=reason,
            smb_version="SMBv2",
            auth_pkg="NTLMv2",
            scenario_tag="brute_force",
        )
        if i == 49:
            # 50. denemede eski varsayılan sistemde hesap kilitlenme olayı (Event ID 4740)
            add_event(
                ts=ts + timedelta(seconds=1),
                event_id=4740,
                src_ip="192.168.10.145",
                workstation="UNKNOWN-HOST",
                username="Administrator",
                share=r"\\FILESRV01\ADMIN$",
                ntstatus="0xC0000234",
                reason="ACCOUNT_LOCKED_OUT_EVENT",
                smb_version="SMBv2",
                auth_pkg="NTLMv2",
                scenario_tag="brute_force",
            )

    # İkinci Brute-Force dalgası: 192.168.10.145 -> backup_admin (28 deneme)
    bf2_start = datetime(2026, 12, 9, 14, 18, 0)
    for i in range(28):
        ts = bf2_start + timedelta(seconds=i * 4)
        add_event(
            ts=ts,
            event_id=4625,
            src_ip="192.168.10.145",
            workstation="UNKNOWN-HOST",
            username="backup_admin",
            share=r"\\FILESRV01\Yedekler",
            ntstatus="0xC000006A",
            reason="STATUS_WRONG_PASSWORD",
            smb_version="SMBv2",
            auth_pkg="NTLMv2",
            scenario_tag="brute_force",
        )

    # 3. Tek Kaynaktan Password Spraying ("Sirket2026!" denemesi) + Başarılı Sızma (Event ID 4624)!
    spray_start = datetime(2026, 12, 9, 16, 35, 0)
    spray_pool = [u for u in valid_usernames if u not in ("guest", "Administrator")][:48]
    compromised_in_spray = {"smb_admin", "burak.koc", "selma.acar", "okan.yavuz"}
    for idx, user in enumerate(spray_pool):
        ts = spray_start + timedelta(seconds=idx * 18 + random.randint(0, 5))
        if user in compromised_in_spray:
            # Önce 1 yanlış parola ("Sirket2025!"), ardından ikinci turda doğru tahmin ("Sirket2026!") -> 4624!
            add_event(
                ts=ts,
                event_id=4625,
                src_ip="10.0.50.23",
                workstation="KALI-VPN-GW",
                username=user,
                share=r"\\FILESRV01\IPC$",
                ntstatus="0xC000006A",
                reason="STATUS_WRONG_PASSWORD",
                smb_version="SMBv2",
                auth_pkg="NTLMv2",
                scenario_tag="password_spraying",
            )
            add_event(
                ts=ts + timedelta(minutes=16),
                event_id=4624,
                src_ip="10.0.50.23",
                workstation="KALI-VPN-GW",
                username=user,
                share=share_map[user],
                ntstatus="0x00000000",
                reason="STATUS_SUCCESS_AFTER_SPRAY",
                smb_version="SMBv2",
                auth_pkg="NTLMv2",
                scenario_tag="compromise_after_spray",
            )
        else:
            add_event(
                ts=ts,
                event_id=4625,
                src_ip="10.0.50.23",
                workstation="KALI-VPN-GW",
                username=user,
                share=r"\\FILESRV01\IPC$",
                ntstatus="0xC000006A",
                reason="STATUS_WRONG_PASSWORD",
                smb_version="SMBv2",
                auth_pkg="NTLMv2",
                scenario_tag="password_spraying",
            )

    # 4. Dağıtık (Distributed / Coordinated) Password Spraying: 8 vekil düğümden (düğüm başına 4 hesap -> tekil IP eşiği olan 6'nın altında kalarak tekil kuralı atlatır!)
    dist_start = datetime(2026, 12, 9, 21, 10, 0)
    dist_ips = [f"172.16.80.{11 + k}" for k in range(8)]
    dist_targets = valid_usernames[20:52]  # 32 farklı hesap (8 düğüm x 4 hesap)
    for idx, user in enumerate(dist_targets):
        node_idx = idx % len(dist_ips)
        node_ip = dist_ips[node_idx]
        ts = dist_start + timedelta(seconds=idx * 22)
        add_event(
            ts=ts,
            event_id=4625,
            src_ip=node_ip,
            workstation=f"PROXY-NODE-{node_idx + 1:02d}",
            username=user,
            share=r"\\FILESRV01\IPC$",
            ntstatus="0xC000006A",
            reason="STATUS_WRONG_PASSWORD",
            smb_version="SMBv3",
            auth_pkg="NTLMv2",
            scenario_tag="distributed_spraying",
        )

    # 5. Anonim Null-Session (IPC$) Yoklaması + Kullanıcı Adı Keşfi (Enumeration): 192.168.10.201
    enum_start = datetime(2026, 12, 9, 11, 15, 0)
    for j in range(6):
        add_event(
            ts=enum_start + timedelta(seconds=j * 4),
            event_id=4625,
            src_ip="192.168.10.201",
            workstation="LAPTOP-MISAFIR",
            username="ANONYMOUS LOGON",
            share=r"\\FILESRV01\IPC$",
            ntstatus="0xC0000022",
            reason="STATUS_ACCESS_DENIED_NULL_SESSION",
            smb_version="SMBv2",
            auth_pkg="NTLMv2",
            scenario_tag="null_session_probe",
        )

    fake_users = [
        "root", "admin1", "sqladmin", "yedek", "backup", "test1", "ftpuser",
        "sa", "support", "helpdesk", "manager", "ceo", "hr_admin", "smbuser", "oracle",
        "postgres", "jenkins", "ansible", "webadmin", "sysadmin", "domainadmin",
        "fileserver", "nasadmin", "scanner1", "muhasebe_ortak", "finans_mudur",
    ]
    for idx, fake_user in enumerate(fake_users):
        ts = enum_start + timedelta(seconds=30 + idx * 6)
        add_event(
            ts=ts,
            event_id=4625,
            src_ip="192.168.10.201",
            workstation="LAPTOP-MISAFIR",
            username=fake_user,
            share=r"\\FILESRV01\IPC$",
            ntstatus="0xC0000064",
            reason="STATUS_NO_SUCH_USER",
            smb_version="SMBv2",
            auth_pkg="NTLMv2",
            scenario_tag="user_enumeration",
        )

    # 6. Gece Mesai Dışı Eski Protokol / Downgrade & Relay Girişimi (SMBv1 + NTLMv1) - 03:12
    night_start = datetime(2026, 12, 10, 3, 12, 0)
    night_targets = [
        ("svc_backup", r"\\FILESRV01\Yedekler", "0xC000006A", "STATUS_WRONG_PASSWORD"),
        ("svc_scanner", r"\\FILESRV01\Tarama", "0xC000006A", "STATUS_WRONG_PASSWORD"),
        ("svc_sql_dump", r"\\FILESRV01\DB_Backup", "0xC000006A", "STATUS_WRONG_PASSWORD"),
        ("onur.kilic", r"\\FILESRV01\Finans", "0xC000006A", "STATUS_WRONG_PASSWORD"),
        ("DefaultAccount", r"\\FILESRV01\Public", "0xC0000072", "STATUS_ACCOUNT_DISABLED"),
        ("svc_old_fax", r"\\FILESRV01\Tarama", "0xC0000072", "STATUS_ACCOUNT_DISABLED"),
    ]
    for round_idx in range(4):
        for idx, (user, share, status, reason) in enumerate(night_targets):
            ts = night_start + timedelta(seconds=(round_idx * 6 + idx) * 11)
            add_event(
                ts=ts,
                event_id=4625,
                src_ip="192.168.10.199",
                workstation="LEGACY-NAS-RELAY",
                username=user,
                share=share,
                ntstatus=status,
                reason=reason,
                smb_version="SMBv1",
                auth_pkg="NTLMv1",
                scenario_tag="legacy_protocol_abuse",
            )

    # 7. Eski Sızıntı Listesiyle Devre Dışı / Ayrılmış Personel Hesaplarını Yoklama (Credential Stuffing)
    stuff_start = datetime(2026, 12, 9, 23, 40, 0)
    stale_targets = [
        ("eskipersonel.ali", r"\\FILESRV01\Satis", "0xC0000072", "STATUS_ACCOUNT_DISABLED"),
        ("eskipersonel.eda", r"\\FILESRV01\Finans", "0xC0000072", "STATUS_ACCOUNT_DISABLED"),
        ("svc_old_fax", r"\\FILESRV01\Tarama", "0xC0000072", "STATUS_ACCOUNT_DISABLED"),
        ("DefaultAccount", r"\\FILESRV01\Public", "0xC0000072", "STATUS_ACCOUNT_DISABLED"),
        ("uzunizin.cem", r"\\FILESRV01\IK_Ozluk", "0xC0000071", "STATUS_PASSWORD_EXPIRED"),
        ("danisman.ext", r"\\FILESRV01\Hukuk", "0xC0000193", "STATUS_ACCOUNT_EXPIRED"),
    ]
    for r in range(3):
        for idx, (user, share, status, reason) in enumerate(stale_targets):
            ts = stuff_start + timedelta(seconds=(r * 6 + idx) * 9)
            add_event(
                ts=ts,
                event_id=4625,
                src_ip="10.0.50.99",
                workstation="EXT-VPN-CLIENT",
                username=user,
                share=share,
                ntstatus=status,
                reason=reason,
                smb_version="SMBv3",
                auth_pkg="NTLMv2",
                scenario_tag="disabled_account_probing",
            )

    logs.sort(key=lambda x: x["timestamp"])

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as f:
        json.dump(logs, f, indent=2, ensure_ascii=False)

    return logs


def main() -> None:
    passwords_file = DATA_DIR / "synthetic_passwords.csv"
    logs_file = DATA_DIR / "failed_login_logs.json"

    accounts = generate_synthetic_passwords(passwords_file)
    logs = generate_failed_login_logs(accounts, logs_file)

    print(f"[OK] {len(accounts)} sentetik SMB hesabı üretildi -> {passwords_file}")
    print(f"[OK] {len(logs)} SMB güvenlik günlüğü (4625/4740/4624) üretildi -> {logs_file}")


if __name__ == "__main__":
    main()
