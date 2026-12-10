import csv
import json
import math
import re
from collections import Counter
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
REPORTS_DIR = BASE_DIR / "reports"

KEYBOARD_PATTERNS = [
    "1234", "2345", "3456", "4567", "5678", "6789", "0123",
    "qwerty", "asdf", "zxcv", "1q2w3e", "zaq12wsx", "qazwsx",
]

CORPORATE_KEYWORDS = [
    "sirket", "firma", "parola", "sifre", "admin", "yedek", "backup",
    "finans", "muhasebe", "operasyon", "yonetim", "pazar", "scan",
]

LEET_MAP = str.maketrans({
    "@": "a",
    "4": "a",
    "0": "o",
    "1": "i",
    "!": "i",
    "3": "e",
    "$": "s",
    "5": "s",
    "7": "t",
})


def load_common_passwords(filepath: Path) -> set[str]:
    """Çevrimdışı yaygın parola kara listesini yükler."""
    if not filepath.exists():
        return set()
    with filepath.open("r", encoding="utf-8") as f:
        return {line.strip().lower() for line in f if line.strip()}


def load_synthetic_accounts(filepath: Path) -> list[dict]:
    """Sentetik SMB hesap ve parola CSV dosyasını okur."""
    accounts = []
    with filepath.open("r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            row["password_age_days"] = int(row["password_age_days"])
            row["password_never_expires"] = row["password_never_expires"].strip().lower() == "true"
            accounts.append(row)
    return accounts


def calculate_shannon_entropy(password: str) -> float:
    """Parolanın Shannon entropisini (toplam bit cinsinden) hesaplar."""
    if not password:
        return 0.0
    counts = Counter(password)
    length = len(password)
    entropy_per_char = -sum((c / length) * math.log2(c / length) for c in counts.values())
    return round(entropy_per_char * length, 2)


def calculate_pool_entropy(password: str) -> float:
    """Karakter uzayına göre (keyspace) teorik entropiyi bit cinsinden hesaplar."""
    if not password:
        return 0.0
    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"\d", password):
        pool += 10
    if re.search(r"[^a-zA-Z0-9]", password):
        pool += 32
    if pool == 0:
        return 0.0
    return round(len(password) * math.log2(pool), 2)


def audit_single_account(account: dict, common_passwords: set[str]) -> dict:
    """Tek bir SMB hesabını çevrimdışı parola politikası kurallarına göre denetler."""
    password = account["password"]
    pwd_lower = password.lower()
    pwd_normalized = pwd_lower.translate(LEET_MAP)
    username = account["username"].lower()
    department = account["department"].lower()
    acc_type = account["account_type"].lower()
    age_days = account["password_age_days"]
    never_expires = account["password_never_expires"]

    violations = []
    risk_score = 0

    # 1. Uzunluk kontrolü (NIST SP 800-63B + SMB kurumsal öneri)
    min_len = 14 if acc_type in ("admin", "service") else 12
    if len(password) < 8:
        violations.append("Kritik uzunluk ihlali (< 8 karakter)")
        risk_score += 35
    elif len(password) < min_len:
        violations.append(f"Önerilen uzunluğun altında (< {min_len} karakter)")
        risk_score += 18

    # 2. Karakter sınıfı çeşitliliği (AD Karmaşıklık Politikası)
    has_lower = bool(re.search(r"[a-z]", password))
    has_upper = bool(re.search(r"[A-Z]", password))
    has_digit = bool(re.search(r"\d", password))
    has_special = bool(re.search(r"[^a-zA-Z0-9]", password))
    char_classes = sum([has_lower, has_upper, has_digit, has_special])

    if char_classes < 3:
        violations.append(f"Yetersiz karakter çeşitliliği ({char_classes}/4 sınıf)")
        risk_score += 20

    # 3. Çevrimdışı kara liste ve leetspeak eşleşmesi
    base_alpha = re.sub(r"[^a-z]", "", pwd_normalized)
    if pwd_lower in common_passwords or pwd_normalized in common_passwords or base_alpha in common_passwords:
        violations.append("Yaygın/sızdırılmış parola kara listesinde eşleşme")
        risk_score += 40

    # 4. Kullanıcı adı / departman / kurumsal kalıp benzerliği
    user_tokens = [t for t in re.split(r"[._-]", username) if len(t) >= 3]
    if any(token in pwd_lower for token in user_tokens):
        violations.append("Parola kullanıcı adını içeriyor")
        risk_score += 25

    if len(department) >= 3 and department in pwd_lower:
        violations.append("Parola departman adını içeriyor")
        risk_score += 15

    if any(kw in pwd_lower for kw in CORPORATE_KEYWORDS) and len(password) < 15:
        violations.append("Tahmin edilebilir kurumsal/sezonluk kalıp kullanımı")
        risk_score += 20

    # 5. Klavye ve ardışık desen kontrolü
    if any(pat in pwd_lower for pat in KEYBOARD_PATTERNS):
        violations.append("Ardışık rakam veya klavye dizilimi içeriyor")
        risk_score += 20

    # 6. Entropi hesaplaması
    shannon_bits = calculate_shannon_entropy(password)
    pool_bits = calculate_pool_entropy(password)
    if pool_bits < 50:
        violations.append(f"Düşük parola entropisi ({pool_bits} bit)")
        risk_score += 15

    # 7. SMB hesap hijyeni kontrolleri
    if acc_type == "guest":
        violations.append("Misafir (Guest) hesabı zayıf parolayla aktif")
        risk_score += 25

    if never_expires and len(violations) > 0:
        violations.append("Parola süresiz (Password Never Expires) olarak işaretli")
        risk_score += 12

    if age_days > 180:
        violations.append(f"Eski parola ({age_days} gündür değiştirilmemiş)")
        risk_score += 10

    # Ayrıcalıklı hesap (Admin / Service) risk çarpanı
    if acc_type in ("admin", "service") and risk_score > 0:
        risk_score = int(risk_score * 1.25)

    # Puanı 0-100 aralığına sabitle
    risk_score = min(100, risk_score)

    if risk_score >= 70:
        risk_level = "KRİTİK"
    elif risk_score >= 45:
        risk_level = "YÜKSEK"
    elif risk_score >= 20:
        risk_level = "ORTA"
    else:
        risk_level = "DÜŞÜK"

    return {
        "account_id": account["account_id"],
        "username": account["username"],
        "account_type": account["account_type"],
        "department": account["department"],
        "smb_share": account["smb_share"],
        "password_length": len(password),
        "char_classes": char_classes,
        "shannon_entropy": shannon_bits,
        "pool_entropy": pool_bits,
        "password_age_days": age_days,
        "password_never_expires": never_expires,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "policy_compliant": len(violations) == 0,
        "violations": violations,
    }


def run_password_audit(
    accounts_path: Path | None = None,
    blacklist_path: Path | None = None,
    output_path: Path | None = None,
) -> dict:
    """Tüm sentetik SMB hesaplarını denetler ve özet + detaylı sonuçları döndürür."""
    accounts_path = accounts_path or (DATA_DIR / "synthetic_passwords.csv")
    blacklist_path = blacklist_path or (DATA_DIR / "common_passwords.txt")
    output_path = output_path or (REPORTS_DIR / "password_audit_results.json")

    common_passwords = load_common_passwords(blacklist_path)
    accounts = load_synthetic_accounts(accounts_path)

    results = [audit_single_account(acc, common_passwords) for acc in accounts]
    results.sort(key=lambda x: x["risk_score"], reverse=True)

    level_counts = Counter(r["risk_level"] for r in results)
    violation_counts = Counter(v for r in results for v in r["violations"])
    compliant_count = sum(1 for r in results if r["policy_compliant"])
    avg_entropy = round(sum(r["pool_entropy"] for r in results) / len(results), 2) if results else 0.0

    summary = {
        "total_accounts": len(results),
        "compliant_accounts": compliant_count,
        "non_compliant_accounts": len(results) - compliant_count,
        "compliance_rate_pct": round((compliant_count / len(results)) * 100, 1) if results else 0.0,
        "average_pool_entropy_bits": avg_entropy,
        "risk_distribution": {
            "KRİTİK": level_counts.get("KRİTİK", 0),
            "YÜKSEK": level_counts.get("YÜKSEK", 0),
            "ORTA": level_counts.get("ORTA", 0),
            "DÜŞÜK": level_counts.get("DÜŞÜK", 0),
        },
        "top_violations": violation_counts.most_common(6),
    }

    payload = {"summary": summary, "accounts": results}

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)

    return payload


def main():
    audit_data = run_password_audit()
    s = audit_data["summary"]

    print("=" * 65)
    print("  SMB ÇEVRİMDIŞI PAROLA POLİTİKASI DENETİM ÖZETİ")
    print("=" * 65)
    print(f"Toplam Hesap           : {s['total_accounts']}")
    print(f"Politikaya Uyumlu      : {s['compliant_accounts']} (%{s['compliance_rate_pct']})")
    print(f"Politika İhlali Olan   : {s['non_compliant_accounts']}")
    print(f"Ortalama Entropi       : {s['average_pool_entropy_bits']} bit")
    print("-" * 65)
    print("Risk Dağılımı:")
    for level, count in s["risk_distribution"].items():
        print(f"  - {level:<8}: {count} hesap")
    print("-" * 65)
    print("En Yüksek Riskli İlk 5 SMB Hesabı:")
    for acc in audit_data["accounts"][:5]:
        print(
            f"  * {acc['username']:<15} ({acc['account_type']:<8}) | "
            f"Skor: {acc['risk_score']:>3}/100 [{acc['risk_level']}] | "
            f"İhlal sayısı: {len(acc['violations'])}"
        )
    print("=" * 65)
    print(f"[OK] Detaylı denetim çıktısı kaydedildi -> {REPORTS_DIR / 'password_audit_results.json'}")


if __name__ == "__main__":
    main()