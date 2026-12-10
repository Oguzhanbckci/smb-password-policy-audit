"""
Çevrimdışı SMB Parola Politikası, Entropi, NTLM Hash Tekrar Kullanımı ve Kırılma Direnci Denetçisi.
"""

from __future__ import annotations

import csv
import json
import math
import re
from collections import Counter, defaultdict
from pathlib import Path

from src.ntlm_utils import compute_ntlm_hash, estimate_crack_times

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
REPORTS_DIR = BASE_DIR / "reports"

KEYBOARD_PATTERNS = [
    "1234", "2345", "3456", "4567", "5678", "6789", "0123", "9876", "6543",
    "qwerty", "qwertz", "asdf", "zxcv", "1q2w3e", "zaq12wsx", "qazwsx", "1qaz2wsx",
]

CORPORATE_SEASONAL_KEYWORDS = [
    "sirket", "firma", "holding", "kurumsal", "parola", "sifre", "admin",
    "yedek", "backup", "finans", "muhasebe", "operasyon", "yonetim", "pazar",
    "satis", "lojistik", "hukuk", "arge", "scan", "welcome", "bahar", "yaz",
    "kis", "sonbahar", "istanbul", "ankara", "izmir", "trabzon", "kocaeli",
    "turkiye", "galatasaray", "fenerbahce", "besiktas", "stajyer", "depo",
]

YEAR_PATTERN = re.compile(r"(19\d{2}|20[0-3]\d)")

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
    """Çevrimdışı yaygın/sızdırılmış parola kara listesini yükler."""
    if not filepath.exists():
        return set()
    with filepath.open("r", encoding="utf-8") as f:
        return {line.strip().lower() for line in f if line.strip()}


def load_synthetic_accounts(filepath: Path) -> list[dict]:
    """Sentetik SMB hesap CSV dosyasını okur ve veri tiplerini dönüştürür."""
    accounts = []
    with filepath.open("r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            row["password_age_days"] = int(row["password_age_days"])
            row["password_never_expires"] = row["password_never_expires"].strip().lower() == "true"
            row["account_enabled"] = row.get("account_enabled", "True").strip().lower() == "true"
            row["last_logon_days"] = int(row.get("last_logon_days", 0))
            row["smb_signing_required"] = row.get("smb_signing_required", "True").strip().lower() == "true"
            if not row.get("ntlm_hash"):
                row["ntlm_hash"] = compute_ntlm_hash(row["password"])
            accounts.append(row)
    return accounts


def calculate_shannon_entropy(password: str) -> float:
    """Parolanın Shannon bilgi entropisini (toplam bit cinsinden) hesaplar."""
    if not password:
        return 0.0
    counts = Counter(password)
    length = len(password)
    entropy_per_char = -sum((c / length) * math.log2(c / length) for c in counts.values())
    return round(entropy_per_char * length, 2)


def calculate_pool_entropy(password: str) -> float:
    """Karakter havuzuna (keyspace) dayalı teorik üst sınır entropiyi bit cinsinden hesaplar."""
    if not password:
        return 0.0
    pool = 0
    if re.search(r"[a-zçğıöşü]", password):
        pool += 26
    if re.search(r"[A-ZÇĞİÖŞÜ]", password):
        pool += 26
    if re.search(r"\d", password):
        pool += 10
    if re.search(r"[^a-zA-ZçğıöşüÇĞİÖŞÜ0-9]", password):
        pool += 32
    if pool == 0:
        return 0.0
    return round(len(password) * math.log2(pool), 2)


def calculate_effective_entropy(
    password: str,
    pool_bits: float,
    in_blacklist: bool,
    has_corp_pattern: bool,
    has_keyboard_pattern: bool,
    has_user_or_dept: bool,
    has_year: bool,
) -> float:
    """
    Saldırganların kural tabanlı (Hashcat rules + mask) saldırılarını hesaba katan
    desen cezalı 'Etkin Entropi' (Effective Entropy) metriği.
    """
    if in_blacklist:
        return round(min(pool_bits * 0.22, 16.0), 2)

    effective = pool_bits
    if has_corp_pattern:
        effective -= 22.0
    if has_user_or_dept:
        effective -= 18.0
    if has_keyboard_pattern:
        effective -= 16.0
    if has_year:
        effective -= 9.0

    return round(max(12.0, effective), 2)


def detect_ntlm_hash_reuse(accounts: list[dict]) -> tuple[dict[str, list[str]], list[dict]]:
    """
    Aynı NTLM özetini (MD4) paylaşan hesap kümelerini ve ayrıcalıklı-standart hesaplar arası
    Pass-the-Hash / Yanal Hareket (Lateral Movement) risklerini tespit eder.
    """
    by_hash: dict[str, list[dict]] = defaultdict(list)
    for acc in accounts:
        by_hash[acc["ntlm_hash"]].append(acc)

    hash_to_users: dict[str, list[str]] = {}
    clusters: list[dict] = []

    for ntlm_hash, members in by_hash.items():
        if len(members) > 1:
            usernames = [m["username"] for m in members]
            roles = sorted({m["account_type"] for m in members})
            cross_privilege = ("admin" in roles or "service" in roles) and "standard" in roles
            hash_to_users[ntlm_hash] = usernames
            clusters.append({
                "ntlm_hash": ntlm_hash,
                "account_count": len(members),
                "usernames": usernames,
                "account_types": roles,
                "cross_privilege_escalation_risk": cross_privilege,
                "severity": "KRİTİK" if cross_privilege else "YÜKSEK",
            })

    clusters.sort(key=lambda c: (c["cross_privilege_escalation_risk"], c["account_count"]), reverse=True)
    return hash_to_users, clusters


def check_blacklist_match(password: str, common_passwords: set[str]) -> bool:
    """Tam eşleşme, noktalama soyulmuş eşleşme, leetspeak ve kök kelime eşleşmesini kontrol eder."""
    pwd_lower = password.lower()
    pwd_norm = pwd_lower.translate(LEET_MAP)
    base_alpha = re.sub(r"[^a-z]", "", pwd_norm)
    stripped_punct = re.sub(r"[^a-z0-9]+$", "", pwd_lower)
    stripped_trailing = re.sub(r"[\d!@#$%^&*._-]+$", "", pwd_lower)
    return (
        pwd_lower in common_passwords
        or stripped_punct in common_passwords
        or pwd_norm in common_passwords
        or (len(base_alpha) >= 4 and base_alpha in common_passwords)
        or (len(stripped_trailing) >= 4 and stripped_trailing in common_passwords)
    )


def audit_single_account(
    account: dict,
    common_passwords: set[str],
    hash_reuse_map: dict[str, list[str]],
) -> dict:
    """Tek bir SMB hesabını kapsamlı çevrimdışı parola ve hesap güvenliği kontrollerinden geçirir."""
    password = account["password"]
    pwd_lower = password.lower()
    username = account["username"].lower()
    department = account["department"].lower()
    acc_type = account["account_type"].lower()
    age_days = account["password_age_days"]
    never_expires = account["password_never_expires"]
    enabled = account["account_enabled"]
    last_logon_days = account["last_logon_days"]
    smb_signing = account["smb_signing_required"]
    ntlm_hash = account["ntlm_hash"]

    violations: list[str] = []
    risk_score = 0

    # 1. Uzunluk kontrolü (NIST SP 800-63B & CIS)
    min_len = 15 if acc_type in ("admin", "service") else 12
    if len(password) < 8:
        violations.append("Kritik uzunluk ihlali (< 8 karakter)")
        risk_score += 35
    elif len(password) < min_len:
        violations.append(f"Önerilen kurumsal uzunluğun altında (< {min_len} karakter)")
        risk_score += 18

    # 2. Karakter sınıfı çeşitliliği
    has_lower = bool(re.search(r"[a-zçğıöşü]", password))
    has_upper = bool(re.search(r"[A-ZÇĞİÖŞÜ]", password))
    has_digit = bool(re.search(r"\d", password))
    has_special = bool(re.search(r"[^a-zA-ZçğıöşüÇĞİÖŞÜ0-9]", password))
    char_classes = sum([has_lower, has_upper, has_digit, has_special])

    if char_classes < 3:
        violations.append(f"Yetersiz karakter sınıfı çeşitliliği ({char_classes}/4 sınıf)")
        risk_score += 18

    # 3. Sızıntı sözlüğü ve leetspeak eşleşmesi
    in_blacklist = check_blacklist_match(password, common_passwords)
    if in_blacklist:
        violations.append("Yaygın/sızdırılmış parola kara listesinde eşleşme")
        risk_score += 38

    # 4. Kullanıcı adı, departman ve kurumsal/sezonluk kalıp kontrolü
    user_tokens = [t for t in re.split(r"[._-]", username) if len(t) >= 3]
    has_user = any(token in pwd_lower for token in user_tokens)
    if has_user:
        violations.append("Parola kullanıcı adını/soyadını içeriyor")
        risk_score += 24

    has_dept = len(department) >= 3 and department in pwd_lower
    if has_dept:
        violations.append("Parola departman adını içeriyor")
        risk_score += 15

    has_corp_kw = any(kw in pwd_lower for kw in CORPORATE_SEASONAL_KEYWORDS) and len(password) < 16
    has_year = bool(YEAR_PATTERN.search(password))
    if has_corp_kw:
        violations.append("Tahmin edilebilir kurumsal/sezonluk/kültürel kalıp kullanımı")
        risk_score += 20

    # 5. Klavye yürüyüşü ve ardışık rakam dizilimi
    has_keyboard = any(pat in pwd_lower for pat in KEYBOARD_PATTERNS)
    if has_keyboard:
        violations.append("Ardışık rakam veya klavye dizilimi içeriyor")
        risk_score += 18

    # 6. NTLM Hash tekrar kullanımı (Password Reuse / Pass-the-Hash riski)
    shared_peers = [u for u in hash_reuse_map.get(ntlm_hash, []) if u != account["username"]]
    if shared_peers:
        violations.append(f"NTLM parola özeti tekrarı ({len(shared_peers)} başka hesapla aynı parola)")
        risk_score += 26

    # 7. Entropi ve çevrimdışı kırılma direnci hesaplaması
    shannon_bits = calculate_shannon_entropy(password)
    pool_bits = calculate_pool_entropy(password)
    effective_bits = calculate_effective_entropy(
        password=password,
        pool_bits=pool_bits,
        in_blacklist=in_blacklist,
        has_corp_pattern=has_corp_kw,
        has_keyboard_pattern=has_keyboard,
        has_user_or_dept=(has_user or has_dept),
        has_year=has_year,
    )
    crack_info = estimate_crack_times(effective_bits, in_blacklist)

    if effective_bits < 50:
        violations.append(f"Düşük etkin parola entropisi ({effective_bits} bit)")
        risk_score += 15

    # 8. SMB Hesap Hijyeni ve Protokol Kontrolleri
    if acc_type == "guest" and enabled:
        violations.append("Misafir/Varsayılan (Guest) hesabı SMB paylaşımında aktif")
        risk_score += 28

    if never_expires and (acc_type != "service" or len(password) < 18):
        violations.append("Parola süresiz (Password Never Expires) olarak yapılandırılmış")
        risk_score += 12

    if age_days > 180:
        violations.append(f"Parola yaşı politikayı aşıyor ({age_days} gün > 180 gün)")
        risk_score += 10

    if enabled and last_logon_days > 90:
        violations.append(f"Atıl ama aktif SMB hesabı ({last_logon_days} gündür oturum açmamış)")
        risk_score += 14

    if not smb_signing and acc_type in ("admin", "service"):
        violations.append("Ayrıcalıklı/Servis paylaşımında SMB Signing zorunlu değil (NTLM Relay riski)")
        risk_score += 15

    # Ayrıcalıklı hesap çarpanı (Admin/Servis ele geçirilirse etki alanı çok yüksek)
    if acc_type in ("admin", "service") and risk_score > 0:
        risk_score = int(risk_score * 1.25)

    # Devre dışı bırakılmış hesaplarda aktif oturum riski daha düşüktür ama NTDS.dit/tekrar riski sürer
    if not enabled and risk_score > 0:
        risk_score = int(risk_score * 0.75)

    risk_score = min(100, risk_score)

    if risk_score >= 70:
        risk_level = "KRİTİK"
    elif risk_score >= 45:
        risk_level = "YÜKSEK"
    elif risk_score >= 20:
        risk_level = "ORTA"
    else:
        risk_level = "DÜŞÜK"

    # Klasik Windows AD (8 karakter + 3 sınıf + kullanıcı adı içermeme) politikasını geçip geçmediği
    passes_classic_ad = len(password) >= 8 and char_classes >= 3 and not has_user

    return {
        "account_id": account["account_id"],
        "username": account["username"],
        "account_type": account["account_type"],
        "department": account["department"],
        "smb_share": account["smb_share"],
        "ntlm_hash": ntlm_hash,
        "account_enabled": enabled,
        "last_logon_days": last_logon_days,
        "smb_signing_required": smb_signing,
        "password_length": len(password),
        "char_classes": char_classes,
        "in_blacklist": in_blacklist,
        "shared_hash_peers": shared_peers,
        "shannon_entropy": shannon_bits,
        "pool_entropy": pool_bits,
        "effective_entropy": effective_bits,
        "ntlm_crack_seconds": crack_info["ntlm_crack_seconds"],
        "ntlm_crack_display": crack_info["ntlm_crack_display"],
        "net_ntlmv2_crack_seconds": crack_info["net_ntlmv2_crack_seconds"],
        "net_ntlmv2_crack_display": crack_info["net_ntlmv2_crack_display"],
        "crack_resistance_tier": crack_info["crack_resistance_tier"],
        "password_age_days": age_days,
        "password_never_expires": never_expires,
        "passes_classic_ad_complexity": passes_classic_ad,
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
    """Tüm SMB hesaplarını çevrimdışı denetler, özet metrikleri ve JSON çıktısını üretir."""
    accounts_path = accounts_path or (DATA_DIR / "synthetic_passwords.csv")
    blacklist_path = blacklist_path or (DATA_DIR / "common_passwords.txt")
    output_path = output_path or (REPORTS_DIR / "password_audit_results.json")

    common_passwords = load_common_passwords(blacklist_path)
    accounts = load_synthetic_accounts(accounts_path)
    hash_reuse_map, reuse_clusters = detect_ntlm_hash_reuse(accounts)

    results = [audit_single_account(acc, common_passwords, hash_reuse_map) for acc in accounts]
    results.sort(key=lambda x: (x["risk_score"], -x["effective_entropy"]), reverse=True)

    level_counts = Counter(r["risk_level"] for r in results)
    tier_counts = Counter(r["crack_resistance_tier"] for r in results)
    violation_counts = Counter(v for r in results for v in r["violations"])
    compliant_count = sum(1 for r in results if r["policy_compliant"])

    # Departman bazlı ortalama risk skoru
    dept_Buckets: dict[str, list[int]] = defaultdict(list)
    for r in results:
        dept_Buckets[r["department"]].append(r["risk_score"])
    department_risk = {
        dept: {
            "account_count": len(scores),
            "avg_risk_score": round(sum(scores) / len(scores), 1),
            "high_or_critical_count": sum(
                1 for r in results if r["department"] == dept and r["risk_level"] in ("KRİTİK", "YÜKSEK")
            ),
        }
        for dept, scores in sorted(dept_Buckets.items(), key=lambda kv: sum(kv[1]) / len(kv[1]), reverse=True)
    }

    # Klasik AD kör noktası: Klasik AD karmaşıklığını geçip gerçekte 1 dakikadan kısa sürede kırılan hesaplar
    classic_ad_blind_spot = [
        r["username"]
        for r in results
        if r["passes_classic_ad_complexity"] and r["ntlm_crack_seconds"] < 60
    ]

    instant_ntlm_crack_count = sum(1 for r in results if r["ntlm_crack_seconds"] < 60)

    summary = {
        "total_accounts": len(results),
        "enabled_accounts": sum(1 for r in results if r["account_enabled"]),
        "disabled_accounts": sum(1 for r in results if not r["account_enabled"]),
        "dormant_enabled_accounts": sum(
            1 for r in results if r["account_enabled"] and r["last_logon_days"] > 90
        ),
        "compliant_accounts": compliant_count,
        "non_compliant_accounts": len(results) - compliant_count,
        "compliance_rate_pct": round((compliant_count / len(results)) * 100, 1) if results else 0.0,
        "average_pool_entropy_bits": round(sum(r["pool_entropy"] for r in results) / len(results), 2),
        "average_effective_entropy_bits": round(
            sum(r["effective_entropy"] for r in results) / len(results), 2
        ),
        "ntlm_cracked_under_1_min_count": instant_ntlm_crack_count,
        "ntlm_cracked_under_1_min_pct": round((instant_ntlm_crack_count / len(results)) * 100, 1),
        "classic_ad_blind_spot_count": len(classic_ad_blind_spot),
        "classic_ad_blind_spot_examples": classic_ad_blind_spot[:10],
        "password_reuse_cluster_count": len(reuse_clusters),
        "password_reuse_affected_accounts": sum(c["account_count"] for c in reuse_clusters),
        "risk_distribution": {
            "KRİTİK": level_counts.get("KRİTİK", 0),
            "YÜKSEK": level_counts.get("YÜKSEK", 0),
            "ORTA": level_counts.get("ORTA", 0),
            "DÜŞÜK": level_counts.get("DÜŞÜK", 0),
        },
        "crack_resistance_distribution": dict(tier_counts),
        "department_risk_summary": department_risk,
        "top_violations": violation_counts.most_common(8),
    }

    payload = {
        "summary": summary,
        "ntlm_hash_reuse_clusters": reuse_clusters,
        "accounts": results,
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)

    return payload


def main() -> None:
    audit_data = run_password_audit()
    s = audit_data["summary"]
    print("=" * 72)
    print("  SMB ÇEVRİMDIŞI PAROLA POLİTİKASI VE NTLM KIRILMA DİRENCİ ÖZETİ")
    print("=" * 72)
    print(f"Toplam Hesap                 : {s['total_accounts']} ({s['enabled_accounts']} aktif)")
    print(f"NIST/CIS Politikasına Uyumlu : {s['compliant_accounts']} (%{s['compliance_rate_pct']})")
    print(f"Ortalama Etkin Entropi       : {s['average_effective_entropy_bits']} bit (Teorik: {s['average_pool_entropy_bits']} bit)")
    print(f"NTLM < 1 Dk Kırılabilir Hesap: {s['ntlm_cracked_under_1_min_count']} (%{s['ntlm_cracked_under_1_min_pct']})")
    print(f"Klasik AD Kör Noktası Hesap  : {s['classic_ad_blind_spot_count']} hesap")
    print(f"NTLM Hash Tekrar Kümesi      : {s['password_reuse_cluster_count']} küme ({s['password_reuse_affected_accounts']} hesap)")
    print("=" * 72)


if __name__ == "__main__":
    main()
