import json
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
REPORTS_DIR = BASE_DIR / "reports"

# Tespit eşikleri
BRUTE_FORCE_THRESHOLD = 5
BRUTE_FORCE_WINDOW_MIN = 10

SPRAYING_UNIQUE_USERS_THRESHOLD = 5
SPRAYING_WINDOW_MIN = 30

ENUMERATION_THRESHOLD = 5
LOCKOUT_SIM_THRESHOLD = 5
LOCKOUT_SIM_WINDOW_MIN = 15

BUSINESS_HOUR_START = 8
BUSINESS_HOUR_END = 19


def load_failed_logs(filepath: Path) -> list[dict]:
    """Event ID 4625 başarısız giriş günlüklerini yükler ve zaman damgalarını ayrıştırır."""
    with filepath.open("r", encoding="utf-8") as f:
        logs = json.load(f)

    for entry in logs:
        entry["_dt"] = datetime.strptime(entry["timestamp"], "%Y-%m-%dT%H:%M:%S")
    logs.sort(key=lambda x: x["_dt"])
    return logs


def detect_brute_force(logs: list[dict]) -> list[dict]:
    """Aynı IP -> aynı hedef kullanıcı için kısa sürede yoğun denemeleri tespit eder."""
    grouped = defaultdict(list)
    for log in logs:
        if log["ntstatus_code"] in ("0xC000006A", "0xC0000234"):
            grouped[(log["source_ip"], log["target_username"])].append(log)

    findings = []
    window = timedelta(minutes=BRUTE_FORCE_WINDOW_MIN)

    for (src_ip, username), entries in grouped.items():
        # Kayan zaman penceresi (sliding window) ile en yoğun aralığı bul
        max_window_count = 0
        for i, start_entry in enumerate(entries):
            end_time = start_entry["_dt"] + window
            count = sum(1 for e in entries[i:] if e["_dt"] <= end_time)
            if count > max_window_count:
                max_window_count = count

        if max_window_count >= BRUTE_FORCE_THRESHOLD:
            lockout_hits = sum(1 for e in entries if e["ntstatus_code"] == "0xC0000234")
            findings.append({
                "attack_type": "Brute-Force",
                "severity": "KRİTİK",
                "source_ip": src_ip,
                "source_workstation": entries[0]["source_workstation"],
                "target_username": username,
                "target_share": entries[0]["target_share"],
                "total_attempts": len(entries),
                "peak_attempts_in_window": max_window_count,
                "window_minutes": BRUTE_FORCE_WINDOW_MIN,
                "lockout_events_observed": lockout_hits,
                "first_seen": entries[0]["timestamp"],
                "last_seen": entries[-1]["timestamp"],
            })

    findings.sort(key=lambda x: x["total_attempts"], reverse=True)
    return findings


def detect_password_spraying(logs: list[dict]) -> list[dict]:
    """Aynı IP'den çok sayıda farklı geçerli hesaba düşük frekanslı denemeleri tespit eder."""
    by_ip = defaultdict(list)
    for log in logs:
        if log["ntstatus_code"] == "0xC000006A":
            by_ip[log["source_ip"]].append(log)

    findings = []
    window = timedelta(minutes=SPRAYING_WINDOW_MIN)

    for src_ip, entries in by_ip.items():
        max_unique_users = set()
        for i, start_entry in enumerate(entries):
            end_time = start_entry["_dt"] + window
            window_users = {e["target_username"] for e in entries[i:] if e["_dt"] <= end_time}
            if len(window_users) > len(max_unique_users):
                max_unique_users = window_users

        if len(max_unique_users) >= SPRAYING_UNIQUE_USERS_THRESHOLD:
            attempts_per_user = round(len(entries) / len(max_unique_users), 2)
            findings.append({
                "attack_type": "Password Spraying",
                "severity": "KRİTİK",
                "source_ip": src_ip,
                "source_workstation": entries[0]["source_workstation"],
                "unique_accounts_targeted": len(max_unique_users),
                "total_attempts": len(entries),
                "avg_attempts_per_account": attempts_per_user,
                "window_minutes": SPRAYING_WINDOW_MIN,
                "sample_targets": sorted(list(max_unique_users))[:8],
                "first_seen": entries[0]["timestamp"],
                "last_seen": entries[-1]["timestamp"],
            })

    return findings


def detect_user_enumeration(logs: list[dict]) -> list[dict]:
    """Var olmayan hesaplara yönelik (0xC0000064) kullanıcı keşfi denemelerini tespit eder."""
    by_ip = defaultdict(list)
    for log in logs:
        if log["ntstatus_code"] == "0xC0000064":
            by_ip[log["source_ip"]].append(log)

    findings = []
    for src_ip, entries in by_ip.items():
        unique_fake_users = sorted({e["target_username"] for e in entries})
        if len(unique_fake_users) >= ENUMERATION_THRESHOLD:
            findings.append({
                "attack_type": "Kullanıcı Adı Keşfi (Enumeration)",
                "severity": "YÜKSEK",
                "source_ip": src_ip,
                "source_workstation": entries[0]["source_workstation"],
                "invalid_usernames_tried": len(unique_fake_users),
                "total_attempts": len(entries),
                "target_share": entries[0]["target_share"],
                "sample_usernames": unique_fake_users[:8],
                "first_seen": entries[0]["timestamp"],
                "last_seen": entries[-1]["timestamp"],
            })

    return findings


def detect_legacy_protocol_usage(logs: list[dict]) -> dict:
    """SMBv1 veya NTLMv1 kullanan güvensiz oturum denemelerini raporlar."""
    legacy_logs = [
        log for log in logs
        if log["smb_version"] == "SMBv1" or log["auth_package"] == "NTLMv1"
    ]
    return {
        "total_legacy_attempts": len(legacy_logs),
        "source_ips": sorted({e["source_ip"] for e in legacy_logs}),
        "targeted_accounts": sorted({e["target_username"] for e in legacy_logs}),
        "protocols_seen": sorted({f"{e['smb_version']} / {e['auth_package']}" for e in legacy_logs}),
    }


def detect_off_hours_activity(logs: list[dict]) -> dict:
    """Mesai saatleri dışındaki (19:00 - 08:00) başarısız girişleri raporlar."""
    off_hours = [
        log for log in logs
        if log["_dt"].hour < BUSINESS_HOUR_START or log["_dt"].hour >= BUSINESS_HOUR_END
    ]
    return {
        "total_off_hours_attempts": len(off_hours),
        "source_ips": sorted({e["source_ip"] for e in off_hours}),
        "targeted_accounts": sorted({e["target_username"] for e in off_hours}),
    }


def simulate_lockout_policy(logs: list[dict]) -> dict:
    """
    Önerilen Account Lockout politikasını (5 deneme / 15 dk) mevcut loglar üzerinde simüle eder.
    Brute-Force üzerindeki etkisini ve Password Spraying karşısındaki sınırını ölçer.
    """
    window = timedelta(minutes=LOCKOUT_SIM_WINDOW_MIN)
    wrong_pwd_by_user = defaultdict(list)

    for log in logs:
        if log["ntstatus_code"] == "0xC000006A":
            wrong_pwd_by_user[log["target_username"]].append(log)

    prevented_attempts = 0
    accounts_locked = []

    for username, entries in wrong_pwd_by_user.items():
        recent = []
        locked_for_user = False
        for entry in entries:
            cutoff = entry["_dt"] - window
            recent = [t for t in recent if t >= cutoff]
            if len(recent) >= LOCKOUT_SIM_THRESHOLD:
                prevented_attempts += 1
                locked_for_user = True
            else:
                recent.append(entry["_dt"])
        if locked_for_user:
            accounts_locked.append(username)

    total_wrong_pwd = sum(len(v) for v in wrong_pwd_by_user.values())
    return {
        "policy_threshold": LOCKOUT_SIM_THRESHOLD,
        "observation_window_minutes": LOCKOUT_SIM_WINDOW_MIN,
        "total_wrong_password_attempts": total_wrong_pwd,
        "attempts_blocked_by_policy": prevented_attempts,
        "accounts_that_would_lock": sorted(accounts_locked),
        "spraying_bypass_note": (
            "Password Spraying hesap başına 1-2 deneme yaptığı için tek başına "
            "hesap kilitleme politikasına takılmaz; IP tabanlı hız sınırlama ve güçlü parola gerekir."
        ),
    }


def cross_reference_weak_accounts(logs: list[dict], audit_results_path: Path) -> list[dict]:
    """Saldırıya uğrayan hesaplarla zayıf parolalı hesapları eşleştirerek acil riskleri çıkarır."""
    if not audit_results_path.exists():
        return []

    with audit_results_path.open("r", encoding="utf-8") as f:
        audit_data = json.load(f)

    weak_map = {
        acc["username"]: acc
        for acc in audit_data.get("accounts", [])
        if acc["risk_level"] in ("KRİTİK", "YÜKSEK")
    }

    target_counts = Counter(log["target_username"] for log in logs)
    overlap = []
    for username, attempts in target_counts.most_common():
        if username in weak_map:
            acc = weak_map[username]
            overlap.append({
                "username": username,
                "account_type": acc["account_type"],
                "password_risk_level": acc["risk_level"],
                "password_risk_score": acc["risk_score"],
                "failed_login_attempts": attempts,
            })
    return overlap


def run_log_analysis(
    logs_path: Path | None = None,
    audit_results_path: Path | None = None,
    output_path: Path | None = None,
) -> dict:
    """Başarısız SMB giriş günlüklerini uçtan uca analiz eder ve JSON çıktısı üretir."""
    logs_path = logs_path or (DATA_DIR / "failed_login_logs.json")
    audit_results_path = audit_results_path or (REPORTS_DIR / "password_audit_results.json")
    output_path = output_path or (REPORTS_DIR / "log_analysis_results.json")

    logs = load_failed_logs(logs_path)

    status_counts = Counter(f"{l['ntstatus_code']} ({l['failure_reason']})" for l in logs)
    hourly_counts = Counter(l["_dt"].hour for l in logs)
    top_ips = Counter(l["source_ip"] for l in logs).most_common(6)
    top_targets = Counter(l["target_username"] for l in logs).most_common(6)

    brute_force = detect_brute_force(logs)
    spraying = detect_password_spraying(logs)
    enumeration = detect_user_enumeration(logs)
    legacy_proto = detect_legacy_protocol_usage(logs)
    off_hours = detect_off_hours_activity(logs)
    lockout_sim = simulate_lockout_policy(logs)
    high_risk_overlap = cross_reference_weak_accounts(logs, audit_results_path)

    payload = {
        "summary": {
            "total_failed_events": len(logs),
            "unique_source_ips": len({l["source_ip"] for l in logs}),
            "unique_targeted_accounts": len({l["target_username"] for l in logs}),
            "time_range": {
                "start": logs[0]["timestamp"] if logs else None,
                "end": logs[-1]["timestamp"] if logs else None,
            },
            "ntstatus_distribution": dict(status_counts),
            "hourly_distribution": {f"{h:02d}:00": hourly_counts.get(h, 0) for h in range(24)},
            "top_source_ips": top_ips,
            "top_targeted_accounts": top_targets,
        },
        "detections": {
            "brute_force": brute_force,
            "password_spraying": spraying,
            "user_enumeration": enumeration,
            "legacy_protocol_usage": legacy_proto,
            "off_hours_activity": off_hours,
        },
        "lockout_policy_simulation": lockout_sim,
        "targeted_weak_accounts": high_risk_overlap,
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)

    return payload


def main():
    analysis = run_log_analysis()
    s = analysis["summary"]
    d = analysis["detections"]
    sim = analysis["lockout_policy_simulation"]

    print("=" * 68)
    print("  SMB BAŞARISIZ GİRİŞ GÜNLÜKLERİ (EVENT ID 4625) ANALİZ ÖZETİ")
    print("=" * 68)
    print(f"Toplam Başarısız Olay  : {s['total_failed_events']}")
    print(f"Farklı Kaynak IP       : {s['unique_source_ips']}")
    print(f"Hedeflenen Hesap       : {s['unique_targeted_accounts']}")
    print("-" * 68)
    print(f"[!] Brute-Force Tespiti        : {len(d['brute_force'])} olay")
    for bf in d["brute_force"]:
        print(f"    -> {bf['source_ip']} => {bf['target_username']} ({bf['total_attempts']} deneme)")

    print(f"[!] Password Spraying Tespiti  : {len(d['password_spraying'])} olay")
    for sp in d["password_spraying"]:
        print(f"    -> {sp['source_ip']} => {sp['unique_accounts_targeted']} farklı hesap ({sp['total_attempts']} deneme)")

    print(f"[!] Kullanıcı Keşfi (Enum)     : {len(d['user_enumeration'])} olay")
    for en in d["user_enumeration"]:
        print(f"    -> {en['source_ip']} => {en['invalid_usernames_tried']} geçersiz kullanıcı adı")

    lp = d["legacy_protocol_usage"]
    print(f"[!] Eski Protokol (SMBv1/NTLMv1): {lp['total_legacy_attempts']} deneme (IP: {', '.join(lp['source_ips'])})")
    print(f"[!] Mesai Dışı Anomali         : {d['off_hours_activity']['total_off_hours_attempts']} deneme")
    print("-" * 68)
    print(
        f"Account Lockout Simülasyonu (5 deneme / 15 dk): "
        f"{sim['attempts_blocked_by_policy']} ek Brute-Force denemesi engellenirdi."
    )
    print(f"Hem Saldırıya Uğrayan Hem Zayıf Parolalı Hesap Sayısı: {len(analysis['targeted_weak_accounts'])}")
    print("=" * 68)
    print(f"[OK] Detaylı log analizi kaydedildi -> {REPORTS_DIR / 'log_analysis_results.json'}")


if __name__ == "__main__":
    main()