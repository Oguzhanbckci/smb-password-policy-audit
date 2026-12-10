"""
Karşılaştırmalı SMB Parola Politikası Değerlendirme Motoru.
Sentetik veri setini 3 farklı kurumsal politika profilinden geçirerek her bir politikanın
zayıf parolaları yakalama oranını ve 'Klasik AD Kör Noktası'nı nicel olarak ölçer.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from src.password_auditor import (
    KEYBOARD_PATTERNS,
    check_blacklist_match,
    detect_ntlm_hash_reuse,
    load_common_passwords,
    load_synthetic_accounts,
)

BASE_DIR = Path(__file__).resolve().parent.parent
CONFIG_DIR = BASE_DIR / "configs"
DATA_DIR = BASE_DIR / "data"
REPORTS_DIR = BASE_DIR / "reports"


def load_policy_profiles(config_path: Path | None = None) -> dict:
    config_path = config_path or (CONFIG_DIR / "policy_profiles.json")
    with config_path.open("r", encoding="utf-8") as f:
        return json.load(f)


def evaluate_account_against_profile(
    account: dict,
    audited_account: dict,
    profile: dict,
    common_passwords: set[str],
    reused_hashes: set[str],
) -> dict:
    """Tek bir hesabı verilen politika profilinin kurallarına göre test eder."""
    pwd = account["password"]
    pwd_lower = pwd.lower()
    acc_type = account["account_type"].lower()
    username = account["username"].lower()
    department = account["department"].lower()

    reasons: list[str] = []

    min_len = (
        profile["min_length_privileged"]
        if acc_type in ("admin", "service")
        else profile["min_length_standard"]
    )
    if len(pwd) < min_len:
        reasons.append(f"Uzunluk < {min_len}")

    if audited_account["char_classes"] < profile["min_char_classes"]:
        reasons.append(f"Karakter sınıfı < {profile['min_char_classes']}")

    if profile["enforce_blacklist"] and check_blacklist_match(pwd, common_passwords):
        reasons.append("Sızıntı kara listesi eşleşmesi")

    if profile["block_username_or_dept"]:
        user_tokens = [t for t in re.split(r"[._-]", username) if len(t) >= 3]
        if any(t in pwd_lower for t in user_tokens) or (len(department) >= 3 and department in pwd_lower):
            reasons.append("Kullanıcı/Departman adı içeriyor")

    if profile["block_keyboard_patterns"] and any(p in pwd_lower for p in KEYBOARD_PATTERNS):
        reasons.append("Klavye/Ardışık dizilim")

    if account["password_age_days"] > profile["max_password_age_days"]:
        reasons.append(f"Parola yaşı > {profile['max_password_age_days']} gün")

    if profile["forbid_never_expires"] and account["password_never_expires"]:
        if not (acc_type == "service" and len(pwd) >= 18):
            reasons.append("Süresiz parola (Never Expires)")

    if profile["forbid_guest_account"] and acc_type == "guest" and account["account_enabled"]:
        reasons.append("Aktif Guest hesabı")

    if profile["forbid_password_reuse"] and account["ntlm_hash"] in reused_hashes:
        reasons.append("Parola tekrar kullanımı (Aynı NTLM Hash)")

    if audited_account["effective_entropy"] < profile["min_entropy_bits"]:
        reasons.append(f"Etkin entropi < {profile['min_entropy_bits']} bit")

    accepted_by_policy = len(reasons) == 0
    # Gerçek dünyada tehlikeli mi? (NTLM < 60 sn kırılabilir VEYA yüksek/kritik riskli)
    truly_weak = audited_account["ntlm_crack_seconds"] < 60 or audited_account["risk_level"] in ("KRİTİK", "YÜKSEK")

    return {
        "username": account["username"],
        "accepted_by_policy": accepted_by_policy,
        "rejected_by_policy": not accepted_by_policy,
        "rejection_reasons": reasons,
        "truly_weak_in_reality": truly_weak,
        # Tehlikeli olduğu halde politikanın 'uygun' diyerek gözden kaçırdığı parolalar (False Negative / Kör Nokta)
        "policy_blind_spot": accepted_by_policy and truly_weak,
    }


def run_policy_comparison(
    audit_data: dict,
    accounts_path: Path | None = None,
    blacklist_path: Path | None = None,
    config_path: Path | None = None,
    output_path: Path | None = None,
) -> dict:
    """3 kurumsal politika profilini tüm veri seti üzerinde karşılaştırır ve etkinlik metriklerini üretir."""
    accounts_path = accounts_path or (DATA_DIR / "synthetic_passwords.csv")
    blacklist_path = blacklist_path or (DATA_DIR / "common_passwords.txt")
    output_path = output_path or (REPORTS_DIR / "policy_comparison_results.json")

    config = load_policy_profiles(config_path)
    common_passwords = load_common_passwords(blacklist_path)
    raw_accounts = load_synthetic_accounts(accounts_path)
    hash_reuse_map, _ = detect_ntlm_hash_reuse(raw_accounts)
    reused_hashes = set(hash_reuse_map.keys())

    audited_map = {a["username"]: a for a in audit_data["accounts"]}
    total = len(raw_accounts)
    truly_weak_total = sum(
        1
        for a in audit_data["accounts"]
        if a["ntlm_crack_seconds"] < 60 or a["risk_level"] in ("KRİTİK", "YÜKSEK")
    )

    comparison_results = []

    for profile_key, profile in config["profiles"].items():
        evals = [
            evaluate_account_against_profile(
                acc,
                audited_map[acc["username"]],
                profile,
                common_passwords,
                reused_hashes,
            )
            for acc in raw_accounts
        ]

        accepted = sum(1 for e in evals if e["accepted_by_policy"])
        rejected = sum(1 for e in evals if e["rejected_by_policy"])
        blind_spots = [e["username"] for e in evals if e["policy_blind_spot"]]
        weak_caught = sum(1 for e in evals if e["truly_weak_in_reality"] and e["rejected_by_policy"])
        detection_efficacy_pct = (
            round((weak_caught / truly_weak_total) * 100, 1) if truly_weak_total else 100.0
        )

        # Bu politikayı geçen hesapların ortalama etkin entropisi
        accepted_entropies = [
            audited_map[e["username"]]["effective_entropy"]
            for e in evals
            if e["accepted_by_policy"]
        ]
        avg_accepted_entropy = (
            round(sum(accepted_entropies) / len(accepted_entropies), 2)
            if accepted_entropies
            else 0.0
        )

        comparison_results.append({
            "profile_id": profile_key,
            "profile_name": profile["name"],
            "standard_ref": profile["standard_ref"],
            "min_length_rule": f"{profile['min_length_standard']} (Admin/Servis: {profile['min_length_privileged']})",
            "lockout_rule": (
                f"{profile['lockout_threshold']} deneme / {profile['lockout_window_minutes']} dk"
                if profile["lockout_threshold"] > 0
                else "Yok (Devre Dışı)"
            ),
            "total_accounts": total,
            "accepted_accounts": accepted,
            "rejected_accounts": rejected,
            "truly_weak_accounts_total": truly_weak_total,
            "weak_accounts_blocked": weak_caught,
            "weak_password_catch_rate_pct": detection_efficacy_pct,
            "escaped_weak_accounts_count": len(blind_spots),
            "escaped_weak_examples": blind_spots[:8],
            "avg_entropy_of_accepted_bits": avg_accepted_entropy,
        })

    payload = {
        "benchmark_metadata": config["metadata"],
        "profiles_evaluated": comparison_results,
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)

    return payload
