"""
SMB Parola Politikası ve Hesap Güvenliği Denetim Platformu — Birim ve Entegrasyon Test Paketi.
Çalıştırmak için: python -m unittest discover -s tests -v
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from src.data_generator import generate_failed_login_logs, generate_synthetic_passwords
from src.log_analyzer import run_log_analysis
from src.ntlm_utils import compute_ntlm_hash, estimate_crack_times, md4_digest
from src.password_auditor import (
    audit_single_account,
    calculate_pool_entropy,
    calculate_shannon_entropy,
    check_blacklist_match,
    detect_ntlm_hash_reuse,
    run_password_audit,
)
from src.policy_evaluator import run_policy_comparison


class TestNtlmAndCrypto(unittest.TestCase):
    """RFC 1320 MD4 ve resmi Windows NTLM test vektörlerini doğrular."""

    def test_md4_rfc1320_empty_vector(self):
        # RFC 1320 resmi boş girdi MD4 özeti: 31d6cfe0d16ae931b73c59d7e0c089c0
        self.assertEqual(md4_digest(b"").hex().upper(), "31D6CFE0D16AE931B73C59D7E0C089C0")

    def test_ntlm_standard_vectors(self):
        # Boş parola NTLM özeti
        self.assertEqual(compute_ntlm_hash(""), "31D6CFE0D16AE931B73C59D7E0C089C0")
        # Standart bilinen NTLM vektörü: "Password" -> A4F49C406510BDCAB6824EE7C30FD852
        self.assertEqual(compute_ntlm_hash("Password"), "A4F49C406510BDCAB6824EE7C30FD852")

    def test_crack_time_ordering(self):
        weak = estimate_crack_times(effective_entropy_bits=18.0, in_blacklist=True)
        strong = estimate_crack_times(effective_entropy_bits=85.0, in_blacklist=False)
        self.assertLess(weak["ntlm_crack_seconds"], 1.0)
        self.assertGreater(strong["ntlm_crack_seconds"], 86400 * 365)
        # Net-NTLMv2 her zaman tuzsuz NTLM'den daha yavaş kırılmalıdır
        self.assertGreater(strong["net_ntlmv2_crack_seconds"], strong["ntlm_crack_seconds"])


class TestPasswordAuditor(unittest.TestCase):
    """Çevrimdışı parola denetçisi, leetspeak kara liste ve NTLM hash tekrarı testleri."""

    def test_entropy_calculations(self):
        self.assertEqual(calculate_shannon_entropy(""), 0.0)
        self.assertEqual(calculate_pool_entropy(""), 0.0)
        self.assertGreater(calculate_pool_entropy("Tuzlu#Kahve81!Sabah"), 100.0)

    def test_leetspeak_blacklist_detection(self):
        blacklist = {"password", "sirket2026", "admin"}
        self.assertTrue(check_blacklist_match("P@ssw0rd", blacklist))
        self.assertTrue(check_blacklist_match("Sirket2026!", blacklist))
        self.assertFalse(check_blacklist_match("Kirmizi-Cay-74!Soguk", blacklist))

    def test_hash_reuse_cross_privilege(self):
        shared_hash = compute_ntlm_hash("OrtakParola2026!")
        accounts = [
            {"username": "adm_user", "account_type": "admin", "ntlm_hash": shared_hash},
            {"username": "std_user", "account_type": "standard", "ntlm_hash": shared_hash},
            {"username": "other", "account_type": "standard", "ntlm_hash": compute_ntlm_hash("Unique#99!Passphrase")},
        ]
        reuse_map, clusters = detect_ntlm_hash_reuse(accounts)
        self.assertEqual(len(clusters), 1)
        self.assertTrue(clusters[0]["cross_privilege_escalation_risk"])
        self.assertIn("adm_user", reuse_map[shared_hash])

    def test_single_account_audit_strong_vs_weak(self):
        blacklist = {"admin123", "123456"}
        weak_acc = {
            "account_id": "SMB-001",
            "username": "Administrator",
            "account_type": "admin",
            "department": "BT",
            "smb_share": r"\\FILESRV01\ADMIN$",
            "password": "Admin123!",
            "ntlm_hash": compute_ntlm_hash("Admin123!"),
            "password_age_days": 400,
            "password_never_expires": True,
            "account_enabled": True,
            "last_logon_days": 1,
            "smb_signing_required": False,
        }
        strong_acc = {
            "account_id": "SMB-002",
            "username": "mehmet.demir",
            "account_type": "standard",
            "department": "Finans",
            "smb_share": r"\\FILESRV01\Finans",
            "password": "Kirmizi-Cay-74!Soguk",
            "ntlm_hash": compute_ntlm_hash("Kirmizi-Cay-74!Soguk"),
            "password_age_days": 20,
            "password_never_expires": False,
            "account_enabled": True,
            "last_logon_days": 1,
            "smb_signing_required": True,
        }
        res_weak = audit_single_account(weak_acc, blacklist, {})
        res_strong = audit_single_account(strong_acc, blacklist, {})

        self.assertEqual(res_weak["risk_level"], "KRİTİK")
        self.assertFalse(res_weak["policy_compliant"])
        self.assertEqual(res_strong["risk_level"], "DÜŞÜK")
        self.assertTrue(res_strong["policy_compliant"])


class TestEndToEndPipeline(unittest.TestCase):
    """Sentetik veri üretimi, politika karşılaştırması ve MITRE ATT&CK log analizini uçtan uca doğrular."""

    def test_full_pipeline_metrics_and_detections(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            csv_path = tmp_dir / "accounts.csv"
            logs_path = tmp_dir / "logs.json"
            audit_out = tmp_dir / "audit.json"
            policy_out = tmp_dir / "policy.json"
            log_out = tmp_dir / "log_analysis.json"

            accounts = generate_synthetic_passwords(csv_path)
            self.assertEqual(len(accounts), 120)

            logs = generate_failed_login_logs(accounts, logs_path)
            self.assertGreater(len(logs), 300)

            audit_data = run_password_audit(accounts_path=csv_path, output_path=audit_out)
            self.assertGreater(audit_data["summary"]["classic_ad_blind_spot_count"], 10)
            self.assertGreaterEqual(audit_data["summary"]["password_reuse_cluster_count"], 2)

            policy_data = run_policy_comparison(
                audit_data=audit_data,
                accounts_path=csv_path,
                output_path=policy_out,
            )
            profiles = {p["profile_id"]: p for p in policy_data["profiles_evaluated"]}
            # NIST/CIS sertleştirilmiş politika, Klasik AD ve Gevşek politikadan daha yüksek yakalama oranına sahip olmalı
            self.assertGreater(
                profiles["nist_cis_hardened"]["weak_password_catch_rate_pct"],
                profiles["classic_ad_default"]["weak_password_catch_rate_pct"],
            )
            self.assertGreater(
                profiles["classic_ad_default"]["weak_password_catch_rate_pct"],
                profiles["legacy_permissive"]["weak_password_catch_rate_pct"],
            )

            log_data = run_log_analysis(
                logs_path=logs_path,
                audit_results_path=audit_out,
                output_path=log_out,
            )
            det = log_data["detections"]
            self.assertGreaterEqual(len(det["brute_force"]), 2)
            self.assertGreaterEqual(len(det["password_spraying"]), 1)
            self.assertGreaterEqual(len(det["distributed_spraying"]), 1)
            self.assertEqual(len(det["post_attack_compromises"]), 4)
            self.assertGreaterEqual(len(det["user_enumeration"]), 1)

            # 4. katman tam savunma simülasyonu tüm sızmaları (%100) engellemelidir
            scenarios = log_data["defense_layer_simulation"]["scenarios"]
            self.assertEqual(scenarios[-1]["compromise_prevention_pct"], 100.0)
            self.assertEqual(scenarios[-1]["successful_compromises_remaining"], 0)


if __name__ == "__main__":
    unittest.main()
