"""Security hardening regression tests."""

import unittest
import hashlib
import os
import sys

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
WEBUI_DIR = os.path.dirname(CURRENT_DIR)
REPO_ROOT = os.path.dirname(WEBUI_DIR)
sys.path.insert(0, WEBUI_DIR)
sys.path.insert(0, REPO_ROOT)

from auth import AuthManager
from core.llm_refiner import LLMRefiner


class TestAuthHardening(unittest.TestCase):
    def test_generate_token_without_secret_fails(self):
        manager = AuthManager(secret_key=None)
        with self.assertRaises(RuntimeError):
            manager.generate_token("user-1")

    def test_token_hash_is_stable_sha256(self):
        manager = AuthManager(secret_key="unit-test-secret")
        token = "sample.token.value"
        expected = hashlib.sha256(token.encode("utf-8")).hexdigest()
        self.assertEqual(manager._token_hash(token), expected)


class TestLLMConfigParsingHardening(unittest.TestCase):
    def test_safe_parse_accepts_dict_literal(self):
        refiner = LLMRefiner(model_path="dummy")
        parsed = refiner._safe_parse_dict_config("{'cuda:0': '10GiB'}", "MAX_MEMORY")
        self.assertEqual(parsed, {'cuda:0': '10GiB'})

    def test_safe_parse_rejects_non_dict(self):
        refiner = LLMRefiner(model_path="dummy")
        with self.assertRaises(ValueError):
            refiner._safe_parse_dict_config("['not', 'a', 'dict']", "MAX_MEMORY")

    def test_safe_parse_rejects_code_execution_payload(self):
        refiner = LLMRefiner(model_path="dummy")
        payload = "__import__('os').system('echo vulnerable')"
        with self.assertRaises(ValueError):
            refiner._safe_parse_dict_config(payload, "MAX_MEMORY")


class TestRadare2SecurityHardening(unittest.TestCase):
    def test_r2_executable_validation(self):
        from radare2_bridge import is_safe_r2_executable
        self.assertTrue(is_safe_r2_executable("r2"))
        self.assertTrue(is_safe_r2_executable("r2.exe"))
        self.assertTrue(is_safe_r2_executable("r2.bat"))
        self.assertTrue(is_safe_r2_executable("radare2"))
        self.assertTrue(is_safe_r2_executable("radare2.exe"))
        self.assertTrue(is_safe_r2_executable("C:\\tools\\radare2.exe"))

        self.assertFalse(is_safe_r2_executable("cmd.exe"))
        self.assertFalse(is_safe_r2_executable("powershell.exe"))
        self.assertFalse(is_safe_r2_executable("sh"))
        self.assertFalse(is_safe_r2_executable("evil.bat"))
        self.assertFalse(is_safe_r2_executable(""))

    def test_r2_command_rejection_dangerous(self):
        from radare2_bridge import validate_r2_command
        dangerous_payloads = [
            "!whoami",
            "!calc",
            "pdf; !whoami",
            "pdf | calc",
            "pdf & calc",
            "pdf `whoami`",
            "w 0x4000 0x90",
            "wa nop",
            "oo+",
            ". /etc/passwd",
            "= 8080",
            "s 0x1000\n!calc",
            "> file.txt",
            "< input.txt",
            "e asm.syntax=intel"
        ]
        for cmd in dangerous_payloads:
            is_safe, msg = validate_r2_command(cmd)
            self.assertFalse(is_safe, f"Expected command to be rejected: {cmd}")

    def test_r2_command_acceptance_safe(self):
        from radare2_bridge import validate_r2_command
        safe_commands = [
            "pdf",
            "pdf @ main",
            "pdf @ 0x140001000",
            "afl",
            "iI",
            "iz",
            "s 0x4000",
            "px 64 @ 0x4000",
            "e asm.syntax",
            "aaa"
        ]
        for cmd in safe_commands:
            is_safe, msg = validate_r2_command(cmd)
            self.assertTrue(is_safe, f"Expected safe command to pass: {cmd} (reason: {msg})")


class TestJobIdValidationHardening(unittest.TestCase):
    def test_job_id_validation_valid(self):
        from app import _validate_job_id
        valid_ids = ["job_123", "a3f9c2", "test-job-456", "uuid_1234_abc"]
        for jid in valid_ids:
            try:
                _validate_job_id(jid)
            except ValueError:
                self.fail(f"Valid job_id failed: {jid}")

    def test_job_id_validation_traversal_rejected(self):
        from app import _validate_job_id
        invalid_ids = ["..", "../job", "job/..", "job/123", "job.json", "job;rm", "", None, 123]
        for jid in invalid_ids:
            with self.assertRaises(ValueError, msg=f"Should reject job_id: {jid}"):
                _validate_job_id(jid)


if __name__ == '__main__':
    unittest.main()
