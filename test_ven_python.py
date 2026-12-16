import importlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import ven


class TestVenCryptCompatibility(unittest.TestCase):
    def test_sha256crypt_works_without_python_crypt_module(self):
        stored = "$5$abcdefghijklmnop$ieyonWfl7MR75BuN79Fkt2PqhPI43TsNZYGUObDGVI/"
        original_import_module = importlib.import_module

        def missing_crypt(name, package=None):
            if name == "crypt":
                raise ModuleNotFoundError("No module named 'crypt'")
            return original_import_module(name, package)

        with mock.patch("importlib.import_module", side_effect=missing_crypt):
            check, info, warn = ven.make_checker(stored, "sha256crypt")

        self.assertIsNotNone(check, "sha256crypt should have a verifier even when crypt is missing")
        self.assertIsNone(warn)
        self.assertIn("sha256crypt", info)
        self.assertTrue(check("password"))

    def test_ctypes_crypt_fallback_is_safe_for_concurrent_checks(self):
        stored = "$5$abcdefghijklmnop$ieyonWfl7MR75BuN79Fkt2PqhPI43TsNZYGUObDGVI/"
        original_import_module = importlib.import_module

        def missing_crypt(name, package=None):
            if name in {"crypt", "legacycrypt"}:
                raise ModuleNotFoundError(f"No module named '{name}'")
            return original_import_module(name, package)

        with mock.patch("importlib.import_module", side_effect=missing_crypt):
            check, _, warning = ven.make_checker(stored, "sha256crypt")

        self.assertIsNotNone(check)
        self.assertIsNone(warning)
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(check, ["password", "wrong"] * 50))
        self.assertEqual(results, [value for _ in range(50) for value in (True, False)])

    def test_update_replaces_script_and_version_marker(self):
        with tempfile.TemporaryDirectory() as directory:
            bindir = Path(directory) / "bin"
            bindir.mkdir()
            target = bindir / "ven.py"
            target.write_text("old script", encoding="utf-8")
            (bindir / "VERSION").write_text("1.0.2\n", encoding="utf-8")
            man_dir = Path(directory) / "share" / "man" / "man1"
            man_dir.mkdir(parents=True)
            (man_dir / "ven.1").write_text("old manual", encoding="utf-8")

            def fake_download(name, destination):
                contents = {
                    "ven.py": "new script",
                    "VERSION": "1.0.2\n",
                    "man/ven.1": "new manual",
                }
                Path(destination).write_text(contents[name], encoding="utf-8")

            with (
                mock.patch.object(ven, "APP_VERSION", "1.0.2"),
                mock.patch.object(ven.sys, "argv", [str(target)]),
                mock.patch("ven.os.access", return_value=True),
                mock.patch.object(ven, "_download_remote_file", side_effect=fake_download),
            ):
                ven.handle_update()

            self.assertEqual(target.read_text(encoding="utf-8"), "new script")
            self.assertEqual((bindir / "VERSION").read_text(encoding="utf-8"), "1.0.2\n")
            self.assertEqual((man_dir / "ven.1").read_text(encoding="utf-8"), "new manual")


if __name__ == "__main__":
    unittest.main()
