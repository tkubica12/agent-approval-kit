"""Unit tests for deterministic Flex Consumption packaging and integrity checks."""

import io
import json
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from deploy import package as pkg


def _stub_installer(target: Path, requirements: Path) -> None:
    for prefix in pkg.REQUIRED_PACKAGES:
        init = target / prefix / "__init__.py"
        init.parent.mkdir(parents=True, exist_ok=True)
        init.write_text("# stub\n", encoding="utf-8")
    # Excluded directories and bytecode must not appear in the built ZIP.
    (target / "bin").mkdir(exist_ok=True)
    (target / "bin" / "flask").write_text("#!/bin/sh\n", encoding="utf-8")
    (target / "Scripts").mkdir(exist_ok=True)
    (target / "Scripts" / "flask.exe").write_bytes(b"MZ")
    cache = target / "flask" / "__pycache__"
    cache.mkdir(parents=True, exist_ok=True)
    (cache / "__init__.cpython-312.pyc").write_bytes(b"pyc")


def _rewrite_zip(src: Path, dst: Path, transform) -> Path:
    with ZipFile(src, "r") as zin, ZipFile(dst, "w", compression=ZIP_DEFLATED) as zout:
        items = [(info, zin.read(info.filename)) for info in zin.infolist()]
        for info, data in transform(items):
            zout.writestr(info, data, compress_type=ZIP_DEFLATED)
    return dst


def _make_info(name: str, *, date_time=pkg.ZIP_TIMESTAMP, mode=pkg.FILE_MODE, system=pkg.UNIX_SYSTEM) -> ZipInfo:
    info = ZipInfo(filename=name, date_time=date_time)
    info.compress_type = ZIP_DEFLATED
    info.create_system = system
    info.external_attr = mode << 16
    return info


class Packaging(unittest.TestCase):
    def test_deterministic_zip_metadata_and_sha256(self):
        with tempfile.TemporaryDirectory() as temp:
            first = Path(temp, "first.zip")
            second = Path(temp, "second.zip")
            sums = Path(temp, "SHA256SUMS.txt")

            _, digest1 = pkg.package(output=first, checksums=sums, installer=_stub_installer)
            _, digest2 = pkg.package(output=second, installer=_stub_installer)

            self.assertEqual(digest1, digest2)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            self.assertEqual(sums.read_text(encoding="utf-8"), f"{digest1}  first.zip\n")
            self.assertEqual(pkg.verify_archive(first, expected_sha256=digest1, checksums_path=sums), digest1)

            with ZipFile(first, "r") as archive:
                infos = archive.infolist()
                names = [info.filename for info in infos]
                self.assertEqual(names, sorted(names))
                for info in infos:
                    self.assertEqual(info.date_time, (2026, 1, 1, 0, 0, 0))
                    self.assertEqual(info.create_system, 3)
                    self.assertEqual(info.external_attr >> 16, stat.S_IFREG | 0o644)
                self.assertFalse(any(name.startswith("tests/") for name in names))
                self.assertFalse(any(name.endswith("local_server.py") for name in names))
                self.assertFalse(any("__pycache__" in name or name.endswith(".pyc") for name in names))
                self.assertFalse(any("/bin/" in name or "/Scripts/" in name for name in names))

    def test_verify_rejects_bad_timestamp_and_permissions(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp, "base.zip")
            pkg.package(output=base, installer=_stub_installer)

            bad_time = _rewrite_zip(
                base, Path(temp, "bad_time.zip"),
                lambda items: [(_make_info(i.filename, date_time=(2025, 1, 1, 0, 0, 0)) if idx == 0 else i, d)
                               for idx, (i, d) in enumerate(items)],
            )
            with self.assertRaisesRegex(ValueError, "timestamp"):
                pkg.verify_archive(bad_time)

            bad_mode = _rewrite_zip(
                base, Path(temp, "bad_mode.zip"),
                lambda items: [(_make_info(i.filename, mode=stat.S_IFREG | 0o755) if idx == 0 else i, d)
                               for idx, (i, d) in enumerate(items)],
            )
            with self.assertRaisesRegex(ValueError, "permissions"):
                pkg.verify_archive(bad_mode)

    def test_verify_rejects_forbidden_files_and_unsorted_entries(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp, "base.zip")
            pkg.package(output=base, installer=_stub_installer)

            with_tests = _rewrite_zip(
                base, Path(temp, "with_tests.zip"),
                lambda items: sorted(items + [(_make_info("tests/test_x.py"), b"")], key=lambda x: x[0].filename),
            )
            with self.assertRaisesRegex(ValueError, "test"):
                pkg.verify_archive(with_tests)

            with_local_server = _rewrite_zip(
                base, Path(temp, "with_local.zip"),
                lambda items: sorted(items + [(_make_info("local_server.py"), b"")], key=lambda x: x[0].filename),
            )
            with self.assertRaisesRegex(ValueError, "Forbidden"):
                pkg.verify_archive(with_local_server)

            unsorted = _rewrite_zip(base, Path(temp, "unsorted.zip"), lambda items: list(reversed(items)))
            with self.assertRaisesRegex(ValueError, "sorted"):
                pkg.verify_archive(unsorted)

    def test_verify_checks_host_json_routes_and_sha256(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp, "base.zip")
            _, digest = pkg.package(output=base, installer=_stub_installer)

            with self.assertRaisesRegex(ValueError, "SHA-256"):
                pkg.verify_archive(base, expected_sha256="0" * 64)

            bad_host_data = json.dumps({
                "version": "2.0",
                "extensions": {"http": {"routePrefix": "api"}},
                "extensionBundle": {"id": "Microsoft.Azure.Functions.ExtensionBundle", "version": "[4.*, 5.0.0)"},
            }).encode("utf-8")
            bad_host = _rewrite_zip(
                base, Path(temp, "bad_host.zip"),
                lambda items: [(i, bad_host_data if i.filename == "host.json" else d) for i, d in items],
            )
            with self.assertRaisesRegex(ValueError, "routePrefix"):
                pkg.verify_archive(bad_host)

            missing_route = _rewrite_zip(
                base, Path(temp, "missing_route.zip"),
                lambda items: [
                    (i, d.replace(b'@web.get("/open")', b'@web.get("/changed")') if i.filename == "kit/web.py" else d)
                    for i, d in items
                ],
            )
            with self.assertRaisesRegex(ValueError, "Missing expected HTTP routes"):
                pkg.verify_archive(missing_route)

            bad_func = _rewrite_zip(
                base, Path(temp, "bad_func.zip"),
                lambda items: [
                    (i, d.replace(b'route="{*path}"', b'route="api/{*path}"') if i.filename == "function_app.py" else d)
                    for i, d in items
                ],
            )
            with self.assertRaisesRegex(ValueError, "function_app.py"):
                pkg.verify_archive(bad_func)

            bad_sums = Path(temp, "BAD_SHA256SUMS.txt")
            bad_sums.write_text(f"{'0' * 64}  base.zip\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "does not contain expected entry"):
                pkg.verify_archive(base, checksums_path=bad_sums)

            missing_pkg = _rewrite_zip(
                base, Path(temp, "missing_pkg.zip"),
                lambda items: [(i, d) for i, d in items if not i.filename.startswith(pkg.SITE_PACKAGES_PREFIX + "flask/")],
            )
            with self.assertRaisesRegex(ValueError, "Missing required packages"):
                pkg.verify_archive(missing_pkg)

            good_sums = Path(temp, "SHA256SUMS.txt")
            pkg.write_checksums(good_sums, base, digest)
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(pkg.main(["--verify", str(base), "--checksums", str(good_sums)]), 0)
            self.assertIn(f"sha256: {digest}", out.getvalue())

    def test_expected_routes_match_live_flask_app(self):
        with tempfile.TemporaryDirectory() as temp:
            from kit import create_app
            from tests.fixtures import CLIENT, ORIGIN, registry

            env = {
                "KIT_ORIGIN": ORIGIN,
                "KIT_DB": str(Path(temp, "kit.db")),
                "KIT_GOOGLE_CLIENT_ID": CLIENT,
                "KIT_GOOGLE_CLIENT_SECRET": "test-only",
                "KIT_CONFIG": json.dumps(registry()[1]),
            }
            old = os.environ.copy()
            try:
                os.environ.clear()
                os.environ.update(env)
                app = create_app()
            finally:
                os.environ.clear()
                os.environ.update(old)

            live_routes = {
                (method, rule.rule)
                for rule in app.url_map.iter_rules()
                for method in rule.methods
                if method in ("GET", "POST")
            }
            self.assertEqual(pkg.EXPECTED_HTTP_ROUTES, live_routes)


if __name__ == "__main__":
    unittest.main()
