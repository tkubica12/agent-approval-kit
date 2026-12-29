"""Build and verify a deterministic Python 3.12 Linux x86_64 Flex Consumption ZIP."""

import argparse
import ast
import hashlib
import json
import stat
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = ROOT / "dist" / "approval-kit.zip"
ZIP_TIMESTAMP = (2026, 1, 1, 0, 0, 0)
FILE_MODE = stat.S_IFREG | 0o644
UNIX_SYSTEM = 3

SOURCE_PATTERNS = (
    "function_app.py",
    "host.json",
    "LICENSE",
    "approval_kit/*.py",
    "kit/*.py",
    "kit/owner.css",
    "kit/passkey.js",
    "kit/install.js",
    "kit/templates/page.html",
    "kit/subscribe.js",
    "kit/sw.js",
    "kit/open.js",
    "kit/manifest.webmanifest",
    "kit/icon-192.png",
    "kit/icon-512.png",
)

ALLOWED_TOP_LEVEL = frozenset({
    "function_app.py",
    "host.json",
    "LICENSE",
    "kit",
    "approval_kit",
    ".python_packages",
})

REQUIRED_FILES = frozenset({
    "function_app.py",
    "host.json",
    "LICENSE",
    "approval_kit/__init__.py",
    "approval_kit/client.py",
    "approval_kit/proof.py",
    "approval_kit/trust.py",
    "kit/__init__.py",
    "kit/api.py",
    "kit/diagnostics.py",
    "kit/oidc.py",
    "kit/policy.py",
    "kit/push.py",
    "kit/store.py",
    "kit/vault.py",
    "kit/web.py",
    "kit/templates/page.html",
    "kit/owner.css",
    "kit/passkey.js",
    "kit/install.js",
    "kit/subscribe.js",
    "kit/sw.js",
    "kit/open.js",
    "kit/manifest.webmanifest",
    "kit/icon-192.png",
    "kit/icon-512.png",
})

SITE_PACKAGES_PREFIX = ".python_packages/lib/site-packages/"

REQUIRED_PACKAGES = (
    "azure/functions/",
    "azure/identity/",
    "azure/storage/blob/",
    "cryptography/",
    "flask/",
    "http_ece/",
    "jwt/",
    "py_vapid/",
    "webauthn/",
)

EXPECTED_HTTP_ROUTES = frozenset({
    ("GET", "/healthz"),
    ("POST", "/access/v1/evaluation"),
    ("POST", "/access/v1/requests"),
    ("GET", "/access/v1/requests/<key>"),
    ("GET", "/"),
    ("GET", "/login"),
    ("GET", "/callback"),
    ("GET", "/open"),
    ("POST", "/open"),
    ("POST", "/choose"),
    ("POST", "/register"),
    ("POST", "/review"),
    ("POST", "/approve"),
    ("POST", "/deny"),
    ("POST", "/logout"),
    ("POST", "/push/pair"),
    ("POST", "/push/confirm"),
    ("POST", "/push/revoke"),
    ("GET", "/manifest.webmanifest"),
    ("GET", "/icon-192.png"),
    ("GET", "/icon-512.png"),
    ("GET", "/sw.js"),
})


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_checksums(checksums_path: Path, archive_path: Path, digest: str) -> None:
    checksums_path.parent.mkdir(parents=True, exist_ok=True)
    checksums_path.write_text(f"{digest}  {archive_path.name}\n", encoding="utf-8", newline="\n")


def install_dependencies(target: Path, requirements: Path = ROOT / "requirements.txt") -> None:
    subprocess.run([
        sys.executable, "-m", "pip", "install", "--quiet", "--disable-pip-version-check",
        "--platform", "manylinux_2_28_x86_64", "--platform", "manylinux_2_17_x86_64",
        "--platform", "manylinux2014_x86_64", "--implementation", "cp", "--python-version", "3.12",
        "--only-binary=:all:", "--no-compile", "--target", str(target), "-r", str(requirements),
    ], check=True)


def collect_entries(root: Path, dependencies_dir: Path) -> list[tuple[str, Path]]:
    entries: dict[str, Path] = {}
    for pattern in SOURCE_PATTERNS:
        for path in sorted(root.glob(pattern)):
            if not path.is_file():
                continue
            rel = path.relative_to(root)
            if _is_excluded_source(rel):
                continue
            entries[rel.as_posix()] = path
    for path in sorted(dependencies_dir.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(dependencies_dir)
        if rel.parts[0] in ("bin", "Scripts") or _has_bytecode(rel):
            continue
        entries[SITE_PACKAGES_PREFIX + rel.as_posix()] = path
    return sorted(entries.items(), key=lambda item: item[0])


def _has_bytecode(rel: Path) -> bool:
    return "__pycache__" in rel.parts or rel.suffix in (".pyc", ".pyo")


def _is_excluded_source(rel: Path) -> bool:
    return (
        _has_bytecode(rel)
        or "tests" in rel.parts
        or rel.name == "local_server.py"
        or rel.name == "local.settings.json"
        or rel.name.startswith(".env")
        or rel.suffix in (".db", ".sqlite", ".sqlite3")
    )


def build_archive(output: Path, entries: list[tuple[str, Path]]) -> Path:
    output.parent.mkdir(parents=True, exist_ok=True)
    with ZipFile(output, "w", compression=ZIP_DEFLATED, compresslevel=6) as archive:
        for arcname, source in sorted(entries, key=lambda item: item[0]):
            info = ZipInfo(filename=arcname, date_time=ZIP_TIMESTAMP)
            info.compress_type = ZIP_DEFLATED
            info.create_system = UNIX_SYSTEM
            info.external_attr = FILE_MODE << 16
            archive.writestr(info, source.read_bytes(), compress_type=ZIP_DEFLATED, compresslevel=6)
    return output


def _eval_string_expr(node: ast.AST, constants: dict[str, str]) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name) and node.id in constants:
        return constants[node.id]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _eval_string_expr(node.left, constants)
        right = _eval_string_expr(node.right, constants)
        if left is not None and right is not None:
            return left + right
    return None


def _extract_string_constants(source: str) -> dict[str, str]:
    tree = ast.parse(source)
    constants: dict[str, str] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            value = _eval_string_expr(node.value, constants)
            if value is not None:
                constants[node.targets[0].id] = value
    return constants


def _extract_blueprint_routes(source: str, blueprint_var: str, constants: dict[str, str]) -> set[tuple[str, str]]:
    tree = ast.parse(source)
    found: set[tuple[str, str]] = set()
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for decorator in node.decorator_list:
            if not (isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute)):
                continue
            if not (isinstance(decorator.func.value, ast.Name) and decorator.func.value.id == blueprint_var):
                continue
            method = decorator.func.attr.upper()
            if method not in ("GET", "POST", "PUT", "DELETE", "PATCH") or not decorator.args:
                continue
            route = _eval_string_expr(decorator.args[0], constants)
            if route is not None:
                found.add((method, route))
    return found


def _verify_function_app(source: str) -> None:
    tree = ast.parse(source)
    has_http_catchall = False
    has_cleanup_timer = False
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for decorator in node.decorator_list:
            if not (isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute)):
                continue
            if not (isinstance(decorator.func.value, ast.Name) and decorator.func.value.id == "app"):
                continue
            if node.name == "approval_http" and decorator.func.attr == "route":
                kwargs = {kw.arg: kw.value for kw in decorator.keywords if kw.arg}
                route = _eval_string_expr(kwargs["route"], {}) if "route" in kwargs else None
                methods = None
                if "methods" in kwargs and isinstance(kwargs["methods"], (ast.List, ast.Tuple)):
                    vals = [_eval_string_expr(el, {}) for el in kwargs["methods"].elts]
                    if all(v is not None for v in vals):
                        methods = set(vals)
                if route == "{*path}" and methods == {"GET", "POST"}:
                    has_http_catchall = True
            elif node.name == "cleanup" and decorator.func.attr == "timer_trigger":
                has_cleanup_timer = True
    if not has_http_catchall:
        raise ValueError("function_app.py missing @app.route(route='{*path}', methods=['GET', 'POST']) on approval_http")
    if not has_cleanup_timer:
        raise ValueError("function_app.py missing @app.timer_trigger on cleanup")


def _verify_host_json(raw: bytes) -> None:
    try:
        host = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid host.json: {exc}") from exc
    if not isinstance(host, dict):
        raise ValueError("host.json must be a JSON object")
    if host.get("version") != "2.0":
        raise ValueError(f"Unexpected host.json version: {host.get('version')!r}")
    route_prefix = host.get("extensions", {}).get("http", {}).get("routePrefix")
    if route_prefix != "":
        raise ValueError(f"host.json extensions.http.routePrefix must be empty string, got {route_prefix!r}")
    bundle = host.get("extensionBundle")
    if not isinstance(bundle, dict) or bundle.get("id") != "Microsoft.Azure.Functions.ExtensionBundle" or not bundle.get("version"):
        raise ValueError("host.json missing valid Microsoft.Azure.Functions.ExtensionBundle configuration")


def verify_checksums(checksums_path: Path, archive_path: Path, digest: str) -> None:
    lines = [line for line in checksums_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    expected_line = f"{digest}  {archive_path.name}"
    if expected_line not in lines:
        raise ValueError(f"{checksums_path} does not contain expected entry for {archive_path.name}")


def verify_archive(
    archive_path: Path,
    *,
    expected_sha256: str | None = None,
    checksums_path: Path | None = None,
) -> str:
    archive_path = Path(archive_path)
    if not archive_path.is_file():
        raise ValueError(f"Archive not found: {archive_path}")

    digest = sha256_file(archive_path)
    if expected_sha256 is not None and digest != expected_sha256.lower():
        raise ValueError(f"SHA-256 mismatch: expected {expected_sha256.lower()}, got {digest}")
    if checksums_path is not None:
        verify_checksums(Path(checksums_path), archive_path, digest)

    with ZipFile(archive_path, "r") as archive:
        bad = archive.testzip()
        if bad is not None:
            raise ValueError(f"Corrupt ZIP entry: {bad}")
        infos = archive.infolist()
        if not infos:
            raise ValueError("ZIP archive is empty")

        names = [info.filename for info in infos]
        if len(names) != len(set(names)):
            raise ValueError("ZIP archive contains duplicate entries")
        if names != sorted(names):
            raise ValueError("ZIP entries are not sorted deterministically")

        for info in infos:
            name = info.filename
            if info.is_dir():
                raise ValueError(f"Unexpected directory entry in ZIP: {name}")
            if "\\" in name or name.startswith("/") or ".." in name.split("/"):
                raise ValueError(f"Invalid POSIX path in ZIP: {name}")
            if info.date_time != ZIP_TIMESTAMP:
                raise ValueError(f"Non-deterministic timestamp on {name}: {info.date_time}")
            if info.create_system != UNIX_SYSTEM or (info.external_attr >> 16) != FILE_MODE:
                raise ValueError(
                    f"Unexpected permissions on {name}: system={info.create_system}, mode={oct(info.external_attr >> 16)}"
                )

            parts = name.split("/")
            if parts[-1] == "local_server.py":
                raise ValueError(f"Forbidden file in ZIP: {name}")
            if "__pycache__" in parts or name.endswith((".pyc", ".pyo")):
                raise ValueError(f"Forbidden bytecode in ZIP: {name}")
            if parts[0] == "tests" or (parts[0] != ".python_packages" and "tests" in parts):
                raise ValueError(f"Forbidden test file in ZIP: {name}")
            if parts[0] not in ALLOWED_TOP_LEVEL:
                raise ValueError(f"Unexpected top-level entry in ZIP: {name}")
            if parts[0] == ".python_packages":
                if not name.startswith(SITE_PACKAGES_PREFIX):
                    raise ValueError(f"Unexpected .python_packages path in ZIP: {name}")
                if len(parts) > 3 and parts[3] in ("bin", "Scripts"):
                    raise ValueError(f"Forbidden package script directory in ZIP: {name}")
            else:
                if parts[-1] == "local.settings.json" or parts[-1].startswith(".env") or name.endswith((".db", ".sqlite", ".sqlite3")):
                    raise ValueError(f"Forbidden local config or database in ZIP: {name}")

        name_set = set(names)
        missing_files = sorted(REQUIRED_FILES - name_set)
        if missing_files:
            raise ValueError(f"Missing required files in ZIP: {', '.join(missing_files)}")

        missing_packages = [
            pkg for pkg in REQUIRED_PACKAGES
            if not any(name.startswith(SITE_PACKAGES_PREFIX + pkg) for name in names)
        ]
        if missing_packages:
            raise ValueError(f"Missing required packages in site-packages: {', '.join(missing_packages)}")

        _verify_host_json(archive.read("host.json"))
        _verify_function_app(archive.read("function_app.py").decode("utf-8"))

        client_constants = _extract_string_constants(archive.read("approval_kit/client.py").decode("utf-8"))
        if client_constants.get("EVALUATE") != "/access/v1/evaluation" or client_constants.get("REQUESTS") != "/access/v1/requests":
            raise ValueError("Unexpected API path constants in approval_kit/client.py")

        routes = _extract_blueprint_routes(archive.read("kit/__init__.py").decode("utf-8"), "app", client_constants)
        routes |= _extract_blueprint_routes(archive.read("kit/api.py").decode("utf-8"), "api", client_constants)
        routes |= _extract_blueprint_routes(archive.read("kit/web.py").decode("utf-8"), "web", client_constants)
        missing_routes = sorted(EXPECTED_HTTP_ROUTES - routes)
        if missing_routes:
            formatted = ", ".join(f"{method} {path}" for method, path in missing_routes)
            raise ValueError(f"Missing expected HTTP routes in ZIP: {formatted}")

    return digest


def package(
    output: Path = DEFAULT_OUTPUT,
    *,
    checksums: Path | None = None,
    root: Path = ROOT,
    requirements: Path | None = None,
    installer=install_dependencies,
) -> tuple[Path, str]:
    output = Path(output)
    requirements = requirements or (root / "requirements.txt")
    with TemporaryDirectory() as work:
        target = Path(work, "dependencies")
        target.mkdir()
        installer(target, requirements)
        entries = collect_entries(root, target)
        build_archive(output, entries)
    digest = verify_archive(output)
    if checksums is not None:
        checksums_path = Path(checksums)
        write_checksums(checksums_path, output, digest)
        verify_checksums(checksums_path, output, digest)
    return output, digest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build and verify the Flex Consumption deployment ZIP.")
    parser.add_argument("-o", "--output", type=Path, default=DEFAULT_OUTPUT, help="Output ZIP path.")
    parser.add_argument("--checksums", type=Path, default=None, help="Optional SHA256SUMS.txt output or verification path.")
    parser.add_argument("--verify", type=Path, default=None, help="Verify an existing ZIP archive instead of building.")
    args = parser.parse_args(argv)

    if args.verify is not None:
        digest = verify_archive(args.verify, checksums_path=args.checksums)
        print(f"{args.verify}")
        print(f"sha256: {digest}")
        return 0

    output, digest = package(output=args.output, checksums=args.checksums)
    print(f"{output}")
    print(f"sha256: {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

