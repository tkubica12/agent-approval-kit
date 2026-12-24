"""Build a Python 3.12 Linux Flex ZIP locally, without copying deployment settings."""

import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[1]


def package():
    output = ROOT / "dist" / "approval-kit.zip"
    output.parent.mkdir(exist_ok=True)
    with TemporaryDirectory() as work:
        target = Path(work, "dependencies")
        subprocess.run([
            sys.executable, "-m", "pip", "install", "--quiet", "--disable-pip-version-check",
            "--platform", "manylinux_2_28_x86_64", "--platform", "manylinux_2_17_x86_64",
            "--platform", "manylinux2014_x86_64", "--implementation", "cp", "--python-version", "3.12",
            "--only-binary=:all:", "--no-compile", "--target", str(target), "-r", str(ROOT / "requirements.txt"),
        ], check=True)
        with ZipFile(output, "w", ZIP_DEFLATED) as archive:
            for pattern in ("function_app.py", "host.json", "LICENSE", "approval_kit/*.py", "kit/*.py",
                            "kit/owner.css", "kit/passkey.js", "kit/install.js", "kit/templates/page.html",
                            "kit/subscribe.js", "kit/sw.js", "kit/open.js",
                            "kit/manifest.webmanifest", "kit/icon-192.png", "kit/icon-512.png"):
                for path in ROOT.glob(pattern):
                    archive.write(path, path.relative_to(ROOT))
            for path in target.rglob("*"):
                relative = path.relative_to(target)
                if path.is_file() and relative.parts[0] not in ("bin", "Scripts"):
                    archive.write(path, Path(".python_packages/lib/site-packages") / relative)
    print(output)


if __name__ == "__main__":
    package()
