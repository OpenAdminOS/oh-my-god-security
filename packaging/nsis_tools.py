"""Select a verified NSIS distribution instead of the runner's PATH copy."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import zipfile

data = subprocess.check_output([
    "gh", "api", "-H", "Accept: application/octet-stream",
    "repos/tauri-apps/binary-releases/releases/assets/623832696",
])
if hashlib.sha256(data).hexdigest() != "ba63dffc4410ee89193e1cb5a41989991bd77c61068da17e3156d136b7b0b3d8":
    raise SystemExit("NSIS 3.13 archive checksum mismatch")
root = Path(tempfile.mkdtemp(dir=os.environ["RUNNER_TEMP"]))
archive = root / "nsis.zip"
archive.write_bytes(data)
with zipfile.ZipFile(archive) as bundle:
    bundle.extractall(root)
compiler = (root / "nsis-3.13" / "makensis.exe").resolve(strict=True)
with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as env:
    print(f"NSIS_PATH={compiler.parent}", file=env)
