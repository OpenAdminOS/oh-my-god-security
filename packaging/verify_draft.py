"""Verify the exact draft and its checksums before handing it to the operator or publishing."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def gh(*args):
    return subprocess.check_output(["gh", *args], timeout=120)


def verify_assets(names, assets, manifest):
    expected = names + ["SHA256SUMS"]
    if sorted(asset["name"] for asset in assets) != sorted(expected):
        raise SystemExit("Draft assets differ from packaging/assets.txt")
    lines = manifest.decode("ascii").splitlines()
    if len(lines) != len(names):
        raise SystemExit("Invalid checksum count")
    hashes = {"SHA256SUMS": hashlib.sha256(manifest).hexdigest()}
    for line, name in zip(lines, names):
        if not re.fullmatch(r"[a-f0-9]{64}  " + re.escape(name), line):
            raise SystemExit("Invalid checksum entry for " + name)
        hashes[name] = line[:64]
    for asset in assets:
        if asset["state"] != "uploaded" or asset.get("digest") != "sha256:" + hashes[asset["name"]]:
            raise SystemExit("Missing or incorrect remote digest for " + asset["name"])


def main(release_id, local=None):
    repo, tag, sha = (os.environ[key] for key in ("REPO", "TAG", "EXPECTED"))
    names = Path(__file__).with_name("assets.txt").read_text().splitlines()
    url = f"repos/{repo}/releases/{release_id}"

    def snapshot():
        release = json.loads(gh("api", url))
        if (not release["draft"] or release["tag_name"] != tag or release["target_commitish"] != sha
                or release["prerelease"] != (os.environ["PRERELEASE"] == "true")):
            raise SystemExit("Draft metadata changed")
        pages = json.loads(gh("api", "--paginate", "--slurp", url + "/assets"))
        return [asset for page in pages for asset in page]

    assets = snapshot()
    [checksum] = [asset for asset in assets if asset["name"] == "SHA256SUMS"]
    manifest = gh("api", "-H", "Accept: application/octet-stream",
                  f"repos/{repo}/releases/assets/{checksum['id']}")
    verify_assets(names, assets, manifest)
    if local:
        if manifest != Path(local).read_bytes():
            raise SystemExit("Remote checksum file differs from the signed build")
    else:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "SHA256SUMS")
            path.write_bytes(manifest)
            gh("attestation", "verify", str(path), "--repo", repo, "--source-digest", sha,
               "--source-ref", "refs/tags/" + tag, "--signer-workflow", repo + "/.github/workflows/release.yml")
        verify_assets(names, snapshot(), manifest)


if __name__ == "__main__":
    main(*sys.argv[1:])
