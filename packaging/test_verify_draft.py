import hashlib
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch

import verify_draft


class Draft(unittest.TestCase):
    def setUp(self):
        names = Path(__file__).with_name("assets.txt").read_text().splitlines()
        self.manifest = "".join(hashlib.sha256(n.encode()).hexdigest() + "  " + n + "\n" for n in names).encode()
        self.assets = [{"name": name, "id": i, "state": "uploaded", "digest": "sha256:" +
                        hashlib.sha256(name.encode() if name != "SHA256SUMS" else self.manifest).hexdigest()}
                       for i, name in enumerate(names + ["SHA256SUMS"])]
        self.release = dict(draft=True, tag_name="v1.0.0", target_commitish="abc", prerelease=False)

    def verify(self):
        def fake(*args):
            if args[0] == "attestation":
                self.assertIn("refs/tags/v1.0.0", args)
                self.assertIn("abc", args)
                return b""
            if "--slurp" in args:
                return json.dumps([self.assets])
            return self.manifest if "-H" in args else json.dumps(self.release)

        with patch.dict(os.environ, REPO="paper/notes", TAG="v1.0.0", EXPECTED="abc", PRERELEASE="false"):
            with patch.object(verify_draft, "gh", side_effect=fake):
                verify_draft.main("1")

    def test_exact(self):
        self.verify()

    def test_changed_bytes(self):
        self.assets[0]["digest"] = "sha256:" + "0" * 64
        with self.assertRaises(SystemExit):
            self.verify()

    def test_unexpected_asset(self):
        self.assets.append(self.assets[0])
        with self.assertRaises(SystemExit):
            self.verify()

    def test_changed_commit(self):
        self.release["target_commitish"] = "xyz"
        with self.assertRaises(SystemExit):
            self.verify()


if __name__ == "__main__":
    unittest.main()
