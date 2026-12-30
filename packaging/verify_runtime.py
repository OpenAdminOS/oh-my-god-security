"""Verify the shipped ELF prefix against the pinned x86_64 runtime."""
import hashlib
from pathlib import Path
import sys

_, image = sys.argv
data = bytearray(Path(image).read_bytes())
# In asset 657374641, appimagetool fills the 16-byte .digest_md5 ELF section.
# Check this metadata independently and restore the original zeroes before SHA-256.
field = slice(932096, 932112)
digest = data[field]
data[field] = bytes(16)
if digest != bytes(16) and digest != hashlib.md5(data, usedforsecurity=False).digest():
    raise SystemExit("Incorrect AppImage metadata digest")
if data[944632:944636] != b"hsqs" or hashlib.sha256(data[:944632]).hexdigest() != (
    "617aa77314d57c8b8e4fae9c3f0b35af7b30d5529cb69e98f64f92510ed98a46"
):
    raise SystemExit("Embedded AppImage runtime does not match the pinned asset")
print("Verified embedded AppImage runtime")
