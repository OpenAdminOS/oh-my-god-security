"""Verify the shipped ELF prefix against the pinned x86_64 runtime."""
import hashlib
from pathlib import Path
import sys

_, image = sys.argv
with Path(image).open("rb") as stream:
    data = bytearray(stream.read(944636))
# In asset 657374641, appimagetool fills the 16-byte .digest_md5 ELF section.
# Only this non-executable metadata is variable. Restore its original zeroes
# before checking the complete ELF prefix and the exact SquashFS boundary.
data[932096:932112] = bytes(16)
if data[944632:944636] != b"hsqs" or hashlib.sha256(data[:944632]).hexdigest() != (
    "617aa77314d57c8b8e4fae9c3f0b35af7b30d5529cb69e98f64f92510ed98a46"
):
    raise SystemExit("Embedded AppImage runtime does not match the pinned asset")
print("Verified embedded AppImage runtime")
