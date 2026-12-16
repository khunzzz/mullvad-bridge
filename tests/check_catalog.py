"""Reject cached catalogs and real relay names in tracked files, without logging values."""
import json
import re
import subprocess
import sys
from pathlib import Path


def contains_catalog(path, data):
    if path.name.startswith(("relays-snapshot", ".relays-snapshot-")):
        return True
    if re.search(rb"(?i)\b[a-z]{2}-[a-z0-9]+-wg-[0-9]+\b", data):
        return True
    if not data.lstrip().startswith(b"{"):
        return False
    try:
        obj = json.loads(data)
    except (ValueError, UnicodeError):
        return False
    for section in (obj, obj.get("wireguard")):
        if isinstance(section, dict) and isinstance(section.get("relays"), list):
            if any(isinstance(row, dict) and "public_key" in row and "hostname" in row
                   for row in section["relays"]):
                return True
    return False


if __name__ == "__main__":
    files = subprocess.check_output(["git", "ls-files", "-z"]).split(b"\0")
    for name in files:
        if name:
            path = Path(name.decode())
            if path.is_symlink() or contains_catalog(path, path.read_bytes()):
                sys.exit(f"Check tracked file {path}: symlink, cache or relay identifier")
