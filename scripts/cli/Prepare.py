"""Verify the CLI release envelope before any registry job receives credentials."""

import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tarfile

root = Path("packaging/cli")
source = json.loads((root / "source.json").read_text())
version = source["version"]
if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?", version):
    sys.exit("Invalid package version.")
if os.environ["GITHUB_REF"] != "refs/tags/decionis-cli-v" + version:
    sys.exit("Release tag does not match the staged version.")
if not re.fullmatch(r"[0-9a-f]{40}", source["core"]):
    sys.exit("Missing Core commit.")
archive = root / "decionis.tgz"
if hashlib.sha256(archive.read_bytes()).hexdigest() != source["sha256"]:
    sys.exit("CLI tarball differs from the release record.")
with tarfile.open(archive) as tar:
    package = json.load(tar.extractfile("package/package.json"))
if (package["name"], package["version"], package["repository"]["url"]) != (
    "decionis", version, "git+https://github.com/decionis/agent-safe-pipeline.git"
):
    sys.exit("Package identity does not match the public publisher.")
locked = json.loads((root / "runtime/package.json").read_text())["dependencies"]
if source["dependencies"] != locked or set(package["dependencies"]) != set(locked):
    sys.exit("Update the Windows runtime lock to the versions tested by Core.")
print(version)
