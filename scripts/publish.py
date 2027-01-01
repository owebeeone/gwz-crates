#!/usr/bin/env python3
"""Publish what crates.io does not have of this repository's crates, in dependency order.

    python scripts/publish.py            # package, build from the packages, list; upload nothing
    python scripts/publish.py --upload   # and publish

A version that is already there is skipped, so a run that stopped can be started again. It must
hold the same source as here: a crate that changed needs a new version. `.github/workflows/publish.yml`
uploads; nobody does it by hand. Needs Python 3.11 and cargo 1.90 or later.
"""

from __future__ import annotations

import argparse
import io
import json
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
INDEX = "https://index.crates.io"
DOWNLOADS = "https://static.crates.io/crates"
# crates.io takes five new names at once, and then one every ten minutes.
TOO_MANY = "too many new crates"
WAIT_SECONDS = 620
# What cargo writes, each version of it in its way, and what no build reads.
NOT_SOURCE = {".cargo_vcs_info.json", "Cargo.lock", "Cargo.toml", "LICENSE", "README.md"}


def cargo(*args: str) -> tuple[int, str]:
    """Run cargo, show what it says, and give its exit status and that."""
    process = subprocess.Popen(["cargo", *args], cwd=ROOT, stderr=subprocess.PIPE, text=True)
    said = []
    for line in process.stderr:
        said.append(line)
        sys.stderr.write(line)
    return process.wait(), "".join(said)


def fetch(url: str) -> bytes | None:
    """What `url` holds; None when there is nothing."""
    request = urllib.request.Request(url, headers={"User-Agent": "gwz-publish"})
    try:
        with urllib.request.urlopen(request, timeout=30) as answer:
            return answer.read()
    except urllib.error.HTTPError as error:
        if error.code in (403, 404):
            return None
        raise


def published(name: str, version: str, index: str) -> bool:
    lines = fetch(f"{index}/{name[:2]}/{name[2:4]}/{name}") or b""
    return any(json.loads(line)["vers"] == version for line in lines.splitlines())


def source(package: bytes) -> dict[str, bytes]:
    """The files of a `.crate` that say what it builds. `Cargo.toml.orig` is the manifest as written."""
    with tarfile.open(fileobj=io.BytesIO(package), mode="r:gz") as archive:
        files = {file.name.split("/", 1)[1]: archive.extractfile(file).read() for file in archive if file.isfile()}
    return {name: text for name, text in files.items() if name not in NOT_SOURCE}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--upload", action="store_true", help="publish; without it nothing is uploaded")
    parser.add_argument("--index", default=INDEX)
    parser.add_argument("--downloads", default=DOWNLOADS)
    args = parser.parse_args(argv)

    command = ["cargo", "metadata", "--no-deps", "--locked", "--format-version", "1"]
    metadata = json.loads(subprocess.check_output(command, cwd=ROOT))
    crates = {crate["name"]: crate["version"] for crate in metadata["packages"] if crate["publish"] != []}
    chosen = [word for name in crates for word in ("-p", name)]
    if cargo("package", "--locked", *chosen)[0]:
        return 1

    missing, changed = [], []
    for name, version in crates.items():
        if not published(name, version, args.index):
            missing.append(name)
            continue
        here = Path(metadata["target_directory"]) / "package" / f"{name}-{version}.crate"
        there = fetch(f"{args.downloads}/{name}/{name}-{quote(version)}.crate")
        if there is None or source(here.read_bytes()) != source(there):
            changed.append(name)
    for name, version in crates.items():
        state = "to publish" if name in missing else "CHANGED since it was published" if name in changed else "published"
        print(f"publish: {name} {version}: {state}", flush=True)
    if changed:
        print("publish: error: give each changed crate a new version, here and where it is required", file=sys.stderr)
        return 1

    while args.upload and missing:
        # Built from its package above. cargo finds the order and waits for each to be visible.
        status, said = cargo("publish", "--locked", "--no-verify", *(word for name in missing for word in ("-p", name)))
        if status and TOO_MANY not in said:
            return status
        if status:
            print(f"publish: crates.io takes no more new names for now; again in {WAIT_SECONDS} s", flush=True)
            time.sleep(WAIT_SECONDS)
        missing = [name for name in missing if not published(name, crates[name], args.index)] if status else []
    return 0


if __name__ == "__main__":
    sys.exit(main())
