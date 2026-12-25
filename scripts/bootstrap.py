#!/usr/bin/env python3
"""Register this repository's crate names on crates.io, each with an empty placeholder, once.

    python scripts/bootstrap.py            # package the placeholders and list them; upload nothing
    python scripts/bootstrap.py --upload   # and publish those whose name crates.io does not have

crates.io accepts a trusted publisher only for a crate that exists, and a new name only with an
API token. The placeholder is 0.0.0-bootstrap.1, without code or dependencies: a prerelease that no
ordinary version requirement selects. Run by `.github/workflows/bootstrap-crates.yml`. A name that is
there is skipped, so a run that stopped can be started again. Needs Python 3.11 and cargo.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import publish

VERSION = "0.0.0-bootstrap.1"
MANIFEST = """[package]
name = "{name}"
version = "{version}"
edition = "2024"
license = "{license}"
description = "Placeholder for {name}, which is in development; it holds no code yet."
repository = "{repository}"
readme = "README.md"

[workspace]
"""
README = """# {name}: placeholder

This version registers the name **{name}**. **It holds no code**, so do not depend on it.
The crate is developed at <{repository}>, and later versions will contain it.
"""


def write(folder: Path, crate: dict) -> Path:
    """Write the placeholder of `crate` below `folder`, and give its manifest."""
    values = {key: crate[key] for key in ("name", "license", "repository")}
    home = folder / crate["name"]
    (home / "src").mkdir(parents=True)
    (home / "Cargo.toml").write_text(MANIFEST.format(version=VERSION, **values))
    (home / "README.md").write_text(README.format(**values))
    (home / "src/lib.rs").write_text('#![doc = include_str!("../README.md")]\n')
    return home / "Cargo.toml"


def registered(name: str, index: str) -> bool:
    return publish.fetch(f"{index}/{name[:2]}/{name[2:4]}/{name}") is not None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--upload", action="store_true", help="publish; without it nothing is uploaded")
    parser.add_argument("--index", default=publish.INDEX)
    args = parser.parse_args(argv)

    command = ["cargo", "metadata", "--no-deps", "--locked", "--format-version", "1"]
    metadata = json.loads(subprocess.check_output(command, cwd=publish.ROOT))
    crates = [crate for crate in metadata["packages"] if crate["publish"] != []]
    with tempfile.TemporaryDirectory() as folder:
        manifests = {crate["name"]: write(Path(folder), crate) for crate in crates}
        missing = []
        for name, manifest in manifests.items():
            if publish.cargo("package", "--manifest-path", str(manifest))[0]:
                return 1
            there = registered(name, args.index)
            print(f"bootstrap: {name}: {'registered' if there else 'to register'}", flush=True)
            if not there:
                missing.append(name)
        for name in missing if args.upload else []:
            while True:
                status, said = publish.cargo("publish", "--no-verify", "--manifest-path", str(manifests[name]))
                if not status:
                    break
                if publish.TOO_MANY not in said:
                    return status
                print(f"bootstrap: crates.io takes no more new names for now; again in {publish.WAIT_SECONDS} s", flush=True)
                time.sleep(publish.WAIT_SECONDS)
    return 0


if __name__ == "__main__":
    sys.exit(main())
