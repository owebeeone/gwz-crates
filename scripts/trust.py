#!/usr/bin/env python3
"""Have crates.io trust `publish.yml` of this repository to publish each of its crates, once,
and `release.yml` of gwz-git, a repository with one crate, to publish it.

    python scripts/trust.py            # say which crates lack it; change nothing
    python scripts/trust.py --create   # and add it to those

Needs a crates.io token with the scope "trusted-publishing" in CARGO_REGISTRY_TOKEN. Run by
`.github/workflows/trust-crates.yml`. Python 3.11 or later, and cargo.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import urllib.error
import urllib.request

import publish

API = "https://crates.io/api/v1/trusted_publishing/github_configs"
WANTED = {
    "repository_owner": "owebeeone",
    "repository_name": "gwz-crates",
    "workflow_filename": "publish.yml",
    "environment": "crates-io",
}


def call(url: str, body: dict | None = None) -> dict:
    headers = {
        "User-Agent": "gwz-publish",
        "Authorization": os.environ["CARGO_REGISTRY_TOKEN"],
        "Content-Type": "application/json",
    }
    data = None if body is None else json.dumps(body).encode()
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data, headers), timeout=30) as answer:
            return json.load(answer)
    except urllib.error.HTTPError as error:
        raise SystemExit(f"crates.io answered {error.code}: {error.read(500).decode(errors='replace')}")


def main(argv: list[str]) -> int:
    command = ["cargo", "metadata", "--no-deps", "--locked", "--format-version", "1"]
    metadata = json.loads(subprocess.check_output(command, cwd=publish.ROOT))
    wanted = {crate["name"]: WANTED for crate in metadata["packages"] if crate["publish"] != []}
    wanted["gwz-git"] = {
        **WANTED,
        "repository_name": "gwz-git",
        "workflow_filename": "release.yml",
        "environment": None,
    }
    for name, config_wanted in wanted.items():
        there = call(f"{API}?crate={name}")["github_configs"]
        if any(config_wanted.items() <= config.items() for config in there):
            print(f"{name}: is there")
        elif argv == ["--create"]:
            call(API, {"github_config": {"crate": name, **config_wanted}})
            print(f"{name}: added")
        else:
            others = [{key: config.get(key) for key in WANTED} for config in there]
            print(f"{name}: missing; there are {others}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
