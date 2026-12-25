"""publish.py and bootstrap.py on a small workspace of its own, against a stand-in for crates.io on this machine.
Run: python3 scripts/test_publish.py"""

import contextlib
import functools
import http.server
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bootstrap  # noqa: E402
import publish  # noqa: E402

PACKAGE = '[package]\nname = "{0}"\nversion = "0.1.0"\nedition = "2024"\nlicense = "MIT"\ndescription = "-"\n'
PACKAGE += 'repository = "https://example.invalid"\n'
NAMES = ("gwz-first", "gwz-second", "gwz-inside")


class Publishing(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve() / "repository"
        self.site = Path(directory.name).resolve() / "site"
        self.site.mkdir()
        for name in NAMES:
            manifest = PACKAGE.format(name)
            if name == "gwz-second":
                manifest += '[dependencies]\ngwz-first = { path = "../gwz-first", version = "0.1.0" }\n'
            if name == "gwz-inside":
                manifest += "publish = false\n"
            self.write(f"{name}/Cargo.toml", manifest)
            self.write(f"{name}/src/lib.rs", "")
        self.write("Cargo.toml", '[workspace]\nresolver = "3"\nmembers = ["gwz-*"]\n')
        # The packages are small, and nothing but them is needed: no network, no cache of the outer build.
        environment = {"CARGO_NET_OFFLINE": "true", "CARGO_TARGET_DIR": str(self.root / "target")}
        patches = [mock.patch.dict(os.environ, environment), mock.patch.object(publish, "ROOT", self.root)]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        subprocess.run(["cargo", "generate-lockfile"], cwd=self.root, check=True, capture_output=True)

        class Quiet(http.server.SimpleHTTPRequestHandler):
            def log_message(self, *_args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=str(self.site)))
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{server.server_port}"

    def write(self, name, text):
        (self.root / name).parent.mkdir(parents=True, exist_ok=True)
        (self.root / name).write_text(text, encoding="utf-8")

    def offer(self, name):
        """The stand-in now has the crate, as it was packaged last."""
        for place, content in (
            (f"gw/z-/{name}", (json.dumps({"vers": "0.1.0", "yanked": False}) + "\n").encode()),
            (f"{name}/{name}-0.1.0.crate", (self.root / "target/package" / f"{name}-0.1.0.crate").read_bytes()),
        ):
            (self.site / place).parent.mkdir(parents=True, exist_ok=True)
            (self.site / place).write_bytes(content)

    def run_it(self, *args, refusals=0):
        """The exit status, what was said, and what each `cargo publish` was asked for. The stand-in
        takes one crate for each refusal that still comes, and then all."""
        asked, real = [], publish.cargo

        def cargo(*command):
            if command[0] != "publish":
                return real(*command, "--allow-dirty")
            names = [name for name in command if name in NAMES]
            asked.append(names)
            refused = len(asked) <= refusals
            for name in names[:1] if refused else names:
                self.offer(name)
            return (101, publish.TOO_MANY) if refused else (0, "")

        said = io.StringIO()
        with (
            mock.patch.object(publish, "cargo", cargo),
            mock.patch.object(publish.time, "sleep"),
            contextlib.redirect_stdout(said),
            contextlib.redirect_stderr(said),
        ):
            status = publish.main([*args, "--index", self.url, "--downloads", self.url])
        return status, said.getvalue(), asked

    def test_without_upload_it_only_lists(self):
        status, said, asked = self.run_it()
        self.assertEqual((0, []), (status, asked))
        self.assertIn("gwz-first 0.1.0: to publish", said)
        self.assertNotIn("gwz-inside", said.replace("Packaging", ""))

    def test_it_goes_on_after_the_limit_on_new_names(self):
        status, _, asked = self.run_it("--upload", refusals=1)
        self.assertEqual((0, [["gwz-first", "gwz-second"], ["gwz-second"]]), (status, asked))
        self.assertEqual((0, []), self.run_it("--upload")[::2])

    def test_a_changed_crate_needs_a_new_version(self):
        self.run_it()
        self.offer("gwz-first")
        self.write("gwz-first/src/lib.rs", "// other\n")
        status, said, asked = self.run_it("--upload")
        self.assertEqual((1, []), (status, asked))
        self.assertIn("gwz-first 0.1.0: CHANGED", said)
        self.assertIn("gwz-second 0.1.0: to publish", said)

    def test_a_placeholder_is_registered_once_for_each_name(self):
        asked, real = [], publish.cargo

        def cargo(*command):
            if command[0] != "publish":
                return real(*command)
            name = Path(command[-1]).parent.name
            asked.append(name)
            if len(asked) == 2:
                return 101, publish.TOO_MANY
            (self.site / "gw/z-").mkdir(parents=True, exist_ok=True)
            (self.site / "gw/z-" / name).write_text(json.dumps({"vers": bootstrap.VERSION}) + "\n")
            return 0, ""

        with (
            mock.patch.object(publish, "cargo", cargo),
            mock.patch.object(publish.time, "sleep") as slept,
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            self.assertEqual((0, []), (bootstrap.main(["--index", self.url]), asked))
            self.assertEqual(0, bootstrap.main(["--upload", "--index", self.url]))
            self.assertEqual(["gwz-first", "gwz-second", "gwz-second"], asked)
            slept.assert_called_once_with(publish.WAIT_SECONDS)
            self.assertEqual((0, 3), (bootstrap.main(["--upload", "--index", self.url]), len(asked)))


if __name__ == "__main__":
    unittest.main()
