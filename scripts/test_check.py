"""One passing and one failing case for each check. Run: python3 scripts/test_check.py"""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check  # noqa: E402

TABLE = {"a": (6, {"gwz-b"}, {"libc"}), "gwz-b": (50, set(), set())}
ROW = '[[capability]]\nname = "{}"\nowner = "{}"\nentry = "{}"\nusers = ["planned: 9"]\n'
LONG = """fn {0}(x: u32) -> u32 {{
    let mut {1} = x;
    // comment
    {1} += {2};
    {1} += 2;
    {1} += 3;
    {1} += 4;
    {1} += 5;
    {1}
}}
"""


class Checks(unittest.TestCase):
    def tree(self, files):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name).resolve()
        for name, text in files.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(text, encoding="utf-8")
        return root

    def crate(self, source, manifest="", name="a", more=None):
        return self.tree(
            {f"crates/{name}/Cargo.toml": manifest, f"crates/{name}/src/lib.rs": source, **(more or {})}
        )

    def test_masking_hides_comments_and_literals(self):
        source = 'a /* x /* y */ z */ b // c\n"d // e" r#"f " g"# \'"\' <\'h>\n"i\nj"'
        self.assertEqual(check.mask(source).split(), ["a", "b", '"_"', '"_"', '"_"', "<'h>", '"_', '_"'])

    def test_capabilities(self):
        rows = {"capabilities.toml": ROW.format("read", "a", "read")}
        notes = []
        self.assertEqual(check.check_capabilities(self.crate("pub fn read() {}", more=rows), notes), [])
        self.assertEqual(len(notes), 1)
        rows = {"capabilities.toml": ROW.format("read", "a", "read") * 2}
        errors = check.check_capabilities(self.crate("// pub fn read", more=rows))
        self.assertIn("more than one owner", " ".join(errors))
        self.assertIn("no public `read`", " ".join(errors))
        errors = check.check_capabilities(self.crate("", more={"capabilities.toml": ""}))
        self.assertEqual(errors, ["a: no row in capabilities.toml"])

    def test_dependencies(self):
        good = '[dependencies]\ngwz-b = "1"\n[target."cfg(unix)".dependencies]\nlibc = "1"'
        self.assertEqual(check.check_dependencies(self.crate("", good), TABLE), [])
        bad = '[dev-dependencies]\nserde = "1"\nc = { package = "gwz-core" }'
        errors = check.check_dependencies(self.crate("", bad), TABLE)
        self.assertEqual(len(errors), 2)
        looped = {"a": (1, {"gwz-b"}, set()), "gwz-b": (1, {"a"}, set())}
        self.assertIn("cycle", check.check_dependencies(self.crate(""), looped)[0])

    def test_size(self):
        tests = "#[cfg(test)]\nmod tests {\n" + "    fn t() {}\n" * 9 + "}\n"
        declared = "#[cfg(test)]\nmod more;\n"
        more = {"crates/a/src/more.rs": "fn m() {}\n" * 9, "crates/a/tests/t.rs": "fn t() {}\n" * 9}
        source = "// comment\n\n" + "fn p() {}\n" * 6 + tests + declared
        self.assertEqual(check.check_size(self.crate(source, more=more), TABLE), [])
        self.assertEqual(len(check.check_size(self.crate("fn p() {}\n" * 7), TABLE)), 1)

    def test_globals(self):
        good = 'static NAMES: [&str; 2] = ["a", "b"];\nfn f(x: &\'static Mutex<u8>) {}\n// static mut X: u8 = 0;'
        self.assertEqual(check.check_globals(self.crate(good)), [])
        bad = (
            "static mut A: u8 = 0;\nthread_local! { }\nstatic B: [AtomicU8; 1] = x;\n"
            "static C: std::sync::LazyLock<u8> = y;\n#[cfg(test)]\nmod t { static D: OnceLock<u8> = z; }"
        )
        self.assertEqual(len(check.check_globals(self.crate(bad))), 5)

    def test_globals_named_types(self):
        plain = (
            "static A: Option<(u8, &str)> = None;\nstatic B: &[[u8; LEN]; 2] = x;\n"
            'static C: for<\'a> unsafe extern "C" fn(&\'a str) -> ! = f;'
        )
        self.assertEqual(check.check_globals(self.crate(plain)), [])
        struct = "struct Registry { names: std::sync::Mutex<Vec<String>> }\nstatic REGISTRY: Registry = r();"
        self.assertEqual(len(check.check_globals(self.crate(struct))), 1)
        alias = "use std::sync::Mutex as Lock;\nstatic REG: Lock<u32> = Lock::new(0);\nstatic R: &Option<Lock<u8>> = x;"
        self.assertEqual(len(check.check_globals(self.crate(alias))), 2)

    def test_folder_names_inside_src_are_production(self):
        spawn = 'pub fn run() { Command::new("git"); }\n'
        more = {"crates/a/src/tests/mod.rs": spawn * 7, "crates/a/src/target/mod.rs": "static mut X: u8 = 0;\n" + spawn}
        root = self.crate("pub mod tests;\npub mod target;\n", more=more)
        self.assertEqual(len(check.check_processes(root)), 8)
        self.assertEqual(len(check.check_size(root, TABLE)), 1)
        self.assertEqual(len(check.check_globals(root)), 1)
        more = {f"crates/a/{d}/t.rs": spawn for d in ("tests", "benches", "examples", "target")}
        self.assertEqual(check.check_processes(self.crate("", more=more)), [])

    def test_processes(self):
        spawn = 'fn f() { Command::new("git"); }'
        self.assertEqual(check.check_processes(self.crate(spawn, name="gwz-process")), [])
        self.assertEqual(check.check_processes(self.crate('const S: &str = "fork(";')), [])
        bad = "use std::process::{Command, Stdio};\nfn f() { unsafe { libc::fork() }; posix_spawn(); CreateProcessW(); }"
        self.assertEqual(len(check.check_processes(self.crate(bad))), 4)

    def test_cfg(self):
        good = (
            "#![cfg(unix)]\ncfg_if::cfg_if! { if #[cfg(unix)] { use a; } else if #[cfg(windows)] { use b; } }\n"
            "#[cfg(test)]\n#[allow(dead_code)]\nmod tests {}\n"
        )
        self.assertEqual(check.check_cfg(self.crate(good)), [])
        bad = (
            "#[cfg(unix)]\nuse a;\n#[cfg(test)]\nmod tests;\n"
            "cfg_if::cfg_if! { if #[cfg(windows)] { #[cfg_attr(unix, path = \"x\")] mod y; } }"
        )
        self.assertEqual(len(check.check_cfg(self.crate(bad))), 3)

    def test_same_code(self):
        one = LONG.format("one", "total", 1)
        different = one.replace("{", "{ loop {}", 1)
        self.assertEqual(check.check_duplicates(self.crate(one + different)), [])
        copy = LONG.format("two", "sum", 99)
        self.assertEqual(len(check.check_duplicates(self.crate(one + copy))), 1)
        old = self.tree({"old.rs": copy})
        errors = check.check_duplicates(self.crate(one), [old])
        self.assertIn("old.rs:1 two", errors[0])
        self.assertEqual(check.check_duplicates(self.crate("", more={"x.rs": ""}), [old, old]), [])


if __name__ == "__main__":
    unittest.main()
