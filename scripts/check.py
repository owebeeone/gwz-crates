#!/usr/bin/env python3
"""The repository's source checks. Run: python3 scripts/check.py [PATH_TO_COMPARE ...]

Needs Python 3.11+ and nothing else. It reads source text and manifests, so
code for every platform is checked on every platform. Extra paths are searched
for copies of functions in these crates (for example ../gwz-core).
"""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# crate -> (production line limit, allowed gwz crates, allowed outside crates)
CRATES: dict[str, tuple[int, set[str], set[str]]] = {
    "gwz-git-url": (400, set(), set()),
    "gwz-connect": (500, {"gwz-git-url"}, set()),
    "gwz-connect-testkit": (700, {"gwz-connect", "gwz-git-url"}, set()),
    "gwz-process": (1000, {"gwz-connect"}, {"cfg-if", "libc", "rustix", "windows-sys"}),
    "gwz-credentials": (1500, {"gwz-connect", "gwz-process"}, {"aws-lc-rs", "base64ct", "cfg-if", "pageant", "russh", "tokio", "url"}),
    "gwz-ssh": (2500, {"gwz-connect", "gwz-connect-testkit", "gwz-credentials", "gwz-git-url", "gwz-pool", "gwz-process"}, {"aws-lc-rs", "base64ct", "cfg-if", "russh", "tokio"}),
    "gwz-pool": (1000, {"gwz-connect"}, set()),
    "gwz-proxy": (300, {"gwz-connect", "gwz-git-url", "gwz-winauth"}, {"cfg-if"}),
    "gwz-http": (3000, {"gwz-connect", "gwz-connect-testkit", "gwz-credentials", "gwz-git-url", "gwz-pool", "gwz-process", "gwz-proxy", "gwz-winauth"}, {"aws-lc-rs", "bytes", "cfg-if", "hyper", "hyper-util", "rcgen", "rustls", "rustls-platform-verifier", "socket2", "tokio", "tokio-rustls"}),
    "gwz-winauth": (300, set(), {"cfg-if", "windows-sys"}),
    "gwz-wire": (1000, {"gwz-connect", "gwz-connect-testkit", "gwz-git-url"}, {"cfg-if"}),
}
FORBIDDEN = "gwz-core"
PROCESS_OWNER = "gwz-process"
MIN_FUNCTION_LINES = 8

# Comments and literals, in one pass so that neither can hide inside the other.
LEXEMES = re.compile(
    r"""(?P<line>//[^\n]*)
    |(?P<block>/\*)
    |(?P<raw>\b[bc]?r(?P<hashes>\#*)".*?"(?P=hashes))
    |(?P<string>(?:\b[bc])?"(?:\\.|[^"\\])*")
    |(?P<char>(?:\bb)?'(?:\\(?:u\{[0-9a-fA-F_]*\}|x[0-9a-fA-F]{2}|.)|[^\\'\n])')
    """,
    re.S | re.X,
)
ATTRIBUTE = re.compile(r"#\s*(?P<inner>!?)\s*\[\s*(?P<name>cfg|cfg_attr)\b")
TEST_CFG = re.compile(r"#\s*!?\s*\[\s*cfg\s*\(\s*(?:all\s*\(\s*)?test\b")
STATIC = re.compile(r"(?<!')\bstatic\s+(?:ref\s+)?(?P<mut>mut\s+)?\w+\s*:(?P<type>[^=;]*(?:;[^=;\]]*\][^=;]*)*)")
# Every word a static's type may use. Any other name may hold state behind it.
PLAIN = set("bool char str u8 u16 u32 u64 u128 usize i8 i16 i32 i64 i128 isize f32 f64 Option fn for unsafe extern".split())
NOT_PRODUCTION = {"tests", "benches", "examples", "target"}
SPAWN = re.compile(r"\bCommand\s*::\s*new\b|\bprocess\s*::\s*(?:Command\b|\{[^}]*\bCommand\b)|\bCreateProcess\w*|\bposix_spawnp?\b|(?<![.\w])(?<!fn )v?fork\s*\(")
TOKEN = re.compile(r"'\w+|\w+|::|->|=>|\S")
KEYWORDS = set("as async await break const continue crate dyn else enum extern fn for if impl in let loop match mod move mut pub ref return self Self static struct super trait type unsafe use where while".split())


def mask(source: str) -> str:
    """Blank comments and empty literals, keeping every line where it was."""
    out, at = [], 0
    while found := LEXEMES.search(source, at):
        out.append(source[at : found.start()])
        end = found.end()
        if found["block"]:
            depth = 1
            for edge in re.finditer(r"/\*|\*/", source[end:]):
                depth += 1 if edge[0] == "/*" else -1
                if not depth:
                    end += edge.end()
                    break
            else:
                end = len(source)
        text = source[found.start() : end]
        if found["line"] or found["block"]:
            out.append(re.sub(r"[^\n]", " ", text))
        else:  # a literal still counts as code on each line it covers
            out.append('"' + re.sub(r"[^\n]+", "_", text[1:-1]) + '"')
        at = end
    out.append(source[at:])
    return "".join(out)


def closing(code: str, opening: int) -> int:
    """The index after the bracket that closes the one at `opening`."""
    pair = {"{": "}", "[": "]"}[code[opening]]
    depth = 0
    for at in range(opening, len(code)):
        if code[at] == code[opening]:
            depth += 1
        elif code[at] == pair:
            depth -= 1
            if not depth:
                return at + 1
    return len(code)


def body_start(code: str, at: int) -> int | None:
    """The `{` that opens the item starting at `at`, or None if `;` ends it first."""
    depth = 0
    for found in re.compile(r"[(\[\])\{;]").finditer(code, at):
        if found[0] in "([":
            depth += 1
        elif found[0] in ")]":
            depth -= 1
        elif not depth:
            return found.start() if found[0] == "{" else None
    return None


def production(path: Path) -> tuple[str, list[Path]]:
    """Masked source without test regions, and the module files those regions declare."""
    code = mask(path.read_text(encoding="utf-8"))
    test_files: list[Path] = []
    base = path.parent if path.stem in ("lib", "main", "mod") else path.parent / path.stem
    while found := TEST_CFG.search(code):
        after = closing(code, code.index("[", found.start()))
        opening = body_start(code, after)
        end = closing(code, opening) if opening is not None else code.find(";", after) + 1 or len(code)
        region = code[found.start() : end]
        for name in re.findall(r"\bmod\s+(\w+)\s*;", region):
            test_files += [base / f"{name}.rs", base / name]
        code = code[: found.start()] + "\n" * region.count("\n") + code[end:]
    return code, test_files


def outside_production(path: Path, directory: Path) -> bool:
    """Whether `path` is below a tests or build folder that sits directly in a crate."""
    parts = path.relative_to(directory).parts[:-1]
    return any(
        part in NOT_PRODUCTION and directory.joinpath(*parts[:i], "Cargo.toml").is_file() for i, part in enumerate(parts)
    )


def sources(directory: Path) -> dict[Path, str]:
    """Production code of every Rust file below `directory`."""
    files = [directory] if directory.is_file() else sorted(directory.rglob("*.rs"))
    read = {p: production(p) for p in files if not outside_production(p, directory)}
    tests = {t for _, found in read.values() for t in found}
    return {p: code for p, (code, _) in read.items() if p not in tests and not tests & set(p.parents)}


def crates(root: Path) -> dict[str, Path]:
    return {p.parent.name: p.parent for p in sorted(root.glob("crates/*/Cargo.toml"))}


def every_file(root: Path):
    """Every Rust file in every crate, tests included, masked."""
    for directory in crates(root).values():
        for path in sorted(directory.rglob("*.rs")):
            if path.relative_to(directory).parts[0] != "target":
                yield path, mask(path.read_text(encoding="utf-8"))


def at_line(root: Path, path: Path, code: str, index: int) -> str:
    return f"{path.relative_to(root).as_posix()}:{code.count(chr(10), 0, index) + 1}"


def check_capabilities(root: Path = ROOT, notes: list[str] | None = None) -> list[str]:
    errors, names = [], set()
    present = crates(root)
    rows = tomllib.loads((root / "capabilities.toml").read_text(encoding="utf-8")).get("capability", [])
    for row in rows:
        name, owner, entry, users = (row.get(k) for k in ("name", "owner", "entry", "users"))
        if not (name and owner and entry and users):
            errors.append(f"capability {name!r}: needs name, owner, entry and users")
            continue
        if name in names:
            errors.append(f"capability {name!r}: has more than one row, so more than one owner")
        names.add(name)
        item = re.compile(rf"\bpub\s+(?:const\s+|async\s+)?(?:fn|struct|enum|trait|type)\s+{re.escape(entry)}\b")
        code = sources(present[owner] / "src").values() if owner in present else []
        if not any(item.search(c) for c in code):
            errors.append(f"capability {name!r}: no public `{entry}` in {owner}")
        for user in users:
            if user.startswith("planned:") and notes is not None:
                notes.append(f"outstanding: {name} ({owner}::{entry}) has a user {user}")
    for crate in present.keys() - {row.get("owner") for row in rows}:
        errors.append(f"{crate}: no row in capabilities.toml")
    return errors


def dependency_names(manifest: dict) -> set[str]:
    tables = [manifest, *manifest.get("target", {}).values()]
    return {
        (spec.get("package", name) if isinstance(spec, dict) else name)
        for table in tables
        for kind in ("dependencies", "dev-dependencies", "build-dependencies")
        for name, spec in table.get(kind, {}).items()
    }


def check_dependencies(root: Path = ROOT, table: dict = CRATES) -> list[str]:
    errors = []
    for crate, directory in crates(root).items():
        if crate not in table:
            errors.append(f"{crate}: not in the CRATES table")
            continue
        _, gwz, outside = table[crate]
        manifest = tomllib.loads((directory / "Cargo.toml").read_text(encoding="utf-8"))
        for name in sorted(dependency_names(manifest)):
            if name == FORBIDDEN:
                errors.append(f"{crate}: must never depend on {FORBIDDEN}")
            elif name not in (gwz if name.startswith("gwz-") else outside):
                errors.append(f"{crate}: dependency {name} is not allowed")

    def cycle(crate: str, path: tuple[str, ...]) -> bool:
        if crate in path:
            errors.append("allowed dependencies form a cycle: " + " -> ".join((*path, crate)))
            return True
        return any(cycle(n, (*path, crate)) for n in sorted(table.get(crate, (0, set()))[1]))

    any(cycle(crate, ()) for crate in table)
    return errors


def check_size(root: Path = ROOT, table: dict = CRATES) -> list[str]:
    errors = []
    for crate, directory in crates(root).items():
        files = sources(directory / "src")
        if (directory / "build.rs").is_file():
            files |= sources(directory / "build.rs")
        count = sum(1 for code in files.values() for line in code.splitlines() if line.strip())
        if crate not in table:
            errors.append(f"{crate}: no size limit in the CRATES table")
        elif count > table[crate][0]:
            errors.append(f"{crate}: {count} production lines, limit {table[crate][0]}")
    return errors


def plain_type(declared: str) -> bool:
    """Whether a static's type is built only of types that cannot change."""
    declared = re.sub(r""";[^\[\]]*(?=\])|"[^"]*"|'\w+""", "", declared)  # array lengths, ABI, lifetimes
    return "*" not in declared and set(re.findall(r"\w+", declared)) <= PLAIN


def check_globals(root: Path = ROOT) -> list[str]:
    errors = []
    for path, code in every_file(root):
        for found in re.finditer(r"\b(thread_local|lazy_static)\s*!", code):
            errors.append(f"{at_line(root, path, code, found.start())}: {found[1]}! is a global")
        for found in STATIC.finditer(code):
            if found["mut"] or not plain_type(found["type"]):
                errors.append(f"{at_line(root, path, code, found.start())}: static may hold mutable state")
    return errors


def check_processes(root: Path = ROOT) -> list[str]:
    errors = []
    for crate, directory in crates(root).items():
        if crate == PROCESS_OWNER:
            continue
        for path, code in sources(directory).items():
            for found in SPAWN.finditer(code):
                errors.append(f"{at_line(root, path, code, found.start())}: only {PROCESS_OWNER} starts processes")
    return errors


def check_cfg(root: Path = ROOT) -> list[str]:
    """`cfg` only as a `cfg_if!` condition, an inner attribute, or on a braced module."""
    errors = []
    braced_module = re.compile(r"\s*(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+\w+\s*\{")
    for path, code in every_file(root):
        for found in ATTRIBUTE.finditer(code):
            if found["inner"] or re.search(r"\bif\s*$", code[max(0, found.start() - 40) : found.start()]):
                continue
            end = closing(code, code.index("[", found.start()))
            while more := re.compile(r"\s*#\s*\[").match(code, end):
                end = closing(code, more.end() - 1)
            if not braced_module.match(code, end):
                errors.append(f"{at_line(root, path, code, found.start())}: {found['name']} needs cfg_if! or a braced module")
    return errors


def functions(path: Path, code: str):
    """(shape, place) of each function long enough to compare."""
    for found in re.finditer(r"\bfn\s+(\w+)", code):
        opening = body_start(code, found.end())
        if opening is None:
            continue
        text = code[found.start() : closing(code, opening)]
        if sum(1 for line in text.splitlines() if line.strip()) < MIN_FUNCTION_LINES:
            continue
        shape = tuple(
            "L" if t[0].isdigit() or t[0] == '"' else "I" if re.match(r"'?\w", t) and t not in KEYWORDS else t
            for t in TOKEN.findall(re.sub(r'"[^"]*"', '"', text[found.end() - found.start() :]))
        )
        yield shape, f"{path.as_posix()}:{code.count(chr(10), 0, found.start()) + 1} {found[1]}"


def check_duplicates(root: Path = ROOT, extra: list[Path] | None = None) -> list[str]:
    ours, places = set(), {}
    own = [(directory, True) for directory in crates(root).values()]
    seen: set[Path] = set()
    for directory, is_ours in own + [(Path(p), False) for p in extra or []]:
        if not directory.exists():
            return [f"no such path to compare: {directory}"]
        for path, code in sources(directory).items():
            if path.resolve() in seen:
                continue
            seen.add(path.resolve())
            shown = path.relative_to(root) if is_ours else path
            for shape, place in functions(shown, code):
                places.setdefault(shape, []).append(place)
                if is_ours:
                    ours.add(shape)
    return ["same code: " + " | ".join(found) for shape, found in places.items() if len(found) > 1 and shape in ours]


def main(arguments: list[str]) -> int:
    notes: list[str] = []
    checks = {
        "capabilities": lambda: check_capabilities(notes=notes),
        "dependencies": check_dependencies,
        "size": check_size,
        "globals": check_globals,
        "processes": check_processes,
        "cfg": check_cfg,
        "same code": lambda: check_duplicates(extra=[Path(a) for a in arguments]),
    }
    failed = 0
    for name, check in checks.items():
        errors = check()
        failed += bool(errors)
        print(f"{name}: {'FAILED' if errors else 'ok'}")
        for error in errors:
            print(f"  {error}")
    for note in notes:
        print(note)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
