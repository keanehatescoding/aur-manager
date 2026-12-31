from __future__ import annotations

import itertools
import re
from dataclasses import dataclass, field
from pathlib import Path

from .parser.bash_ast import strip_array_literals


class LoaderError(Exception):
    pass


@dataclass
class PackageFiles:
    pkgbuild: Path
    install_scripts: list[Path] = field(default_factory=list)
    patches: list[Path] = field(default_factory=list)


def resolve(path: Path) -> PackageFiles:
    path = Path(path)
    if path.is_dir():
        pkgbuild = path / "PKGBUILD"
        if not pkgbuild.is_file():
            raise LoaderError(f"no PKGBUILD found in {path}")
        directory = path
    elif path.is_file():
        if path.name != "PKGBUILD":
            raise LoaderError(f"expected a PKGBUILD file or a directory containing one, got {path}")
        pkgbuild = path
        directory = path.parent
    else:
        raise LoaderError(f"path does not exist: {path}")

    # is_file() drops symlink loops and dangling links, which can't be read.
    install_scripts = sorted(p for p in directory.glob("*.install") if _is_file(p))
    seen = {p.resolve() for p in install_scripts}
    for declared in _declared_install_files(pkgbuild, directory):
        if declared.resolve() not in seen:
            seen.add(declared.resolve())
            install_scripts.append(declared)
    patches = sorted(list(directory.glob("*.patch")) + list(directory.glob("*.diff")))
    return PackageFiles(pkgbuild=pkgbuild, install_scripts=install_scripts, patches=patches)


# Where an `install=` or scalar assignment can start: the beginning of a line,
# or after whitespace or a shell separator (`package_foo() { install=x; }`).
_INSTALL_START_RE = re.compile(r"(?<![^\s;&|({])install=")
_SCALAR_START_RE = re.compile(r"(?<![^\s;&|({])([A-Za-z_]\w*)=(?!\()")
_VAR_REF_RE = re.compile(r"\$\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)")
_WORD_END = " \t\r\n;&|()<>"
# Bounds the work when many variables each have many possible values.
_MAX_EXPANSIONS = 256

# A shell word as (text, expandable) segments; single-quoted and
# backslash-escaped text is not expandable.
_Word = tuple


def _read_word(source: str, i: int) -> tuple[_Word, int]:
    """Read one shell word starting at `i`, returning it and the end offset.
    A `#` inside a word is literal."""
    segments: list[tuple[str, bool]] = []
    n = len(source)
    while i < n and source[i] not in _WORD_END:
        c = source[i]
        if c == "'":
            end = source.find("'", i + 1)
            end = n if end == -1 else end
            segments.append((source[i + 1 : end], False))
            i = end + 1
        elif c == '"':
            i += 1
            while i < n and source[i] != '"':
                if source[i] == "\\" and i + 1 < n and source[i + 1] in '$`"\\\n':
                    if source[i + 1] != "\n":
                        segments.append((source[i + 1], False))
                    i += 2
                else:
                    segments.append((source[i], True))
                    i += 1
            i += 1
        elif c == "\\":
            if i + 1 < n and source[i + 1] != "\n":
                segments.append((source[i + 1], False))
            i += 2
        else:
            segments.append((c, True))
            i += 1
    # Merge neighbours so a `$name` spread over one-character segments is whole.
    merged = tuple(
        ("".join(text for text, _ in group), expandable)
        for expandable, group in itertools.groupby(segments, key=lambda s: s[1])
    )
    return merged, i


def _in_comment(source: str, pos: int) -> bool:
    """Whether `pos` follows an unquoted word-initial `#` on its own line."""
    quote = ""
    prev = " "
    for c in source[source.rfind("\n", 0, pos) + 1 : pos]:
        if quote:
            if c == quote:
                quote = ""
        elif c in "\"'" and prev != "\\":
            quote = c
        elif c == "#" and prev in " \t;&|(":
            return True
        prev = c
    return False


def _expand(word: _Word, env: dict[str, list[str]]) -> list[str]:
    """Every value `word` could take given each variable's possible values;
    empty if any reference (or other `$`/backtick construct) can't be resolved."""
    names: dict[str, None] = {}
    for text, expandable in word:
        if not expandable:
            continue
        if any(c in _VAR_REF_RE.sub("", text) for c in "$`"):
            return []
        for m in _VAR_REF_RE.finditer(text):
            names[m.group(1) or m.group(2)] = None
    if any(name not in env for name in names):
        return []

    results: dict[str, None] = {}
    combos = itertools.product(*(env[name] for name in names))
    for combo in itertools.islice(combos, _MAX_EXPANSIONS):
        bound = dict(zip(names, combo))
        results[
            "".join(
                _VAR_REF_RE.sub(lambda m: bound[m.group(1) or m.group(2)], text) if expandable else text
                for text, expandable in word
            )
        ] = None
    return list(results)


def _declared_install_files(pkgbuild: Path, directory: Path) -> list[Path]:
    """The install scriptlet(s) a PKGBUILD's `install=` actually names.

    makepkg accepts *any* filename for install=, and pacman runs that scriptlet
    as root, so relying on the `*.install` glob alone let a package hide one.
    This deliberately over-approximates: a variable assigned in several places
    (e.g. different package_*() functions) is tried with every value. Values
    that can't be resolved, or don't name a regular file inside the package
    directory, are ignored.
    """
    try:
        source = pkgbuild.read_text(errors="replace")
    except OSError:
        return []

    words: dict[_Word, None] = {}
    for m in _INSTALL_START_RE.finditer(source):
        if not _in_comment(source, m.start()):
            words[_read_word(source, m.end())[0]] = None
    if not words:
        return []

    env = _pkgbuild_variables(source)
    names: dict[str, None] = {}
    for word in words:
        names.update(dict.fromkeys(_expand(word, env)))

    root = directory.resolve()
    found: list[Path] = []
    for name in names:
        if not name:
            continue
        candidate = directory / name
        if candidate.name != "PKGBUILD" and _is_file_inside(candidate, root):
            found.append(candidate)
    return found


def _pkgbuild_variables(source: str) -> dict[str, list[str]]:
    """Every literal value of each scalar, with pkgname covering all packages."""
    values: dict[str, dict[str, None]] = {}
    for m in _SCALAR_START_RE.finditer(source):
        if _in_comment(source, m.start()):
            continue
        word = _read_word(source, m.end())[0]
        if not any(expandable and ("$" in text or "`" in text) for text, expandable in word):
            values.setdefault(m.group(1), {})["".join(text for text, _ in word)] = None
    env = {name: list(found) for name, found in values.items()}

    pkgnames: dict[str, None] = {}
    try:
        inner = strip_array_literals(source)[1].get("pkgname", "")
    except ValueError:
        inner = ""
    elements: list[_Word] = []
    i = 0
    while i < len(inner):
        if inner[i] == "#":
            end = inner.find("\n", i)
            i = len(inner) if end == -1 else end
        elif inner[i] in _WORD_END:
            i += 1
        else:
            word, i = _read_word(inner, i)
            elements.append(word)
    if elements and "pkgbase" not in env:
        env["pkgbase"] = _expand(elements[0], env)
    for word in elements:
        pkgnames.update(dict.fromkeys(_expand(word, env)))

    if pkgnames:
        env["pkgname"] = list(pkgnames)
    env.setdefault("pkgbase", env.get("pkgname", [])[:1])
    return env


def _is_file(candidate: Path) -> bool:
    try:
        return candidate.is_file()
    except (OSError, RuntimeError):
        return False


def _is_file_inside(candidate: Path, root: Path) -> bool:
    try:
        return candidate.resolve().is_relative_to(root) and candidate.is_file()
    except (OSError, RuntimeError):  # RuntimeError: symlink loop before 3.13
        return False
