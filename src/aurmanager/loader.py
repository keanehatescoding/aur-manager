from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from .parser.bash_ast import split_array_elements, strip_array_literals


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

    install_scripts = sorted(directory.glob("*.install"))
    seen = {p.resolve() for p in install_scripts}
    for declared in _declared_install_files(pkgbuild, directory):
        if declared.resolve() not in seen:
            seen.add(declared.resolve())
            install_scripts.append(declared)
    patches = sorted(list(directory.glob("*.patch")) + list(directory.glob("*.diff")))
    return PackageFiles(pkgbuild=pkgbuild, install_scripts=install_scripts, patches=patches)


# `install=<file>` at the top level or inside a split package's package_*()
# function. Value may be quoted; anything after it on the line (`;`, a
# comment) is irrelevant.
_INSTALL_ASSIGN_RE = re.compile(r"""^[ \t]*install=(["']?)([^"'\s;#]+)\1""", re.MULTILINE)
# Simple literal scalar assignments (`_name=hooks`, `pkgbase="foo"`) used to
# expand variable references in an install= value.
_SCALAR_ASSIGN_RE = re.compile(r"""^[ \t]*([A-Za-z_]\w*)=(["']?)([^"'$`\s();]*)\2[ \t]*(?:#.*)?$""", re.MULTILINE)
_VAR_REF_RE = re.compile(r"\$\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)")


def _expand_vars(value: str, env: dict[str, str]) -> str | None:
    """Expand $name/${name} in `value` from `env`; None if any reference (or
    any other `$` construct) can't be resolved."""
    unresolved = False

    def repl(m: re.Match[str]) -> str:
        nonlocal unresolved
        name = m.group(1) or m.group(2)
        if name not in env:
            unresolved = True
            return ""
        return env[name]

    expanded = _VAR_REF_RE.sub(repl, value)
    if unresolved or "$" in expanded:
        return None
    return expanded


def _declared_install_files(pkgbuild: Path, directory: Path) -> list[Path]:
    """The install scriptlet(s) a PKGBUILD's `install=` actually names.

    makepkg accepts *any* filename for install= (it only checks the file
    exists next to the PKGBUILD), and pacman runs that scriptlet as root on
    the user's machine -- so relying on the conventional `*.install` glob
    alone let a package name its scriptlet e.g. `hooks` or `foo.sh` and have
    it skipped by every rule. Variable references are expanded against the
    PKGBUILD's simple literal scalar assignments, and $pkgname against each
    pkgname=() entry (inside package_<name>(), makepkg sets pkgname to that
    split package). A value that still contains an unresolved reference, or
    doesn't name a regular file inside the package directory, is ignored.
    """
    try:
        source = pkgbuild.read_text(errors="replace")
    except OSError:
        return []

    values = [m.group(2) for m in _INSTALL_ASSIGN_RE.finditer(source)]
    if not values:
        return []

    scalars, pkgnames = _pkgbuild_variables(source)
    root = directory.resolve()
    found: list[Path] = []
    for value in values:
        for pkgname in pkgnames or [None]:
            env = dict(scalars)
            if pkgname is not None:
                env["pkgname"] = pkgname
            name = _expand_vars(value, env)
            if not name:
                continue
            candidate = directory / name
            if candidate.name != "PKGBUILD" and _is_file_inside(candidate, root):
                found.append(candidate)
    return found


def _pkgbuild_variables(source: str) -> tuple[dict[str, str], list[str]]:
    """Simple literal scalar assignments, plus every pkgname (array or scalar)."""
    scalars: dict[str, str] = {}
    for m in _SCALAR_ASSIGN_RE.finditer(source):
        scalars.setdefault(m.group(1), m.group(3))

    pkgnames: list[str] = []
    try:
        _, raw_arrays, _ = strip_array_literals(source)
        if "pkgname" in raw_arrays:
            pkgnames = split_array_elements(raw_arrays["pkgname"])
    except Exception:
        pass
    if not pkgnames and "pkgname" in scalars:
        pkgnames = [scalars["pkgname"]]
    if "pkgbase" not in scalars and pkgnames:
        scalars["pkgbase"] = pkgnames[0]
    return scalars, pkgnames


def _is_file_inside(candidate: Path, root: Path) -> bool:
    try:
        return candidate.resolve().is_relative_to(root) and candidate.is_file()
    except OSError:
        return False
