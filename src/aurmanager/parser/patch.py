from __future__ import annotations

import re
from pathlib import Path

from ..model import RuleContext

_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@")


def _parse_hunk_counts(line: str) -> tuple[int, int] | None:
    """Return (old_count, new_count) from a unified-diff `@@` hunk header, or
    None if the header doesn't carry standard counts."""
    m = _HUNK_HEADER_RE.match(line)
    if not m:
        return None
    try:
        old_count = int(m.group(1)) if m.group(1) is not None else 1
        new_count = int(m.group(2)) if m.group(2) is not None else 1
    except ValueError:
        return None
    return old_count, new_count


def _is_next_file_header(lines: list[str], idx: int) -> bool:
    """True if `lines[idx]` starts a new file section in a multi-file patch
    (`diff --git ...` or a `--- `/`+++ ` header pair followed by `@@`)."""
    line = lines[idx]
    if line.startswith("diff --git "):
        return True
    if not (line.startswith("--- ") or line == "---"):
        return False
    return (
        idx + 2 < len(lines)
        and lines[idx + 1].startswith("+++ ")
        and lines[idx + 2].startswith("@@")
    )


def _step_counted_hunk(line: str, old_rem: int, new_rem: int) -> tuple[str | None, int, int]:
    """Consume one body line of a counted unified-diff hunk. Returns
    (extracted_line, old_rem, new_rem), or (None, old_rem, new_rem) if `line`
    is not a valid hunk-body line."""
    if line.startswith("+"):
        return line[1:], old_rem, new_rem - 1
    if line.startswith("-"):
        return "", old_rem - 1, new_rem
    if line.startswith((" ", "\t")):
        return "", old_rem - 1, new_rem - 1
    if line == "":
        # Blank line: treat as context, don't decrement below zero
        old_dec = 1 if old_rem > 0 else 0
        new_dec = 1 if new_rem > 0 else 0
        return "", old_rem - old_dec, new_rem - new_dec
    if line.startswith("\\"):
        return "", old_rem, new_rem
    return None, old_rem, new_rem


def _split_patch_lines(source: str) -> list[str]:
    """Split a patch into physical lines.

    Uses LF only so Unicode line separators inside patch content (for example
    form feed or U+2028) do not create phantom lines that break hunk tracking.
    """
    if not source:
        return []
    return [line.removesuffix("\r") for line in source.removesuffix("\n").split("\n")]


def extract_added_lines(source: str) -> str:
    """Extract only the content a unified diff (plain `diff -u` or git-style
    `diff --git`) *adds*, replacing every other line (context, removed,
    `---`/`+++` file headers, `@@` hunk headers, `diff --git`/`index`
    preamble) with an empty line.

    Preserves line numbers 1:1 with the original .patch file -- each output
    line corresponds to the same line number in the source text, so
    line_and_snippet()/find_line_matches() report the line a reviewer would
    actually see when opening the patch. Verified against real `diff -u` and
    `git diff` output (both share the same core `+`/`-`/` ` line-prefix
    convention; git adds a `diff --git`/`index` preamble before it).

    Deliberately conservative: only lines that are genuinely new content
    ('+' prefix, excluding the '+++ b/file' header line, which also starts
    with '+') are kept. A construct split across a removed and an added line,
    or hidden only in context, is out of scope -- similar in spirit to why
    patches don't get full bash-AST treatment: they modify arbitrary file
    types, not just bash, so this is a best-effort textual view, not a real
    parse.

    Tracks hunk state using the `@@ -old,count +new,count @@` line counts
    (with multi-file header boundary checks as a fallback for hand-edited or
    uncounted hunks) rather than resetting `in_hunk` on any `--- `/`---` line:
    a genuinely *removed* line whose content starts with `--` (e.g. a SQL/Lua/
    Haskell `-- comment` or YAML `---`) produces a raw diff line starting with
    `--- `, which must not abort hunk tracking and blind detection for the
    rest of that hunk. Inside a hunk, a leading `+` always means "added line",
    regardless of what character follows (e.g. `++counter;` -> `+++counter;`).
    """
    lines = _split_patch_lines(source)
    out_lines: list[str] = []
    in_hunk = False
    counts: tuple[int, int] | None = None

    for i, line in enumerate(lines):
        is_file_header = _is_next_file_header(lines, i)
        if counts is not None and (counts[0] > 0 or counts[1] > 0):
            is_file_header = False
        if in_hunk and counts is None:
            is_file_header = False
        if in_hunk and not is_file_header and not line.startswith("@@"):
            if counts is None:
                out_lines.append(line[1:] if line.startswith("+") else "")
                continue
            extracted, old_rem, new_rem = _step_counted_hunk(line, *counts)
            if extracted is not None:
                out_lines.append(extracted)
                if old_rem > 0 or new_rem > 0:
                    counts = (old_rem, new_rem)
                else:
                    # Counts exhausted: keep scanning for surplus `+` lines until a
                    # real boundary, so undercounted hunks cannot hide added payloads.
                    counts = None
                continue

        if line.startswith("@@"):
            counts = _parse_hunk_counts(line)
            if counts == (0, 0):
                # Zero-count hunk: no counted body lines, but keep scanning for
                # surplus `+` lines until a real boundary (craftable via --recount).
                counts = None
            in_hunk = True
        else:
            in_hunk = False
            counts = None
        out_lines.append("")

    # Keep one output line per patch line for consumers that call splitlines().
    return "\n".join(" ".join(line.splitlines()) for line in out_lines)


def parse_patch(path: Path) -> RuleContext:
    with path.open(errors="replace", newline="") as patch_file:
        source = patch_file.read()
    added = extract_added_lines(source)
    return RuleContext(
        file=path,
        source=added,
        ast=[],
        is_patch=True,
    )
