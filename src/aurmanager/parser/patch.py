from __future__ import annotations

import re
from pathlib import Path

from ..model import RuleContext

# `@@ -old_start[,old_count] +new_start[,new_count] @@` -- a count omitted
# from the header means 1 (the unified diff format's own convention).
_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@")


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

    Tracks whether the current line is inside a hunk (starts at an `@@ ...
    @@` header, resets at each file's `--- a/file` header) rather than just
    checking `startswith("+++")` unconditionally -- a naive check misreads a
    genuinely *added* line whose content itself starts with `+` (e.g. an
    added `++counter;`) as the `+++ b/file` header, since the raw diff line
    is `+` (the added-line marker) followed by content starting with `+`,
    producing `+++counter;`. `+++`/`---` only mean "file header" outside a
    hunk; inside one, a leading `+` always means "added line", regardless of
    what character follows. Verified empirically against that exact case,
    plus multi-file patches (each file's own `--- `/`+++ ` pair must reset
    hunk state for the next file's hunk to be tracked correctly).

    The same ambiguity exists for `---`: a *removed* line whose content
    starts with `-- ` (a Lua/SQL/Haskell comment, a `--flag` line in a
    config file...) is the raw diff line `--- ...`, which looks exactly like
    a file header. Treating it as one ends the hunk early and silently drops
    every added line after it in that hunk -- an attacker could hide a
    payload in a patch just by removing a `-- comment` line right before it.
    So each hunk's body is consumed using the line counts from its `@@`
    header (exactly how patch(1)/git apply consume it): while the hunk still
    has old/new lines left, every line is body content classified purely by
    its first character, and only once both counts are exhausted can a
    `--- ` line be a file header. A header whose counts can't be parsed falls
    back to the uncounted behavior (in the hunk until the next `--- `).
    """
    out_lines: list[str] = []
    in_hunk = False
    old_left = new_left = 0
    for line in source.splitlines():
        if in_hunk and (old_left > 0 or new_left > 0):
            if line.startswith("+"):
                new_left -= 1
                out_lines.append(line[1:])
                continue
            if line.startswith("-"):
                old_left -= 1
            elif not line.startswith("\\"):
                # Context line (' ' prefix, or an empty line from a tool or
                # editor that stripped the trailing space of a blank context
                # line). `\ No newline at end of file` counts toward neither.
                old_left -= 1
                new_left -= 1
            out_lines.append("")
            continue
        if line.startswith("--- ") or line == "---":
            in_hunk = False
            out_lines.append("")
        elif line.startswith("@@"):
            in_hunk = True
            header = _HUNK_HEADER_RE.match(line)
            old_left = new_left = 0
            if header:
                try:
                    old_left, new_left = int(header.group(1) or 1), int(header.group(2) or 1)
                except ValueError:  # exceeds Python's int-conversion digit limit
                    pass
            out_lines.append("")
        elif in_hunk and line.startswith("+"):
            out_lines.append(line[1:])
        else:
            out_lines.append("")
    return "\n".join(out_lines)


def parse_patch(path: Path) -> RuleContext:
    source = path.read_text(errors="replace")
    added = extract_added_lines(source)
    return RuleContext(
        file=path,
        source=added,
        ast=[],
        is_patch=True,
    )
