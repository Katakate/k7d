#!/usr/bin/env python3
"""Fail if guest init.sh calls a command that is missing from the initramfs.

Shell builtins and reserved words are provided by the init shell itself.
Every other command must exist on the guest PATH, and a busybox applet
must also be listed by that busybox binary.
"""

from __future__ import annotations

import os
import stat
import subprocess
import sys

# ash builtins that init.sh may call without an applet on PATH.
BUILTINS = {
    ".",
    ":",
    "[",
    "alias",
    "bg",
    "break",
    "cd",
    "command",
    "continue",
    "echo",
    "eval",
    "exec",
    "exit",
    "export",
    "false",
    "fg",
    "getopts",
    "hash",
    "jobs",
    "local",
    "printf",
    "pwd",
    "read",
    "readonly",
    "return",
    "set",
    "shift",
    "test",
    "times",
    "trap",
    "true",
    "type",
    "ulimit",
    "umask",
    "unalias",
    "unset",
    "wait",
}

KEYWORDS = {
    "!",
    "{",
    "}",
    "case",
    "do",
    "done",
    "elif",
    "else",
    "esac",
    "fi",
    "for",
    "function",
    "if",
    "in",
    "select",
    "then",
    "time",
    "until",
    "while",
}

GUEST_PATH = (
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
)


def strip_comment(line: str) -> str:
    out = []
    quote = None
    i = 0
    while i < len(line):
        ch = line[i]
        if quote:
            out.append(ch)
            if ch == quote:
                quote = None
            elif ch == "\\" and quote == '"' and i + 1 < len(line):
                out.append(line[i + 1])
                i += 1
        elif ch in ("'", '"'):
            quote = ch
            out.append(ch)
        elif ch == "#":
            break
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def join_continuations(text: str) -> list[str]:
    lines: list[str] = []
    buf = ""
    for raw in text.splitlines():
        line = strip_comment(raw).rstrip()
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        buf += line
        lines.append(buf)
        buf = ""
    if buf:
        lines.append(buf)
    return lines


def split_statements(line: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    quote = None
    i = 0
    while i < len(line):
        ch = line[i]
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
            elif ch == "\\" and quote == '"' and i + 1 < len(line):
                buf.append(line[i + 1])
                i += 1
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if line.startswith("||", i) or line.startswith("&&", i):
            parts.append("".join(buf))
            buf = []
            i += 2
            continue
        # Do not split on a single `&`: `>&2` is a redirection, not a
        # background job. init.sh does not background anything.
        if ch in (";", "|"):
            parts.append("".join(buf))
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    parts.append("".join(buf))
    return parts


def tokens(statement: str) -> list[str]:
    out: list[str] = []
    buf: list[str] = []
    quote = None
    i = 0
    s = statement.strip()
    while i < len(s):
        ch = s[i]
        if quote:
            if ch == quote:
                quote = None
            elif ch == "\\" and quote == '"' and i + 1 < len(s):
                buf.append(s[i + 1])
                i += 2
                continue
            else:
                buf.append(ch)
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            continue
        if ch.isspace():
            if buf:
                out.append("".join(buf))
                buf = []
            i += 1
            continue
        # Drop redirections and their targets: 2>/dev/null, < file, > file.
        if ch in "<>" or (ch.isdigit() and i + 1 < len(s) and s[i + 1] in "<>"):
            if buf:
                out.append("".join(buf))
                buf = []
            while i < len(s) and (s[i].isdigit() or s[i] in "<>"):
                i += 1
            while i < len(s) and s[i].isspace():
                i += 1
            while i < len(s) and not s[i].isspace() and s[i] not in ";|&":
                i += 1
            continue
        if ch in "{}":
            if buf:
                out.append("".join(buf))
                buf = []
            out.append(ch)
            i += 1
            continue
        buf.append(ch)
        i += 1
    if buf:
        out.append("".join(buf))
    return out


def commands_from_init(path: str) -> list[str]:
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    found: list[str] = []
    seen: set[str] = set()
    for line in join_continuations(text):
        for statement in split_statements(line):
            words = tokens(statement)
            while words and (words[0] in KEYWORDS or words[0] in ("{", "}")):
                words = words[1:]
            if not words:
                continue
            cmd = words[0]
            if cmd in KEYWORDS:
                continue
            extras = [cmd]
            if cmd == "exec" and len(words) > 1:
                extras.append(words[1])
            for item in extras:
                if item not in seen:
                    seen.add(item)
                    found.append(item)
    return found


def guest_lookup(root: str, cmd: str) -> str | None:
    if cmd.startswith("/"):
        host = os.path.join(root, cmd.lstrip("/"))
        return host if os.path.lexists(host) else None
    for directory in GUEST_PATH:
        host = os.path.join(root, directory.lstrip("/"), cmd)
        if os.path.lexists(host):
            return host
    return None


def busybox_applets(busybox: str) -> set[str]:
    out = subprocess.check_output([busybox, "--list"], text=True)
    return {line.strip() for line in out.splitlines() if line.strip()}


def is_executable(path: str) -> bool:
    try:
        mode = os.stat(path).st_mode
    except OSError:
        return False
    return bool(mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))


def check(init_path: str, root: str) -> list[str]:
    busybox = os.path.join(root, "bin", "busybox")
    applets = busybox_applets(busybox) if os.path.isfile(busybox) else set()
    missing: list[str] = []
    for cmd in commands_from_init(init_path):
        if cmd in BUILTINS or cmd in KEYWORDS:
            continue
        host = guest_lookup(root, cmd)
        if host is None or not is_executable(host):
            missing.append(cmd)
            continue
        real = os.path.realpath(host)
        if os.path.basename(real) == "busybox" or os.path.samefile(real, busybox):
            applet = os.path.basename(cmd)
            if applet not in applets:
                missing.append(cmd)
    return missing


def main() -> int:
    if len(sys.argv) != 3:
        print(
            "usage: check-init-commands.py INIT_SH ROOTFS",
            file=sys.stderr,
        )
        return 2
    init_path, root = sys.argv[1], sys.argv[2]
    missing = check(init_path, root)
    if missing:
        print(
            "initramfs is missing commands init.sh calls: " + ", ".join(missing),
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
