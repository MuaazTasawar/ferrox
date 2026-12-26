#!/usr/bin/env python3
"""radare2 analysis backend for ferrox-redteam.

Runs `rabin2` (sections, strings) and `r2` (function/basic-block analysis)
over one binary and writes a metrics JSON object -- matching
`ferrox-redteam`'s `Metrics` struct -- to stdout. Any problem (missing
radare2, a failed sub-tool, unparseable output) is reported on stderr with a
non-zero exit so the Rust harness can surface it.

Requires radare2 (both `rabin2` and `r2`) on PATH.
"""

import json
import os
import shutil
import subprocess
import sys


def die(message):
    sys.stderr.write(message + "\n")
    sys.exit(1)


def run_json(args):
    try:
        completed = subprocess.run(args, capture_output=True, text=True)
    except FileNotFoundError:
        die("required tool not found on PATH: {}".format(args[0]))
    if completed.returncode != 0:
        die("{} failed:\n{}".format(" ".join(args), completed.stderr))
    text = completed.stdout.strip()
    if not text:
        return []
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        die("could not parse JSON from {}: {}".format(args[0], exc))


def section_size(sections, binary):
    # rabin2 -S -j is either {"sections":[...]} or a bare list, by version.
    items = sections.get("sections", sections) if isinstance(sections, dict) else sections
    for section in items or []:
        name = section.get("name", "")
        if name == ".text" or name.lstrip("._") == "text":
            return int(section.get("size", 0))
    return 0


def recovered_strings(strings):
    items = strings.get("strings", strings) if isinstance(strings, dict) else strings
    out = []
    for entry in items or []:
        value = entry.get("string")
        if value:
            out.append(value)
    return out


def main():
    if len(sys.argv) < 2:
        die("usage: analyze.py <binary>")
    binary = sys.argv[1]
    if not os.path.isfile(binary):
        die("no such file: {}".format(binary))
    for tool in ("rabin2", "radare2"):
        if shutil.which(tool) is None:
            die("radare2 is required but `{}` was not found on PATH".format(tool))

    text_size = section_size(run_json(["rabin2", "-S", "-j", binary]), binary)
    strings = recovered_strings(run_json(["rabin2", "-z", "-j", binary]))

    # `aaa` runs full analysis; `aflj` emits one JSON object per function with
    # nbbs (basic blocks) and cc (cyclomatic complexity) where available.
    # `radare2` is the real executable; the `r2` launcher is a .bat on Windows
    # that Python's subprocess cannot exec directly.
    functions = run_json(["radare2", "-2", "-q", "-c", "aaa;aflj", binary])
    if not isinstance(functions, list):
        functions = []

    def nbbs(fn):
        return int(fn.get("nbbs", 0))

    def cc(fn):
        return int(fn.get("cc", 0))

    per_function = [
        {
            "name": fn.get("name", ""),
            "basic_blocks": nbbs(fn),
            "cyclomatic": cc(fn),
        }
        for fn in functions
        if fn.get("name")
    ]

    metrics = {
        "binary": binary,
        "engine": "radare2",
        "text_size": text_size,
        "binary_size": os.path.getsize(binary),
        "num_strings": len(strings),
        "strings": strings,
        "num_functions": len(functions),
        "total_basic_blocks": sum(nbbs(f) for f in functions),
        "total_cyclomatic": sum(cc(f) for f in functions),
        "max_basic_blocks": max((nbbs(f) for f in functions), default=0),
        "functions": per_function,
    }
    json.dump(metrics, sys.stdout)


if __name__ == "__main__":
    main()
