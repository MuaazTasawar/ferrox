# Ghidra headless analysis backend for ferrox-redteam.
#
# Run as a -postScript under analyzeHeadless, which ferrox-redteam does when
# --engine ghidra is selected and GHIDRA_HEADLESS points at analyzeHeadless:
#
#   analyzeHeadless <proj_dir> ferrox_redteam -import <binary> \
#       -scriptPath <this dir> -postScript ghidra_analyze.py <out.json> \
#       -deleteProject
#
# It writes a metrics JSON object -- matching ferrox-redteam's Metrics struct --
# to the file named by the first script argument (Ghidra's own logging floods
# stdout, so a file is used instead of stdout).
#
# This is Jython 2.7 (Ghidra's embedded interpreter), not Python 3. It is not
# run on the Ferrox dev machine (no Ghidra there); it uses only documented
# FlatProgramAPI / BasicBlockModel calls.
# @category Ferrox
import json

from ghidra.program.model.block import BasicBlockModel
from ghidra.util.task import ConsoleTaskMonitor


def collect_strings(program):
    strings = []
    listing = program.getListing()
    data_iter = listing.getDefinedData(True)
    while data_iter.hasNext():
        data = data_iter.next()
        try:
            if data.hasStringValue():
                value = data.getValue()
                if value is not None:
                    strings.append(unicode(value))  # noqa: F821 (Jython builtin)
        except Exception:
            # Some data types raise when coerced; skip them rather than abort.
            pass
    return strings


def text_size(program):
    for block in program.getMemory().getBlocks():
        name = block.getName()
        if name == ".text" or name.lstrip("._") == "text":
            return int(block.getSize())
    return 0


def analyze(program, monitor):
    block_model = BasicBlockModel(program)
    function_manager = program.getFunctionManager()

    num_functions = 0
    total_blocks = 0
    total_cyclomatic = 0
    max_blocks = 0
    per_function = []

    functions = function_manager.getFunctions(True)
    while functions.hasNext():
        function = functions.next()
        if function.isExternal() or function.isThunk():
            continue
        num_functions += 1

        blocks = block_model.getCodeBlocksContaining(function.getBody(), monitor)
        nodes = 0
        edges = 0
        while blocks.hasNext():
            block = blocks.next()
            nodes += 1
            dests = block.getDestinations(monitor)
            while dests.hasNext():
                dests.next()
                edges += 1
        total_blocks += nodes
        if nodes > max_blocks:
            max_blocks = nodes
        # Cyclomatic complexity M = E - N + 2 for a connected function CFG.
        cyclomatic = max(edges - nodes + 2, 1) if nodes > 0 else 0
        total_cyclomatic += cyclomatic
        per_function.append({
            "name": function.getName(),
            "basic_blocks": nodes,
            "cyclomatic": cyclomatic,
        })

    program_path = program.getExecutablePath()
    return {
        "binary": program_path if program_path else program.getName(),
        "engine": "ghidra",
        "text_size": text_size(program),
        "binary_size": 0,  # headless import does not expose the on-disk size
        "num_strings": 0,  # filled below
        "strings": [],
        "num_functions": num_functions,
        "total_basic_blocks": total_blocks,
        "total_cyclomatic": total_cyclomatic,
        "max_basic_blocks": max_blocks,
        "functions": per_function,
    }


def main():
    args = getScriptArgs()  # noqa: F821 (Ghidra global)
    if not args:
        raise RuntimeError("ghidra_analyze.py requires an output path argument")
    out_path = args[0]

    program = currentProgram  # noqa: F821 (Ghidra global)
    monitor = ConsoleTaskMonitor()

    metrics = analyze(program, monitor)
    strings = collect_strings(program)
    metrics["strings"] = strings
    metrics["num_strings"] = len(strings)

    with open(out_path, "w") as handle:
        json.dump(metrics, handle)


main()
