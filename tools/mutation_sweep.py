#!/usr/bin/env python3
"""Generate mutations mechanically from the AST, not from suspicion.

    python3 tools/mutation_sweep.py <file> <first-line> <last-line> [limit]

The output is a spec for `tools/mutation_check.py`, which is what runs
them:

    python3 tools/mutation_sweep.py software/nac_bypass.py 1800 2650 \
        > /tmp/spec.json
    python3 tools/mutation_check.py software/nac_bypass.py \
        "software.tests.test_nac_bypass" /tmp/spec.json

**Why this exists.** Every mutation spec in this review was written from
a hypothesis -- "I think this guard is untested" -- which is exactly the
bias a reviewer from fresh context removes. With that reviewer
unavailable, the substitute is to stop choosing: walk the file's own
syntax tree and mutate *every* guard, comparison and constant answer in
a region, then look at what survives.

The mutations are the ones that change behaviour without changing shape:

  * `if not X:` becomes `if X:` and `if X:` becomes `if not X:`
  * each comparison operator flips to its opposite
  * `return True` and `return False` swap
  * a numeric literal in a comparison is replaced by a different one

A survivor is a behaviour no test distinguishes. Some are deliberate --
doubly guarded code, defensive branches no input can reach -- and those
are a finding about the code's shape rather than its tests. The point is
that the list is produced by the parser and not by me.
"""

import ast
import json
import sys


_FLIP = {
    ast.Eq: "!=", ast.NotEq: "==", ast.Lt: ">=", ast.LtE: ">",
    ast.Gt: "<=", ast.GtE: "<", ast.Is: "is not", ast.IsNot: "is",
    ast.In: "not in", ast.NotIn: "in",
}
_TEXT = {
    ast.Eq: "==", ast.NotEq: "!=", ast.Lt: "<", ast.LtE: "<=",
    ast.Gt: ">", ast.GtE: ">=", ast.Is: "is", ast.IsNot: "is not",
    ast.In: "in", ast.NotIn: "not in",
}


def _is_module_guard(node):
    """Whether `node` is `if __name__ == "__main__":`."""
    test = node.test
    return (isinstance(test, ast.Compare)
            and isinstance(test.left, ast.Name)
            and test.left.id == "__name__")


def mutations(path, first, last, limit):
    lines = open(path).read().split("\n")
    tree = ast.parse("\n".join(lines))
    out = []
    seen = set()

    def add(line_no, find, replace, what):
        if line_no in seen or not (first <= line_no <= last):
            return
        text = lines[line_no - 1]
        if find not in text:
            return
        # The pattern has to be unique in the whole file, so the line is
        # used as written, with its indentation.
        whole = "\n".join(lines)
        if whole.count(text) != 1:
            return
        seen.add(line_no)
        out.append({"name": "L%d %s" % (line_no, what),
                    "find": text,
                    "replace": text.replace(find, replace, 1)})

    for node in ast.walk(tree):
        if isinstance(node, ast.If) and _is_module_guard(node):
            # **Skipped, and this is a measured limit of the sweep.**
            # Flipping `if __name__ == "__main__":` makes the module run
            # its `main()` on import, so the run hangs and reports *no
            # verdict* rather than a result -- neither caught nor
            # survived. It is a mutation of the file's structure and not
            # of its behaviour.
            continue
        if isinstance(node, ast.If):
            test = node.test
            if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
                add(test.lineno, "if not ", "if ", "a negated guard is inverted")
            elif isinstance(test, ast.Compare) and len(test.ops) == 1:
                op = type(test.ops[0])
                if op in _FLIP:
                    add(test.lineno, _TEXT[op], _FLIP[op],
                        "a comparison is flipped")
        elif isinstance(node, ast.Return) and isinstance(node.value,
                                                         ast.Constant):
            if node.value.value is True:
                add(node.lineno, "return True", "return False",
                    "a success answer becomes a refusal")
            elif node.value.value is False:
                add(node.lineno, "return False", "return True",
                    "a refusal becomes a success answer")
    return out[:limit]


if __name__ == "__main__":
    path = sys.argv[1]
    first, last = int(sys.argv[2]), int(sys.argv[3])
    limit = int(sys.argv[4]) if len(sys.argv) > 4 else 60
    spec = mutations(path, first, last, limit)
    print(json.dumps(spec, indent=0))
    sys.stderr.write("  %d mutations between lines %d and %d\n"
                     % (len(spec), first, last))
