"""Split a shell line into commands without running anything.

A word is a list of (text, kind) parts, kind being "raw", "double" or "single" for the quotes around it, or
"group" for the inside of `( ... )`. Variables are filled in later, when the command is reached, so `x=1; echo $x` works.
"""
OPERATORS = ("&&", "||", ">>", ";", "|", "&", ">", "<", "\n")
MAX_COMMANDS = 60


class SyntaxProblem(ValueError):
    pass


def closing(line, start):
    """Index after the bracket that closes the `$(` before `start`."""
    depth, i = 1, start
    while i < len(line):
        if line[i] in "'\"":
            i = line.find(line[i], i + 1) + 1
            if not i:
                break
            continue
        depth += {"(": 1, ")": -1}.get(line[i], 0)
        i += 1
        if not depth:
            return i
    raise SyntaxProblem("unexpected EOF while looking for matching `)'")


def tokens(line):
    out, word, i = [], None, 0

    def add(text, kind):
        nonlocal word
        word = word or []
        if word and word[-1][1] == kind == "raw":
            word[-1] = (word[-1][0] + text, kind)
        else:
            word.append((text, kind))

    def finish():
        nonlocal word
        if word is not None:
            out.append(("word", word))
        word = None

    while i < len(line):
        c = line[i]
        if c == "\\" and i + 1 < len(line):
            add(line[i + 1], "single")
            i += 2
        elif c == "'":
            end = line.find("'", i + 1)
            if end < 0:
                raise SyntaxProblem("unexpected EOF while looking for matching `''")
            add(line[i + 1:end], "single")
            i = end + 1
        elif c == '"':
            start = i = i + 1
            while i < len(line) and line[i] != '"':
                i = closing(line, i + 2) if line.startswith("$(", i) else i + 2 if line[i] == "\\" else i + 1
            if i >= len(line):
                raise SyntaxProblem("unexpected EOF while looking for matching `\"'")
            add(line[start:i], "double")
            i += 1
        elif line.startswith("$(", i):
            end = closing(line, i + 2)
            add(line[i:end], "raw")
            i = end
        elif c == "(" and word is None:
            end = closing(line, i + 1)
            out.append(("word", [(line[i + 1:end - 1], "group")]))
            i = end
        elif c == "`":
            end = line.find("`", i + 1)
            if end < 0:
                raise SyntaxProblem("unexpected EOF while looking for matching ``'")
            add("$(" + line[i + 1:end] + ")", "raw")
            i = end + 1
        elif c in " \t\r":
            finish()
            i += 1
        elif c == "#" and word is None:
            break
        elif op := next((o for o in OPERATORS if line.startswith(o, i)), None):
            stream = "1"
            if op in (">", ">>"):
                if word and word in ([("1", "raw")], [("2", "raw")]):
                    stream, word = word[0][0], None
                finish()
                i += len(op)
                if line.startswith("&", i):  # 2>&1: both streams reach the attacker's screen anyway
                    i += 2
                    continue
                out.append((op, stream))
                continue
            finish()
            out.append((op, None))
            i += len(op)
        else:
            add(c, "raw")
            i += 1
    finish()
    return out


def commands(line):
    """[(connector before it, [stage, ...])], a stage being {"words", "redirects"}."""
    found, joint = [], ";"
    pipeline, stage, pending = [], {"words": [], "redirects": []}, None
    for kind, value in [*tokens(line), (";", None)]:
        if pending:
            if kind != "word":
                raise SyntaxProblem(f"syntax error near unexpected token `{'newline' if kind == chr(10) else kind}'")
            stage["redirects"].append((*pending, value))
            pending = None
        elif kind == "word":
            stage["words"].append(value)
        elif kind in (">", ">>", "<"):
            pending = (kind, value)
        else:
            if stage["words"] or stage["redirects"]:
                pipeline.append(stage)
            elif kind in ("|", "&&", "||") or pipeline:
                raise SyntaxProblem(f"syntax error near unexpected token `{kind}'")
            stage = {"words": [], "redirects": []}
            if kind != "|":
                if pipeline:
                    found.append((joint, pipeline))
                pipeline, joint = [], kind if kind in ("&&", "||") else ";"
    if len(found) > MAX_COMMANDS:
        raise SyntaxProblem("fork: retry: Resource temporarily unavailable")
    return found
