"""Read saved Junos brace and display-set configuration without discarding hierarchy."""
import re


VERBS = {"set", "activate", "deactivate", "protect", "unprotect"}
MODIFIERS = {"inactive:": "deactivate", "protect:": "protect"}
LEXEME = re.compile(
    r'(?P<header>^=== SHOW CONFIGURATION(?: \| DISPLAY SET)? ===[ \t]*$)'
    r'|(?P<error>^[ \t]*(?:error:|warning:|syntax error\b)[^\n]*)'
    r'|(?P<secret_end>;[ \t]*\#+[ \t]*SECRET-DATA[ \t]*(?=\n|\Z))'
    r'|(?P<comment>/\*.*?(?:\*/|\Z)|\#[^\n]*)|(?P<newline>\n)|(?P<space>[^\S\n]+)'
    r'|(?P<quoted>"(?:\\.|[^"\\])*")|(?P<delimiter>[{};\[\]])'
    r'|(?P<word>(?:\\.|\$\{[^{}\n]*\}|<[^<>\n]+>|[^\s{};\[\]"\\])+)|(?P<invalid>.)',
    re.M | re.S,
)


def junos_commands(lines, model):
    """Yield complete commands. Structural gaps invalidate the snapshot."""
    hierarchy, modifiers, words = [], [], []
    flat = None
    in_list = False
    empty_block = False
    for match in LEXEME.finditer("\n".join(lines) + "\n"):
        kind, token = match.lastgroup, match[0]
        if kind in {"space", "header"}:
            continue
        if kind == "error":
            model.gap("Junos capture contains a command warning or error.")
            return
        if kind == "comment":
            if token.startswith("/*") and not token.endswith("*/"):
                model.gap("Junos capture ended inside a comment.")
            if re.fullmatch(r"#+\s*ACCESS-DENIED\s*", token):
                model.gap("Junos capture contains access-restricted statements.")
            if flat and len(words) >= 3 and re.fullmatch(r"#+\s*SECRET-DATA\s*", token):
                words[-1] = "<redacted>"
            continue
        if kind == "secret_end":
            if len(words) >= 2:
                words[-1] = "<redacted>"
            token = ";"
        denied = token.strip('"') == "ACCESS-DENIED"
        if kind == "invalid" or denied:
            model.gap("Junos capture contains access-restricted statements." if denied
                      else "Junos capture contains a malformed quoted or escaped value.")
            return
        if kind == "newline":
            if flat and words and not in_list:
                if words[0] not in VERBS or len(words) < 2:
                    model.gap("Unrecognized command in Junos display-set capture.")
                    return
                yield words
                words = []
            continue
        if flat is None:
            flat = token in VERBS
        if token == "[" or token == "]":
            if in_list == (token == "["):
                model.gap("Junos capture has unmatched list delimiters.")
                return
            in_list = token == "["
        if token not in {"{", "}", ";"}:
            if not flat and not words and token in MODIFIERS:
                modifiers.append(MODIFIERS[token])
            else:
                words.append(token)
            continue
        if flat or in_list or (token != "}" and not words):
            model.gap("Junos capture has unexpected statement delimiters.")
            return
        if token == "}":
            if not hierarchy or words or modifiers:
                model.gap("Junos capture has an unmatched block or unfinished statement.")
                return
            if empty_block:
                yield ["set", *(word for part in hierarchy for word in part)]
            hierarchy.pop()
            empty_block = False
            continue
        path = [word for part in hierarchy for word in part] + words
        for verb in modifiers:
            yield [verb, *path]
        modifiers = []
        if token == "{":
            hierarchy.append(words)
            empty_block = True
        else:
            yield ["set", *path]
            empty_block = False
        words = []
    if hierarchy or in_list or words or modifiers:
        model.gap("Junos capture ended inside a configuration block, list or statement.")
