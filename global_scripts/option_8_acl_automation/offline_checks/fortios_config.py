"""Normalize FortiOS running config for change reports."""
import re


# Keep the spelling of quoted object names and escaped spaces in reports.
FORTI_TOKEN = r"""(?:\\.|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s'"\\])+"""
FORTIOS = re.compile(rf"(?m)^[ \t]*(?:#config-version=|config[ \t]+[\w.+-]+(?:[ \t]+{FORTI_TOKEN})*[ \t]*$)")
SET_LINE = re.compile(r"^(\s*set\s+(\S+))(?:\s+(.*))?$", re.I)
SECRET_FIELD = re.compile(
    r"(?:^|[-_])(?:password\d*|passwd\d*|passphrase|pwd|secret\d*|psk|psksecret(?:-remote)?|"
    r"private-key|auth-key|priv-key|api-key|pre-shared-key|preshared-key|master-key|"
    r"auth-pwd|priv-pwd|md5-key|token|community-string)$", re.I)
PRIVATE_PEM = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
PEM_START = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----")
QUOTE = re.compile(r"""\\.|["']""")


def _open_quote(text, delimiter=None):
    for match in QUOTE.finditer(text):
        token = match[0]
        if token.startswith("\\"):
            continue
        if token == delimiter:
            delimiter = None
        elif delimiter is None:
            delimiter = token
    return delimiter


def comparison_lines(lines, notes):
    result = []
    remaining = iter(lines)
    for raw in remaining:
        match = SET_LINE.fullmatch(raw)
        if not match:
            result.append(raw)
            continue
        prefix, field, value = match.groups()
        value = value or ""
        physical_lines = [raw]
        pem = PEM_START.match(value)
        end_marker = f"-----END {pem[1]}-----" if pem else ""
        open_quote = _open_quote(value)
        if open_quote or (end_marker and end_marker not in value):
            for continuation in remaining:
                physical_lines.append(continuation)
                if open_quote:
                    open_quote = _open_quote(continuation, open_quote)
                if not open_quote and (not end_marker or end_marker in continuation):
                    break
            else:
                notes.add("FortiOS comparison reached an unterminated value; subsequent settings could not be verified.")
            value = "\n".join([value, *physical_lines[1:]])
        material = value.strip()
        if len(material) >= 2 and material[0] in ('"', "'") and material[-1] == material[0]:
            material = material[1:-1].strip()
        material = material.replace("\\n", "\n").replace("\\r", "\r")
        if (SECRET_FIELD.search(field) or PRIVATE_PEM.search(material)
                or re.match(r"^ENC(?:\s|$)", material) or material == "FortinetPasswordMask"):
            state = "set" if material else "empty"
            result.append(f"{prefix} <protected value {state}>")
            notes.add("FortiOS passwords, private keys and other protected fields are compared by presence.")
        elif "-----BEGIN " in material:
            result.append(f"{prefix} <encoded material present>")
        else:
            # Keep a quoted multiline setting atomic. Its body may contain
            # strings such as "end" or "edit" that resemble structural commands.
            result.append(r"\n".join(physical_lines))
    return result
