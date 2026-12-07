"""Read text captures, identifying vault envelopes before decoding any bytes."""
import json
from pathlib import Path
import re


VAULT_HEADER = b"$ANSIBLE_VAULT;"
# CLI captures can contain bells, whitespace, backspaces and ANSI escapes.
BINARY_CONTROLS = re.compile(rb"[\x00-\x06\x0e-\x1a\x1c-\x1f\x7f]")
IOS_ETX_BANNER = re.compile(rb"(?m)^banner (?:motd|login|exec|incoming|slip-ppp|prompt-timeout)[ \t]+"
                            rb"\x03[^\x03]*\x03[ \t]*\r?$")
VAULT_LIKE = re.compile(rb"^(?:\xef\xbb\xbf)?\s*\$ANSIBLE_VAULT")
COMMAND_OUTPUT_LIST = re.compile(r'^\s*\[\s*(?:["\[\]{}]|null\b|true\b|false\b|-?\d+(?=\s*[,.\]]))')


class CaptureFormatError(UnicodeError):
    """A capture cannot be interpreted as supported text."""

    def __init__(self, status, detail=""):
        super().__init__(status)
        self.detail = detail


def unwrap_command_output(text):
    """Extract lines from Ansible single-command captures saved as JSON lists."""
    if not COMMAND_OUTPUT_LIST.match(text):
        return text
    output = json.loads(text)
    if len(output) == 1 and isinstance(output[0], list):
        output = output[0]
    if not all(isinstance(row, str) for row in output):
        raise ValueError("Invalid command output list")
    return "\n".join(output)


def read_capture_text(filepath, decrypt):
    path = Path(filepath)
    data = path.read_bytes()
    vaulted = data.startswith(VAULT_HEADER)
    if vaulted:
        data = decrypt(filepath, data)
    if VAULT_LIKE.match(data):
        raise CaptureFormatError("nested Ansible Vault envelope" if vaulted else "unrecognized Ansible Vault header")
    if data.startswith((b"PK\x03\x04", b"\x1f\x8b")):
        raise CaptureFormatError("unsupported compressed capture")
    if data.startswith(b"Salted__"):
        raise CaptureFormatError("unsupported OpenSSL-encrypted capture")
    control = BINARY_CONTROLS.search(data)
    if control and control[0] == b"\x03" and (path.suffix == ".cfg" or path.name == "running_config.txt"):
        # IOS can store an actual Ctrl-C at both ends of a banner. Preserve
        # the capture and offsets, and exempt only delimiters of complete banners.
        probe = IOS_ETX_BANNER.sub(lambda m: m[0].replace(b"\x03", b" "), data)
        control = BINARY_CONTROLS.search(probe)
    if control:
        stage = "after Vault decryption" if vaulted else "in a file without a recognized Vault header"
        raise CaptureFormatError("unsupported binary or encoded capture",
                                 f"Unexpected byte 0x{control[0][0]:02x} at offset {control.start()} {stage}.")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        # Older CLI exports may use Windows punctuation such as 0x93/0x94.
        try:
            text = data.decode("cp1252")
        except UnicodeDecodeError as exc:
            raise CaptureFormatError("unsupported text encoding") from exc
    return text.replace("\r\n", "\n").replace("\r", "\n")
