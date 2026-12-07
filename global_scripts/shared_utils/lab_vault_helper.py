import os
try:
    from ansible.parsing.vault import VaultLib, VaultSecret
    HAS_VAULT_LIB = True
except ImportError:
    HAS_VAULT_LIB = False
import subprocess
from lab_capture_text import VAULT_HEADER, read_capture_text
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))

VAULT_PASS_FILE = os.environ.get(
    'LAB_ANSIBLE_VAULT_PASSWORD_FILE',
    os.path.join(REPO_ROOT, ".ansible_vault-pass")
)

_vault_lib = None

def get_vault_lib():
    global _vault_lib
    if _vault_lib is None and HAS_VAULT_LIB:
        try:
            with open(VAULT_PASS_FILE, 'r') as f:
                vault_pass = f.read().strip()
            secret = VaultSecret(vault_pass.encode('utf-8'))
            _vault_lib = VaultLib([('default', secret)])
        except Exception as e:
            print(f"[ERROR] Failed to init VaultLib: {e}")
            _vault_lib = False
    return _vault_lib

def _decrypt_capture(filepath, data):
    try:
        vault = get_vault_lib()
        if vault:
            return vault.decrypt(data)
        cmd = ["ansible-vault", "view", filepath]
        if os.path.isfile(VAULT_PASS_FILE):
            cmd.extend(["--vault-password-file", VAULT_PASS_FILE])
        return subprocess.run(cmd, capture_output=True, check=True).stdout
    except Exception as exc:
        raise OSError("unable to decrypt vault capture") from exc


def read_archive_file(filepath):
    """Read archive text, allowing the report to record a source failure."""
    return read_capture_text(filepath, _decrypt_capture)


def read_vault_file(filepath):
    """
    Reads a file. If it is encrypted with ansible-vault, it decrypts it in-memory natively and returns the plaintext string.
    If it is already plaintext (or empty), it reads and returns it normally.
    """
    if not os.path.exists(filepath):
        return ""
    
    try:
        return read_archive_file(filepath)
    except Exception as e:
        # If decryption fails or file unreadable, return empty string to prevent crashes
        print(f"[ERROR] Failed to read {filepath}: {e}")
        return ""

def write_vault_text(filepath, text):
    """
    Encrypts `text` in memory and writes the vault blob to `filepath` (chmod 600).
    Plaintext never touches disk when VaultLib is available; otherwise falls back
    to write + encrypt_file(). Returns True on success.
    """
    os.makedirs(os.path.dirname(os.path.abspath(filepath)), exist_ok=True)
    tmp = filepath + '.tmp'
    try:
        vault = get_vault_lib()
        if vault:
            blob = vault.encrypt(text.encode('utf-8'))
            with open(tmp, 'wb') as f:
                f.write(blob)
        else:
            with open(tmp, 'w') as f:
                f.write(text)
            os.chmod(tmp, 0o600)
            encrypt_file(tmp)
            with open(tmp, 'r') as f:
                if not f.readline().startswith('$ANSIBLE_VAULT;'):
                    os.remove(tmp)
                    return False
        os.chmod(tmp, 0o600)
        os.replace(tmp, filepath)
        return True
    except Exception as e:
        print(f"[ERROR] Failed to write vault file {filepath}: {e}")
        try:
            os.remove(tmp)
        except OSError:
            pass
        return False

def encrypt_file(filepath):
    """
    Encrypts a plaintext file in-place using ansible-vault.
    If already encrypted, does nothing.
    """
    if not os.path.exists(filepath):
        return
        
    try:
        with open(filepath, 'rb') as f:
            header = f.readline(256)
        if header.lstrip().startswith(VAULT_HEADER):
            return # Already encrypted
            
        cmd = ["ansible-vault", "encrypt", filepath]
        # Always use the default environment variable provided by the hub
        subprocess.run(cmd, check=True, capture_output=True)
    except Exception as e:
        print(f"[ERROR] Failed to encrypt {filepath}: {e}")

