#!/usr/bin/env bash
set -euo pipefail

usage() {
    printf '%s\n' 'Usage: bash onboarding/setup.sh [--system-packages | --check]'
    printf '%s\n' 'By default, install Python packages and collections inside this checkout.'
    printf '%s\n' 'Use --system-packages to install OS prerequisites first, or --check to verify an existing setup.'
}

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

mode=install
case "${1:-}" in
    '') ;;
    --system-packages) mode=system ;;
    --check) mode=check ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
esac
[[ $# -le 1 ]] || { usage >&2; exit 2; }

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd -- "$repo_root"
venv="$repo_root/.venv"
collections="$repo_root/.ansible/collections"

if [[ "$mode" == system ]]; then
    if [[ "$(uname -s)" == Darwin ]]; then
        command -v brew >/dev/null || fail 'Install Homebrew and put brew on PATH, then retry.'
        brew install git curl openssh sshpass python@3.12
        export PATH="$(brew --prefix python@3.12)/bin:$PATH"
    else
        os_admin=()
        if [[ $EUID -ne 0 ]]; then
            command -v sudo >/dev/null || fail 'Install the OS packages as an administrator, then run setup without --system-packages.'
            os_admin=(sudo)
        fi
        if command -v apt-get >/dev/null; then
            "${os_admin[@]}" apt-get update
            "${os_admin[@]}" apt-get install -y git curl openssh-client sshpass python3 python3-pip python3-venv util-linux
        elif command -v dnf >/dev/null; then
            os_packages=(git openssh-clients sshpass util-linux)
            command -v curl >/dev/null || os_packages+=(curl)
            if command -v python3 >/dev/null &&
               python3 -c 'import sys; raise SystemExit(not (sys.version_info >= (3, 12)))'; then
                os_packages+=(python3 python3-pip)
            else
                os_packages+=(python3.12 python3.12-pip)
            fi
            "${os_admin[@]}" dnf install -y "${os_packages[@]}"
        else
            fail 'Install Git, curl, OpenSSH, sshpass, and Python 3.12+ with venv support for this OS, then run setup without --system-packages.'
        fi
    fi
fi

for program in git curl ssh sshpass; do
    command -v "$program" >/dev/null || fail "Missing $program. Run setup with --system-packages or install it for your OS."
done

if [[ "$mode" != check && ! -x "$venv/bin/python" ]]; then
    python_candidates=(python3.12 python3.13 python3.14 python3)
    if [[ -n "${LAB_ANSIBLE_SETUP_PYTHON:-}" ]]; then
        python_candidates=("$LAB_ANSIBLE_SETUP_PYTHON")
    fi
    python=""
    for candidate in "${python_candidates[@]}"; do
        if command -v "$candidate" >/dev/null &&
           "$candidate" -c 'import sys; raise SystemExit(not (sys.version_info >= (3, 12)))'; then
            python="$candidate"
            break
        fi
    done
    [[ -n "$python" ]] || fail 'Python 3.12 or newer is required. Install it and rerun setup.'
    "$python" -m venv "$venv" || fail 'Could not create .venv. Install venv/ensurepip support for the selected Python and retry.'
fi

python="$venv/bin/python"
[[ -x "$python" ]] || fail 'Run bash onboarding/setup.sh to create .venv before using --check.'
"$python" -c 'import sys; raise SystemExit(not (sys.version_info >= (3, 12)))' ||
    fail 'The existing .venv uses Python older than 3.12. Move it aside and rerun setup.'
export PATH="$venv/bin:$PATH"
export ANSIBLE_CONFIG="$repo_root/ansible.cfg"
export ANSIBLE_HOME="$repo_root/.ansible"
export ANSIBLE_COLLECTIONS_PATH="$collections"
unset ANSIBLE_VAULT_PASSWORD_FILE ANSIBLE_VAULT_IDENTITY_LIST

if [[ "$mode" != check ]]; then
    printf '\n%s\n' 'Installing Python requirements in .venv'
    "$python" -m pip install -r onboarding/requirements.txt

    printf '\n%s\n' 'Installing Ansible collections in .ansible/collections'
    mkdir -p -- "$collections"
    "$venv/bin/ansible-galaxy" collection install -r onboarding/collections.yml -p "$collections"
fi

printf '\n%s\n' 'Checking Python packages, Ansible collections, and the local lab'
"$python" -m pip check
"$python" -c 'import ansible.parsing.vault, jxmlease, ncclient, netmiko, ntc_templates, pylibsshext, textfsm, xlsxwriter, yaml'
for binary in ansible ansible-playbook ansible-inventory ansible-vault ansible-galaxy ansible-doc; do
    [[ -x "$venv/bin/$binary" ]] || fail "Missing $binary in .venv. Rerun setup."
done
"$venv/bin/ansible" --version

modules=(
    ansible.netcommon.cli_command
    cisco.asa.asa_command
    cisco.ios.ios_command
    cisco.nxos.nxos_command
    dellemc.os10.os10_command
    fortinet.fortios.fortios_configuration_fact
    junipernetworks.junos.junos_command
)
"$venv/bin/ansible-doc" --json "${modules[@]}" |
    "$python" -c 'import json, sys
docs = json.load(sys.stdin)
missing = sorted(set(sys.argv[1:]) - docs.keys())
if missing:
    sys.exit("Missing Ansible modules: " + ", ".join(missing))' "${modules[@]}"

./lab_auto_hub.sh smoke
./lab_auto_hub.sh demo
printf '\n%s\n' 'Setup verified. Run source .venv/bin/activate in each new shell.'
