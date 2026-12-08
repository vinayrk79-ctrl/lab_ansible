# Lab Ansible

This repository contains network automation, a local Ansible smoke test, and
synthetic inventories and device configuration examples.

## Install on a new PC

Use Git 2.41 or newer to clone the repository. On Windows, install Ubuntu with
`wsl --install -d Ubuntu-24.04` in an administrator PowerShell, then use the
Ubuntu terminal. On Ubuntu, install Git with `sudo apt-get update` followed by
`sudo apt-get install -y git`. On macOS with Homebrew, run `brew install git`.

```sh
git clone https://github.com/vinayrk79-ctrl/lab_ansible.git
cd lab_ansible
bash onboarding/setup.sh --system-packages
source .venv/bin/activate
```

Setup uses Python 3.12 or newer and installs Python packages and Ansible
collections inside the checkout. If OS prerequisites are installed, run
`bash onboarding/setup.sh`. Run `bash onboarding/setup.sh --check` to verify an
existing installation. Open the [HTML onboarding guide](documentation/01_ONBOARDING.html)
in a browser for Linux and macOS setup details, first-run checks, and guidance
on connecting to lab devices.

## Run the lab

Activate the virtual environment in each new shell, then run these commands
from the repository root.

```sh
./lab_auto_hub.sh smoke
./lab_auto_hub.sh inventory
./lab_auto_hub.sh demo
```

The default Ansible inventory targets only localhost. The device inventory in
`global_inventory/dc_inventory_tree.yaml` uses the RFC 5737 documentation
ranges. The root `dc_inventory_tree.yaml` mirrors it for scripts that expect that
path. The separate edge router registry uses a sample alias and address.

The offline demo searches a synthetic Cisco ASA configuration for an address
object. Additional Cisco IOS, Cisco NX-OS, Dell OS10, Fortinet, and Juniper
examples live under `examples/configs/`. These are parser fixtures and are
intended for offline use.

For a live lab session, create an ignored `global_inventory/inventory.local.yml`
from the sample, set your emulator's addresses, and explicitly pass that
inventory with `-i` or the collector's `--inv` option. Set credentials
through Ansible's prompts or a local Vault. `model_group_vars/site.yml.example`
shows the standard variable names. The `LAB_E` collector can use the per-device
entries shown in `model_group_vars/lab_e.yml.example`. The lab collector looks for
`.ansible_vault-pass` in this repository or a file explicitly supplied through
`LAB_ANSIBLE_VAULT_PASSWORD_FILE`.

To trace a MAC on your lab switches, run `./lab_auto_hub.sh trace-mac
global_inventory/inventory.local.yml LAB_A` with your lab inventory.
