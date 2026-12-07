#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
export ANSIBLE_CONFIG="$PWD/ansible.cfg"
unset ANSIBLE_VAULT_PASSWORD_FILE ANSIBLE_VAULT_IDENTITY_LIST

case "${1:-help}" in
    smoke)
        ansible-playbook -i global_inventory/localhost.yml playbooks/lab_smoke.yml
        ;;
    inventory)
        ansible-inventory -i global_inventory/dc_inventory_tree.yaml --graph
        ;;
    trace-mac)
        if [[ $# != 3 || ! -f $2 ]]; then
            echo 'Usage: ./lab_auto_hub.sh trace-mac INVENTORY SITE' >&2
            exit 2
        fi
        ansible-playbook -i "$2" global_scripts/option_1_mac_finder/dynamic_mac_trace.yml -e "trace_site=$3"
        ;;
    demo)
        export LAB_ANSIBLE_CONFIG_FILE="$PWD/examples/offline.yml"
        export LAB_ANSIBLE_RUNNING_CONFIGS="$PWD/examples/configs"
        export LAB_ANSIBLE_DEVICE_CACHE="$PWD/examples/cache"
        python3 global_scripts/option_8_acl_automation/offline_checks/check.py \
            objects --device lab-asa-01 --query 203.0.113.20
        ;;
    help|-h|--help)
        echo 'Usage: ./lab_auto_hub.sh {smoke|inventory|demo|trace-mac INVENTORY SITE}'
        ;;
    *)
        echo 'Usage: ./lab_auto_hub.sh {smoke|inventory|demo|trace-mac INVENTORY SITE}' >&2
        exit 2
        ;;
esac
