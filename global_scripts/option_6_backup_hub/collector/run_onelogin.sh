#!/usr/bin/env bash
# ONE-LOGIN collector: facts + running config + device cache over ONE session per device,
# at most N device connections (default 2). Same data_warehouse layout as before.
#
#   run_onelogin.sh --inv INVENTORY                   # all chunks, foreground
#   run_onelogin.sh --bg                             # all chunks, detached (survives logout / screen lock)
#   run_onelogin.sh --chunks fortinet,asa --bg       # only these chunks (no rotation, no prune)
#   run_onelogin.sh --chunks juniper --limit lab-srx-01
#   run_onelogin.sh --force-config                   # re-pull every running config now (default: skip files < 24h old)
#   run_onelogin.sh --config-age 12                  # config freshness window in hours
#   run_onelogin.sh --no-config                      # cache + facts only
#   run_onelogin.sh --ios-switch-cfg                 # explicitly enable IOS switch configs (already enabled by default)
#   run_onelogin.sh --lab_e [--bg|--status|--stop]   # LAB_E playbook with separate latest-lab_e.log
#   run_onelogin.sh --list | --stop | --status
#   follow: tail -f ${LAB_ANSIBLE_LOG_DIR:-./harvest_logs}/latest.log
#   extra ansible-playbook args after `--`
#
# One lock (${LAB_ANSIBLE_LOG_DIR:-./harvest_logs}/harvest.lock): only one collector run at a time.
# Env: LAB_ANSIBLE_WAREHOUSE (warehouse root), LAB_ANSIBLE_LOG_DIR (logs), ANSIBLE_VAULT_PASSWORD_FILE.
set -u
umask 077

# --- chunk registry: name | playbook | groups to preflight-probe (comma list or "all") | description ---
# New device OS = new ol_NN_<os>.yml play (copy an existing one) + one line here.
CHUNKS=(
    "fortinet|ol_20_fortinet.yml|global_fortinet_firewalls|Fortinet firewalls (facts + config + cache, one login)"
    "asa|ol_30_asa.yml|global_cisco_asa|Cisco ASA firewalls (facts + config + cache, one login)"
    "routers|ol_40_routers.yml|global_cisco_ios_routers|Cisco IOS routers (facts + config + cache, one login)"
    "switches|ol_50_switches.yml|global_nexus_switches,global_dell_switches,LAB_A_management_switches,LAB_B_management_switches,LAB_C_management_switches,LAB_D_switches|Nexus, Dell OS10, IOS switches (facts + config + cache, one login)"
    "juniper|ol_60_juniper.yml|global_juniper_firewalls|Juniper firewalls, all sites except LAB_C console cluster (facts + config + cache, one login)"
)

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../../.." && pwd)"
export LAB_ANSIBLE_WAREHOUSE="${LAB_ANSIBLE_WAREHOUSE:-$(python3 "$HERE/../../shared_utils/lab_warehouse_paths.py" root)}"
LOG_ROOT="${LAB_ANSIBLE_LOG_DIR:-${REPO}/harvest_logs}"
LOCK="${LOG_ROOT}/harvest.lock"
PID_FILE="${LOG_ROOT}/harvest.pid"
LATEST="${LOG_ROOT}/latest"
INV=""

CHUNK_SEL="all"; FORKS=2; LIMIT=""; BG=0; WORKER=0; RUN_DIR=""; EXTRA=(); OLX=(); PASS=()
LAB_E=0; MODE="run"; RUN_LABEL="Harvest"

usage() { sed -n '2,15p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

chunk_field() { # <name> <field 1-4>
    local row
    for row in "${CHUNKS[@]}"; do
        [[ "${row%%|*}" == "$1" ]] && { echo "$row" | cut -d'|' -f"$2"; return 0; }
    done
    return 1
}

while (($#)); do
    case "$1" in
        --chunks|--forks|--limit|--inv|--config-age|--_worker)
            (($# >= 2)) && [[ -n "$2" && "$2" != --* ]] || { echo "Missing value for $1" >&2; exit 2; } ;;
    esac
    case "$1" in
        --chunks) CHUNK_SEL="${2:-}"; shift 2 ;;
        --forks)  FORKS="${2:-}"; shift 2 ;;
        --limit)  LIMIT="${2:-}"; shift 2 ;;
        --inv)    INV="${2:-}"; shift 2 ;;
        --bg)     BG=1; shift ;;
        --lab_e)   LAB_E=1; shift ;;
        --force-config)   OLX+=(-e force_config=true); PASS+=(--force-config); shift ;;
        --config-age)     OLX+=(-e "config_max_age_h=${2:-}"); PASS+=(--config-age "${2:-}"); shift 2 ;;
        --no-config)      OLX+=(-e config_enabled=false); PASS+=(--no-config); shift ;;
        --ios-switch-cfg) OLX+=(-e include_ios_switch_cfg=true); PASS+=(--ios-switch-cfg); shift ;;
        --_worker) WORKER=1; RUN_DIR="${2:-}"; shift 2 ;;
        --list)
            printf '%-10s %-24s %s\n' CHUNK PLAYBOOK DESCRIPTION
            for row in "${CHUNKS[@]}"; do
                IFS='|' read -r n p g d <<<"$row"; printf '%-10s %-24s %s\n' "$n" "$p" "$d"
            done
            exit 0 ;;
        --status) MODE="status"; shift ;;
        --stop) MODE="stop"; shift ;;
        -h|--help) usage; exit 0 ;;
        --) shift; EXTRA=("$@"); break ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if ((LAB_E)); then
    PID_FILE="${LOG_ROOT}/lab_e.pid"
    LATEST="${LOG_ROOT}/latest-lab_e"
    RUN_LABEL="LAB_E backup"
fi

if [[ "$MODE" != run ]]; then
    pid=""
    started=""
    if [[ -r "$PID_FILE" ]]; then
        { read -r pid || pid=""; read -r started || started=""; } <"$PID_FILE"
    fi
    if [[ "$pid" =~ ^[1-9][0-9]*$ ]] && kill -0 -- "-$pid" 2>/dev/null &&
            { [[ -n "$started" && "$(ps -p "$pid" -o lstart= | sed 's/^ *//')" == "$started" ]] ||
              [[ -z "$started" && "$(ps -p "$pid" -o args=)" == *run_onelogin.sh*--_worker* ]]; } &&
            ! flock -n "$LOCK" true 2>/dev/null; then
        if [[ "$MODE" == stop ]]; then
            kill -TERM -- "-$pid" && echo "Stop requested for ${RUN_LABEL} (PID $pid)."
            exit $?
        fi
        echo "${RUN_LABEL} running in background (PID $pid)."
    else
        echo "No ${RUN_LABEL} background run is active."
    fi
    if [[ -f "$LATEST.log" ]]; then
        echo "Log: $(readlink -f "$LATEST.log")"
        echo "Audit: $LATEST/events.jsonl"
        if ((LAB_E)); then
            grep -E '^DONE |^INTERRUPTED:' "$LATEST.log" | tail -n 1
        fi
    fi
    exit 0
fi

[[ "$FORKS" =~ ^[1-9][0-9]*$ ]] || { echo "--forks must be a positive integer" >&2; exit 2; }
[[ -n "$INV" ]] || { echo "Specify the lab device inventory with --inv." >&2; exit 2; }
for arg in "${EXTRA[@]}"; do
    case "$arg" in
        -v*|--verbose*|-D|--diff|--debug*)
            echo "Verbose/debug/diff output is disabled for credential-protected collector logs." >&2
            exit 2 ;;
    esac
done
# Connection libraries may print account names at verbose levels independently
# of no_log. Keep normal collector logs at the metadata-only display level.
export ANSIBLE_VERBOSITY=0 ANSIBLE_DEBUG=False ANSIBLE_DISPLAY_ARGS_TO_STDOUT=False
export ANSIBLE_DIFF_ALWAYS=False ANSIBLE_PERSISTENT_LOG_MESSAGES=False

# Resolve the chunk selection in registry order.
SELECTED=(); FULL=0
if ((LAB_E)); then
    SELECTED=(lab_e)
elif [[ "$CHUNK_SEL" == "all" ]]; then
    for row in "${CHUNKS[@]}"; do SELECTED+=("${row%%|*}"); done
    [[ -z "$LIMIT" ]] && FULL=1
else
    IFS=',' read -r -a want <<<"$CHUNK_SEL"
    for w in "${want[@]}"; do
        chunk_field "$w" 1 >/dev/null || { echo "Unknown chunk '$w'. Try --list." >&2; exit 2; }
    done
    for row in "${CHUNKS[@]}"; do
        n="${row%%|*}"
        for w in "${want[@]}"; do [[ "$w" == "$n" ]] && SELECTED+=("$n"); done
    done
fi

if ((WORKER == 0)); then
    mkdir -p "$LOG_ROOT" || exit 1
    exec 9>"$LOCK" || exit 1
    flock -n 9 || { echo "A global or LAB_E backup is already running (lock $LOCK)." >&2; exit 1; }
    RUN_DIR="$(mktemp -d "${LOG_ROOT}/$(date +%Y%m%d_%H%M%S)_XXXXXX")" || exit 1
    RUN_DIR="$(cd "$RUN_DIR" && pwd)" || exit 1
    : >"${RUN_DIR}/run.log" || exit 1
    ln -sfn "$RUN_DIR" "$LATEST" || exit 1
    ln -sf "${RUN_DIR}/run.log" "$LATEST.log" || exit 1
    if ((BG)); then
        command -v setsid >/dev/null && command -v nohup >/dev/null || {
            echo "Background backups require setsid and nohup." >&2; exit 1;
        }
        args=(--chunks "$CHUNK_SEL" --forks "$FORKS" --inv "$INV" "${PASS[@]}" --_worker "$RUN_DIR")
        ((LAB_E)) && args+=(--lab_e)
        [[ -n "$LIMIT" ]] && args+=(--limit "$LIMIT")
        ((${#EXTRA[@]})) && args+=(-- "${EXTRA[@]}")
        # The detached worker inherits the lock so concurrent launches cannot replace its log links.
        setsid nohup bash "$HERE/run_onelogin.sh" "${args[@]}" >"${RUN_DIR}/run.log" 2>&1 </dev/null &
        echo "${RUN_LABEL} started in background (PID $!), chunks: ${SELECTED[*]}, forks: $FORKS"
        printf 'Follow: tail -F %q\n' "$LATEST.log"
        echo "Log:    ${RUN_DIR}/run.log"
        echo "Audit:  ${RUN_DIR}/events.jsonl"
        exit 0
    fi
    exec > >(tee -a "${RUN_DIR}/run.log" 9>&-) 2>&1
else
    flock -n 9 || { echo "Background worker did not inherit the backup lock." >&2; exit 1; }
fi
((WORKER)) && { export ANSIBLE_FORCE_COLOR=0 ANSIBLE_NOCOLOR=1; }
export ANSIBLE_CALLBACK_PLUGINS="${REPO}/global_scripts/shared_utils/callback_plugins${ANSIBLE_CALLBACK_PLUGINS:+:${ANSIBLE_CALLBACK_PLUGINS}}"
export ANSIBLE_CALLBACKS_ENABLED="${ANSIBLE_CALLBACKS_ENABLED:+${ANSIBLE_CALLBACKS_ENABLED},}harvest_events"
export LAB_ANSIBLE_HARVEST_EVENTS="${RUN_DIR}/events.jsonl"
if ((LAB_E)); then
    export ANSIBLE_DISPLAY_SKIPPED_HOSTS=False
else
    export ANSIBLE_DISPLAY_SKIPPED_HOSTS=True
fi
: > "$LAB_ANSIBLE_HARVEST_EVENTS" || exit 1
mkdir -p "${RUN_DIR}/attempts" || exit 1
trap 'if ((WORKER)); then rm -f "$PID_FILE"; fi' EXIT
trap 'echo "INTERRUPTED: collector stopped; partial data and logs retained."; exit 130' INT
trap 'echo "INTERRUPTED: collector terminated; partial data and logs retained."; exit 143' TERM
if ((WORKER)); then
    printf '%s\n' "$$" "$(ps -p "$$" -o lstart= | sed 's/^ *//')" >"$PID_FILE" || exit 1
fi

export ANSIBLE_CONFIG="${REPO}/ansible.cfg"
export ANSIBLE_VAULT_PASSWORD_FILE="${LAB_ANSIBLE_VAULT_PASSWORD_FILE:-${REPO}/.ansible_vault-pass}"
cd "$REPO" || exit 1

# Subset-limited runs must still match the localhost plays (preflight / finish).
LIMIT_ARGS=()
[[ -n "$LIMIT" ]] && LIMIT_ARGS=(--limit "${LIMIT},localhost")

PB_DIR="global_scripts/option_6_backup_hub/collector"
PREFLIGHT="${PB_DIR}/ol_05_preflight.yml"
ROOT_VARS="$(python3 -c 'import json,sys; print(json.dumps({"wh_root":sys.argv[1],"harvest_attempts_dir":sys.argv[2],"harvest_max_inflight":int(sys.argv[3])}))' "$LAB_ANSIBLE_WAREHOUSE" "$RUN_DIR/attempts" "$FORKS")" || exit 1
BASE=(ansible-playbook -i "$INV" -f "$FORKS" -e "target_hosts=all" -e "$ROOT_VARS" "${OLX[@]}" "${LIMIT_ARGS[@]}")

run_pb() { # <logname> <ansible-playbook args...>; output to console + per-step log, returns ansible rc
    local logname="$1"; shift
    "${BASE[@]}" "$@" "${EXTRA[@]}" 2>&1 | tee "${RUN_DIR}/${logname}.log"
    return "${PIPESTATUS[0]}"
}

if ((LAB_E)); then
    echo "START $(date '+%F %T')  LAB_E Backup & Cache  workers: $FORKS"
    run_pb lab_e "global_scripts/option_6_backup_hub/lab_e/lab_e_cache_backup.yml"
    rc=$?
    echo "LAB_E playbook rc=$rc"
    if [[ ! -s "$LAB_ANSIBLE_HARVEST_EVENTS" || -e "${LAB_ANSIBLE_HARVEST_EVENTS}.audit_failed" ]]; then
        echo "ERROR: structured audit log is missing or incomplete."
        rc=1
    fi
    if [[ -e "${LAB_ANSIBLE_HARVEST_EVENTS}.failed" ]]; then
        echo "WARNING: LAB_E audit recorded failed tasks; inspect events.jsonl."
        rc=1
    fi
    echo "Log:   ${RUN_DIR}/run.log"
    echo "Audit: ${LAB_ANSIBLE_HARVEST_EVENTS}"
    echo "DONE $(date '+%F %T')  overall rc=$rc"
    exit "$rc"
fi

echo "START $(date '+%F %T')  chunks: ${SELECTED[*]}  workers: ${FORKS}  devices in flight: ${FORKS}  limit: ${LIMIT:-none}  mode: $( ((FULL)) && echo full || echo partial )"

declare -A RC
ABORT=0
if ((FULL)); then
    echo "=== begin: rotate history, reset attempt markers ==="
    run_pb 00_begin "${PB_DIR}/ol_00_begin.yml"; RC[begin]=$?
    ((RC[begin] != 0)) && { echo "begin failed (rc=${RC[begin]}); aborting before touching any device."; ABORT=1; }
fi

STARTED="$(date +%s)"
ANY_FAIL=0
if ((ABORT == 0)); then
    for name in "${SELECTED[@]}"; do
        pb="$(chunk_field "$name" 2)"; groups="$(chunk_field "$name" 3)"
        probe_json="[\"${groups//,/\",\"}\"]"
        echo "=== chunk: ${name} ($(date '+%T')) ==="
        run_pb "${name}" \
            -e "{\"harvest_probe_groups\": ${probe_json}}" -e "harvest_started=${STARTED}" \
            "$PREFLIGHT" "${PB_DIR}/${pb}"
        RC[$name]=$?
        ((RC[$name] != 0)) && ANY_FAIL=1
        [[ -e "${LAB_ANSIBLE_HARVEST_EVENTS}.failed" ]] && ANY_FAIL=1
    done

    PARTIAL=true
    ((FULL && ANY_FAIL == 0)) && PARTIAL=false
    echo "=== finish: reconcile + encrypt sweep (retaining stale caches for diagnosis) ==="
    run_pb 99_finish -e "harvest_started=${STARTED}" -e "harvest_partial=${PARTIAL}" "${PB_DIR}/ol_99_finish.yml"
    RC[finish]=$?
fi

echo
echo "================ HARVEST SUMMARY ================"
OVERALL=0
for name in begin "${SELECTED[@]}" finish; do
    [[ -v "RC[$name]" ]] || continue
    printf '  %-10s rc=%s\n' "$name" "${RC[$name]}"
    ((RC[$name] != 0)) && OVERALL=1
done
((ABORT)) && OVERALL=1
if [[ ! -s "$LAB_ANSIBLE_HARVEST_EVENTS" || -e "${LAB_ANSIBLE_HARVEST_EVENTS}.audit_failed" ]]; then
    echo "ERROR: structured audit log is missing or incomplete."
    OVERALL=1
fi
if [[ -e "${LAB_ANSIBLE_HARVEST_EVENTS}.failed" ]]; then
    echo "WARNING: failed/unreachable device task(s) recorded, including ignored errors; inspect events.jsonl."
    OVERALL=1
fi
echo "  logs: ${RUN_DIR}"
echo "  task events: ${LAB_ANSIBLE_HARVEST_EVENTS} (includes skipped/failed tasks and existing read commands)"
echo "  report: ${LAB_ANSIBLE_WAREHOUSE}/device_cache/_last_harvest_report.json"
echo "DONE $(date '+%F %T')  overall rc=${OVERALL}"
exit "$OVERALL"
