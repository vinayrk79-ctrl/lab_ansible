# Sourced by lab_auto_hub.sh with the repository as working directory.
firewall_change_report() {
    local baseline
    read -r -p "Compare current to archived generation [v1/v2/v3, default v1]: " baseline || return
    python3 global_scripts/option_8_acl_automation/offline_checks/check.py changes --baseline "${baseline:-v1}" "$@"
}

firewall_offline_menu() {
    local offline_check acl_dc_sel acl_dc acl_src acl_dst acl_proto acl_port acl_mode acl_confirm
    local -a dc_flag
    while true; do
        clear
        echo "Firewall Offline Checks"
        echo "  1) ACL flow check          Trace cached routes and evaluate rules on each path"
        echo "  2) Object and port finder  Search a device's addresses, groups, services and policy references"
        echo "  3) Change report           Compare saved configs, ACLs, routes, neighbors and health"
        echo "  b) Back"
        read -r -p "Selection: " offline_check || break
        case "$offline_check" in
            1) ;;
            2|3)
                if [[ $offline_check == 2 ]]; then
                    python3 global_scripts/option_8_acl_automation/offline_checks/check.py objects
                else
                    firewall_change_report
                fi
                read -r -p "Press Enter to continue..."
                continue ;;
            b|B) break ;;
            *) continue ;;
        esac
        clear
        echo -e "${CYAN}╔══════════════════════════════════════════════════════════╗${NC}"
        echo -e "${CYAN}║  ACL RULE CHECK ENGINE                                    ║${NC}"
        echo -e "${CYAN}║  ASA · FortiGate · Azure · IOS Router  (Offline Cache)    ║${NC}"
        echo -e "${CYAN}╚══════════════════════════════════════════════════════════╝${NC}"
        echo ""
        echo -e "  ${BOLD}Step 1 — Select Data Centre:${NC}"
        echo -e "  ${GREEN}1) LAB_E${NC}"
        echo -e "  ${GREEN}2) LAB_B ${NC}"
        echo -e "  ${GREEN}3) LAB_C ${NC}"
        echo -e "  ${GREEN}4) LAB_D ${NC}"
        echo -e "  ${GREEN}5) LAB_A ${NC}"
        echo -e "  ${GREEN}6) ALL ${NC}  [ Search all DCs — slower ]"
        echo -e "  b) Back"
        echo ""
        read -p "  Select DC: " acl_dc_sel
        echo ""

        case $acl_dc_sel in
            1) acl_dc="LAB_E" ;;
            2) acl_dc="LAB_B"  ;;
            3) acl_dc="LAB_C"  ;;
            4) acl_dc="LAB_D"  ;;
            5) acl_dc="LAB_A"  ;;
            6) acl_dc=""     ;;
            b|B) continue    ;;
            *) echo -e "${RED}Invalid DC selection${NC}"; read -p "Press Enter..."; continue ;;
        esac

        echo -e "  ${BOLD}Step 2 — Traffic Details:${NC}"
        read -p "  Source IP or Subnet   (e.g. 198.19.7.0/24): " acl_src
        read -p "  Destination IP        (e.g. 198.19.20.10):     " acl_dst
        read -p "  Protocol [tcp/udp/icmp/ip] (default: tcp):   " acl_proto
        acl_proto=${acl_proto:-tcp}
        read -p "  Destination Port (e.g. 443, 22, any):        " acl_port
        acl_port=${acl_port:-any}
        echo ""

        echo -e "  ${BOLD}Step 3 — Mode:${NC}"
        echo -e "  ${CYAN}1) Check Only    ${NC}[ Offline — no changes to any device ]"
        echo -e "  ${CYAN}2) Dry Run       ${NC}[ Show exact commands that WOULD be added ]"
        echo -e "  ${CYAN}3) Generate File ${NC}[ Write playbook file only — YOU run it manually ]"
        echo -e "  b) Back"
        read -p "  Mode: " acl_mode
        echo ""

        # Build --dc flag (empty string = no filter = all DCs)
        if [ -n "$acl_dc" ]; then
            dc_flag=(--dc "$acl_dc")
        else
            dc_flag=()
        fi

        case $acl_mode in
            1)
                echo -e "${YELLOW}>>> Running offline ACL feasibility check [DC: ${acl_dc:-ALL}]...${NC}"
                python3 global_scripts/option_8_acl_automation/acl_engine.py \
                    --src "$acl_src" --dst "$acl_dst" \
                    --proto "$acl_proto" --port "$acl_port" \
                    --mode check "${dc_flag[@]}"
                ;;
            2)
                echo -e "${YELLOW}>>> Dry-run [DC: ${acl_dc:-ALL}] — no device contact...${NC}"
                python3 global_scripts/option_8_acl_automation/acl_engine.py \
                    --src "$acl_src" --dst "$acl_dst" \
                    --proto "$acl_proto" --port "$acl_port" \
                    --mode dryrun "${dc_flag[@]}"
                ;;
            3)
                echo -e "${RED}WARNING: This will generate a playbook fragment for live device push.${NC}"
                echo -e "${YELLOW}Review the generated file carefully before running it.${NC}"
                read -p "  Type YES to generate: " acl_confirm
                if [ "$acl_confirm" = "YES" ]; then
                    python3 global_scripts/option_8_acl_automation/acl_engine.py \
                        --src "$acl_src" --dst "$acl_dst" \
                        --proto "$acl_proto" --port "$acl_port" \
                        --mode implement "${dc_flag[@]}"
                else
                    echo -e "${RED}Cancelled.${NC}"
                fi
                ;;
            b|B)
                ;;
            *)
                echo -e "${RED}Invalid selection${NC}"
                ;;
        esac
        read -p "Press Enter to continue..."
    done
}
