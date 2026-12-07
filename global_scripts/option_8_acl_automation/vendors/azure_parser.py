"""
azure_parser.py — Azure Firewall / NSG Text → JSON Parsers
===========================================================
Parses Azure firewall and NSG data from cache files.

Azure cache files may be:
  - JSON exports from Azure CLI / REST API (preferred)
  - Plain text from 'az network' commands

Covers:
  - Azure Firewall: Network Rule Collections (priority-ordered)
  - Azure Firewall: NAT Rule Collections (DNAT pre-translation)
  - NSG: Inbound/Outbound rules at subnet and NIC level
  - Route Tables: for path resolution (UDR — User Defined Routes)
  - Service Tag resolution (Internet, VirtualNetwork, etc.)

Note: Application Rule Collections (FQDN-based) cannot be verified
offline. Engine will flag these as requiring manual portal verification.
"""

import re
import json
import ipaddress
from typing import Optional


# =============================================================================
# KNOWN AZURE SERVICE TAGS → CIDR APPROXIMATIONS
# For offline use only — actual tags are dynamic. Flag in report.
# =============================================================================
SERVICE_TAG_CIDRS = {
    "Internet":            ["0.0.0.0/0"],           # Approximate — flag in report
    "VirtualNetwork":      ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
    "AzureLoadBalancer":   ["168.63.129.16/32"],
    "AzureCloud":          ["0.0.0.0/0"],            # Large range — flag in report
    "*":                   ["0.0.0.0/0"],
}


def resolve_service_tag(tag: str) -> tuple:
    """
    Resolve an Azure service tag to approximate CIDRs.
    Returns: (cidrs_list, is_approximate)
    """
    tag_clean = tag.strip()
    if tag_clean in SERVICE_TAG_CIDRS:
        is_approx = tag_clean in ("Internet", "AzureCloud", "*", "VirtualNetwork")
        return SERVICE_TAG_CIDRS[tag_clean], is_approx
    # Try as plain CIDR
    try:
        net = ipaddress.ip_network(tag_clean, strict=False)
        return [str(net)], False
    except ValueError:
        pass
    return [tag_clean], True   # Unknown tag — return as-is, flag as approximate


# =============================================================================
# NSG PARSER
# =============================================================================

def parse_nsg_rules(nsg_data: str) -> dict:
    """
    Parse NSG rules from JSON export (azure CLI: az network nsg show) or
    structured text.

    Returns:
        {
          "name": "nsg-inside-subnet",
          "inbound": [
            { "priority": 100, "name": "Allow-HTTPS", "access": "Allow",
              "protocol": "Tcp", "src_prefix": "198.19.8.0/16",
              "dst_prefix": "198.19.6.100/32", "dst_port": "443",
              "direction": "Inbound", "is_default": False },
            ...
            { "priority": 65000, "name": "DenyAllInBound",
              "access": "Deny", "protocol": "*",
              "src_prefix": "*", "dst_prefix": "*",
              "dst_port": "*", "direction": "Inbound", "is_default": True }
          ],
          "outbound": [ ... ]
        }
    """
    # Try JSON parse first
    try:
        data = json.loads(nsg_data)
        return _parse_nsg_from_json(data)
    except (json.JSONDecodeError, TypeError):
        pass

    # Fallback: basic text parsing
    return _parse_nsg_from_text(nsg_data)


def _parse_nsg_from_json(data: dict) -> dict:
    """Parse NSG from Azure CLI JSON format."""
    nsg_name    = data.get("name", "unknown-nsg")
    inbound     = []
    outbound    = []

    all_rules = (
        data.get("securityRules", []) +
        data.get("defaultSecurityRules", [])
    )

    for rule in all_rules:
        props = rule.get("properties", rule)   # Handle both flattened and nested
        direction = props.get("direction", "Inbound")
        is_default = rule.get("name", "").startswith("Default") or \
                     props.get("priority", 0) >= 65000

        entry = {
            "priority":    props.get("priority", 9999),
            "name":        rule.get("name", ""),
            "access":      props.get("access", "Deny"),
            "protocol":    props.get("protocol", "*"),
            "src_prefix":  props.get("sourceAddressPrefix", "*"),
            "src_prefixes":props.get("sourceAddressPrefixes", []),
            "dst_prefix":  props.get("destinationAddressPrefix", "*"),
            "dst_prefixes":props.get("destinationAddressPrefixes", []),
            "src_port":    props.get("sourcePortRange", "*"),
            "dst_port":    props.get("destinationPortRange", "*"),
            "dst_ports":   props.get("destinationPortRanges", []),
            "direction":   direction,
            "is_default":  is_default
        }
        if direction == "Inbound":
            inbound.append(entry)
        else:
            outbound.append(entry)

    inbound.sort(key=lambda r: r["priority"])
    outbound.sort(key=lambda r: r["priority"])

    return {"name": nsg_name, "inbound": inbound, "outbound": outbound}


def _parse_nsg_from_text(text: str) -> dict:
    """Minimal text fallback parser for NSG data."""
    return {
        "name":     "unknown-nsg",
        "inbound":  [],
        "outbound": [],
        "_parse_error": "Could not parse NSG data as JSON. Ensure az network nsg show --output json."
    }


# =============================================================================
# AZURE FIREWALL — NETWORK RULE COLLECTIONS
# =============================================================================

def parse_azure_fw_network_rules(fw_data: str) -> list:
    """
    Parse Azure Firewall network rule collections from JSON export.
    (az network firewall show / az network firewall network-rule list)

    Returns list of rule collections, each with rules, sorted by priority ascending:
        [
          {
            "collection_name": "allow-internal",
            "priority": 100,
            "action": "Allow",
            "rules": [
              { "name": "allow-https", "protocols": ["TCP"],
                "src_addresses": ["198.19.8.0/16"],
                "dst_addresses": ["198.19.6.100/32"],
                "dst_ports": ["443"] }
            ]
          },
          ...
        ]
    """
    try:
        data = json.loads(fw_data)
    except (json.JSONDecodeError, TypeError):
        return []

    collections = []

    # Handle both direct list and nested under networkRuleCollections
    rule_collections = (
        data if isinstance(data, list) else
        data.get("networkRuleCollections", []) or
        data.get("properties", {}).get("networkRuleCollections", [])
    )

    for coll in rule_collections:
        props  = coll.get("properties", coll)
        action = props.get("action", {})
        if isinstance(action, dict):
            action = action.get("type", "Deny")

        rules = []
        for rule in props.get("rules", []):
            rprops = rule.get("properties", rule)
            rules.append({
                "name":          rule.get("name", ""),
                "protocols":     rprops.get("protocols", ["Any"]),
                "src_addresses": rprops.get("sourceAddresses", []),
                "dst_addresses": rprops.get("destinationAddresses", []),
                "dst_ports":     rprops.get("destinationPorts", [])
            })

        collections.append({
            "collection_name": coll.get("name", ""),
            "priority":        props.get("priority", 9999),
            "action":          action,
            "rules":           rules
        })

    collections.sort(key=lambda c: c["priority"])
    return collections


# =============================================================================
# AZURE FIREWALL — NAT RULE COLLECTIONS (DNAT pre-translation)
# =============================================================================

def parse_azure_fw_nat_rules(fw_data: str) -> list:
    """
    Parse Azure Firewall NAT (DNAT) rule collections for destination pre-translation.

    Returns list of DNAT mappings:
        [
          { "collection_name": "dnat-inbound", "priority": 50,
            "rule_name": "dnat-webserver",
            "dst_address": "203.0.113.10",  ← external/public IP
            "dst_port": "443",
            "translated_address": "198.19.6.100",  ← real internal IP
            "translated_port": "443" }
        ]
    """
    try:
        data = json.loads(fw_data)
    except (json.JSONDecodeError, TypeError):
        return []

    mappings = []
    nat_collections = (
        data if isinstance(data, list) else
        data.get("natRuleCollections", []) or
        data.get("properties", {}).get("natRuleCollections", [])
    )

    for coll in nat_collections:
        props    = coll.get("properties", coll)
        coll_name = coll.get("name", "")
        priority  = props.get("priority", 9999)
        for rule in props.get("rules", []):
            rprops = rule.get("properties", rule)
            for dst_addr in rprops.get("destinationAddresses", [""]):
                for dst_port in rprops.get("destinationPorts", [""]):
                    mappings.append({
                        "collection_name":   coll_name,
                        "priority":          priority,
                        "rule_name":         rule.get("name", ""),
                        "dst_address":       dst_addr,
                        "dst_port":          dst_port,
                        "translated_address":rprops.get("translatedAddress", ""),
                        "translated_port":   rprops.get("translatedPort", dst_port)
                    })

    mappings.sort(key=lambda m: m["priority"])
    return mappings


# =============================================================================
# ROUTE TABLE PARSER (UDR — User Defined Routes)
# =============================================================================

def parse_route_table(route_data: str) -> list:
    """
    Parse Azure route table from JSON export (az network route-table show).

    Returns sorted list (longest prefix first):
        [
          { "prefix": "198.19.6.0/24", "next_hop_type": "VnetLocal",
            "next_hop_ip": None, "prefix_len": 24 },
          { "prefix": "0.0.0.0/0",    "next_hop_type": "VirtualAppliance",
            "next_hop_ip": "198.19.10.4", "prefix_len": 0 },
        ]
    Next hop types:
      "VnetLocal"         → stays in VNet, only NSG applies
      "VirtualAppliance"  → goes through Azure Firewall (next_hop_ip = FW IP)
      "Internet"          → exits to internet
      "None"              → traffic dropped
    """
    try:
        data = json.loads(route_data)
    except (json.JSONDecodeError, TypeError):
        return []

    routes = []
    route_list = (
        data if isinstance(data, list) else
        data.get("routes", []) or
        data.get("properties", {}).get("routes", [])
    )

    for route in route_list:
        props  = route.get("properties", route)
        prefix = props.get("addressPrefix", "")
        try:
            net = ipaddress.ip_network(prefix, strict=False)
            prefix_str = str(net)
            prefix_len = net.prefixlen
        except ValueError:
            prefix_str = prefix
            prefix_len = 0

        routes.append({
            "prefix":        prefix_str,
            "next_hop_type": props.get("nextHopType", "VnetLocal"),
            "next_hop_ip":   props.get("nextHopIpAddress") or None,
            "prefix_len":    prefix_len
        })

    # Add implicit VnetLocal default if no 0.0.0.0/0 present
    has_default = any(r["prefix"] == "0.0.0.0/0" for r in routes)
    if not has_default:
        routes.append({
            "prefix":        "0.0.0.0/0",
            "next_hop_type": "VnetLocal",
            "next_hop_ip":   None,
            "prefix_len":    0
        })

    routes.sort(key=lambda r: r["prefix_len"], reverse=True)
    return routes
