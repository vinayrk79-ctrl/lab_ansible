import argparse
import re
import sys

def sanitize_asa(config):
    # Passwords and secrets
    config = re.sub(r'(username\s+\S+\s+password\s+)(?:\S+|\d\s+\S+)(.*)', r'\1<REMOVED_BY_BACKUP>\2', config, flags=re.IGNORECASE)
    config = re.sub(r'(enable\s+password\s+)(?:\S+|\d\s+\S+)(.*)', r'\1<REMOVED_BY_BACKUP>\2', config, flags=re.IGNORECASE)
    config = re.sub(r'(crypto\s+ikev1\s+pre-shared-key\s+)\S+', r'\1<REMOVED_BY_BACKUP>', config, flags=re.IGNORECASE)
    config = re.sub(r'(crypto\s+ikev2.*pre-shared-key\s+)\S+', r'\1<REMOVED_BY_BACKUP>', config, flags=re.IGNORECASE)
    config = re.sub(r'(snmp-server\s+community\s+)\S+', r'\1<REMOVED_BY_BACKUP>', config, flags=re.IGNORECASE)
    config = re.sub(r'(ospf\s+message-digest-key\s+\d+\s+md5\s+)\S+', r'\1<REMOVED_BY_BACKUP>', config, flags=re.IGNORECASE)
    config = re.sub(r'(neighbor\s+\S+\s+password\s+)\S+', r'\1<REMOVED_BY_BACKUP>', config, flags=re.IGNORECASE)
    config = re.sub(r'(aaa-server\s+\S+\s+\(?host\)?\s+\S+\s+key\s+)\S+', r'\1<REMOVED_BY_BACKUP>', config, flags=re.IGNORECASE)
    config = re.sub(r'(isakmp\s+key\s+)\S+', r'\1<REMOVED_BY_BACKUP>', config, flags=re.IGNORECASE)
    config = re.sub(r'(snmp-server\s+user\s+\S+\s+\S+\s+v3\s+).*', r'\1<REMOVED_BY_BACKUP>', config, flags=re.IGNORECASE)
    
    # Multiline certificates (Block-based removal for all certs in a chain)
    config = re.sub(
        r'(^\s*certificate\s+[^\n]*(?:\n|$))(.*?)(^\s*quit\s*(?:\n|$))',
        r'\1    <CERTIFICATE_REMOVED_BY_BACKUP>\n\3',
        config,
        flags=re.MULTILINE | re.DOTALL | re.IGNORECASE
    )
    return config

def sanitize_fortinet(config):
    # Fortinet encrypts almost all secrets with 'ENC ' followed by base64
    config = re.sub(r'(set\s+(?:password|preshared-key|private-key|md5-key|auth-password|ipsec-preshared-key)\s+ENC\s+)\S+', r'\1<REMOVED_BY_BACKUP>', config, flags=re.IGNORECASE)
    # Catch any other random ENC secrets just in case
    config = re.sub(r'(set\s+\S+\s+ENC\s+)\S+', r'\1<REMOVED_BY_BACKUP>', config, flags=re.IGNORECASE)
    # Catch SNMPv3 specific keys
    config = re.sub(r'(set\s+(?:auth-pwd|priv-pwd)\s+)(?:ENC\s+)?\S+', r'\1<REMOVED_BY_BACKUP>', config, flags=re.IGNORECASE)
    
    # Multiline certificates in Fortinet
    cert_pattern = re.compile(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', re.MULTILINE | re.DOTALL)
    config = cert_pattern.sub(r'<CERTIFICATE_REMOVED_BY_BACKUP>', config)
    return config

def sanitize_junos(config):
    # Match any $type$ hash ($1$, $5$, $6$, $8$, $9$)
    config = re.sub(r'(secret\s+)"\$[0-9]+\$[^"]+"', r'\1"<REMOVED_BY_BACKUP>"', config, flags=re.IGNORECASE)
    config = re.sub(r'((?:authentication-key|authentication-password|privacy-password|privacy-key|encrypted-password)\s+)"\$[0-9]+\$[^"]+"', r'\1"<REMOVED_BY_BACKUP>"', config, flags=re.IGNORECASE)
    config = re.sub(r'(community\s+)"[^"]+"', r'\1"<REMOVED_BY_BACKUP>"', config, flags=re.IGNORECASE)
    return config

def main():
    parser = argparse.ArgumentParser(description="Sanitize Firewall Configurations")
    parser.add_argument('--os-type', required=True, choices=['asa', 'fortinet', 'junos'], help="OS Type of the firewall")
    parser.add_argument('--input', required=True, help="Input raw config file")
    parser.add_argument('--output', required=True, help="Output sanitized config file")
    
    args = parser.parse_args()
    
    try:
        with open(args.input, 'r', encoding='utf-8') as f:
            config = f.read()
    except Exception as e:
        print(f"Error reading input file: {e}")
        sys.exit(1)
        
    if args.os_type == 'asa':
        clean_config = sanitize_asa(config)
    elif args.os_type == 'fortinet':
        clean_config = sanitize_fortinet(config)
    elif args.os_type == 'junos':
        clean_config = sanitize_junos(config)
    else:
        clean_config = config
        
    try:
        with open(args.output, 'w', encoding='utf-8') as f:
            f.write(clean_config)
    except Exception as e:
        print(f"Error writing output file: {e}")
        sys.exit(1)

if __name__ == '__main__':
    main()
