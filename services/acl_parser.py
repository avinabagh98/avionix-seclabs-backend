import re

PORT_MAP = {"www": 80, "http": 80, "ssh": 22, "telnet": 23, "domain": 53, "https": 443}

def normalize_interface_name(name: str) -> str:
    """'f0/0.20', 'fa0/0.20', ebong 'FastEthernet0/0.20' ke ek-i standard format-e ane."""
    n = name.strip().lower()
    n = re.sub(r"^(fastethernet|fa|f)(?=\d)", "f", n)
    n = re.sub(r"^(gigabitethernet|gi|g)(?=\d)", "g", n)
    n = re.sub(r"^(ethernet|eth|e)(?=\d)", "e", n)
    return n

def _parse_address_tokens(tokens: list, idx: int):
    if idx >= len(tokens):
        return "any", "", idx
    
    token = tokens[idx]
    if token == "any":
        return "any", "", idx + 1
    elif token == "host":
        return "host", tokens[idx + 1], idx + 2
    else:
        if idx + 1 < len(tokens) and re.match(r"^\d+\.\d+\.\d+\.\d+$", tokens[idx + 1]):
            return token, tokens[idx + 1], idx + 2
        return "host", token, idx + 1

def _parse_port_tokens(tokens: list, idx: int):
    if idx + 1 < len(tokens) and tokens[idx] == "eq":
        raw_port = tokens[idx + 1].lower()
        port_num = PORT_MAP.get(raw_port, int(raw_port) if raw_port.isdigit() else None)
        return port_num, idx + 2
    return None, idx

def parse_interfaces(running_config: str) -> list:
    """Sub-interfaces, VLAN ID (dot1Q), IP, ebong ACL (in/out) extract kore."""
    interfaces = []
    blocks = re.findall(r"^interface\s+(\S+)(.*?)(?=^!|\Z)", running_config, re.MULTILINE | re.DOTALL)
    
    for intf_name, body in blocks:
        ip_match = re.search(r"ip address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)", body)
        vlan_match = re.search(r"encapsulation dot1[Qq]\s+(\d+)", body)
        acl_in = re.search(r"ip access-group\s+(\S+)\s+in", body)
        acl_out = re.search(r"ip access-group\s+(\S+)\s+out", body)
        
        interfaces.append({
            "name": intf_name,
            "short_name": normalize_interface_name(intf_name),
            "vlan_id": int(vlan_match.group(1)) if vlan_match else None,
            "ip_address": ip_match.group(1) if ip_match else None,
            "subnet_mask": ip_match.group(2) if ip_match else None,
            "acl_in": acl_in.group(1) if acl_in else None,
            "acl_out": acl_out.group(1) if acl_out else None
        })
    return interfaces

def parse_acls(acl_output: str) -> list:
    """'show ip access-lists' theke Standard ebong Extended ACL rules parse kore."""
    acls = []
    current_acl = None
    
    for line in acl_output.splitlines():
        header_match = re.match(r"^(Standard|Extended)\s+IP\s+access\s+list\s+(\S+)", line.strip())
        if header_match:
            if current_acl:
                acls.append(current_acl)
            current_acl = {
                "name": header_match.group(2),
                "type": header_match.group(1),
                "rules": []
            }
            continue
            
        if not current_acl:
            continue
            
        # Clean hit counts "(15 matches)" and Standard ACL "wildcard bits" text
        clean_line = re.sub(r"\(\d+\s+matches\)", "", line)
        clean_line = clean_line.replace("wildcard bits", "").replace(",", " ").strip()
        
        rule_match = re.match(r"^(\d+)\s+(permit|deny)\s+(.*)$", clean_line)
        if not rule_match:
            continue
            
        seq = int(rule_match.group(1))
        action = rule_match.group(2).lower()
        rest = rule_match.group(3).split()
        
        if current_acl["type"] == "Extended":
            protocol = rest[0].lower()
            src_ip, src_wc, idx = _parse_address_tokens(rest, 1)
            src_port, idx = _parse_port_tokens(rest, idx)
            dst_ip, dst_wc, idx = _parse_address_tokens(rest, idx)
            dst_port, idx = _parse_port_tokens(rest, idx)
        else:
            protocol = "ip"
            src_ip, src_wc, _ = _parse_address_tokens(rest, 0)
            dst_ip, dst_wc, src_port, dst_port = "any", "", None, None
            
        current_acl["rules"].append({
            "sequence": seq,
            "action": action,
            "protocol": protocol,
            "source": src_ip,
            "source_wildcard": src_wc,
            "source_port": src_port,
            "destination": dst_ip,
            "destination_wildcard": dst_wc,
            "destination_port": dst_port
        })
        
    if current_acl:
        acls.append(current_acl)
    return acls

def parse_vty_security(running_config: str) -> dict:
    vty_block = re.search(r"^line vty.*?(?=^!|\Z)", running_config, re.MULTILINE | re.DOTALL)
    if not vty_block:
        return {"vty_found": False, "protected": False, "access_class": None}
    
    acl_match = re.search(r"access-class\s+(\S+)\s+in", vty_block.group(0))
    return {
        "vty_found": True,
        "protected": bool(acl_match),
        "access_class": acl_match.group(1) if acl_match else None
    }