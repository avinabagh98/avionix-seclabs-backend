import os
import json
from datetime import datetime, timezone
from netmiko import ConnectHandler, NetmikoTimeoutException, NetmikoAuthenticationException
from fastapi import HTTPException
from services.acl_parser import parse_interfaces, parse_acls, parse_vty_security

CACHE_FILE = "router_cache.json"
ROUTER_CACHE = {}

def load_cache():
    global ROUTER_CACHE
    if os.path.exists(CACHE_FILE):
        with open(CACHE_FILE, "r") as f:
            ROUTER_CACHE = json.load(f)
    return ROUTER_CACHE

def save_cache():
    with open(CACHE_FILE, "w") as f:
        json.dump(ROUTER_CACHE, f, indent=2)

def get_router_ip(router_name: str) -> str:
    # Converts "R-HQ" -> env variable "R_HQ_IP"
    # env_key = f"{router_name.upper().replace('-', '_')}_IP"
    ip = os.getenv(router_name)
    if not ip:
        raise HTTPException(status_code=404, detail=f"IP not configured in .env for router '{router_name}' (Expected {env_key})")
    return ip

def sync_router_via_ssh(router_name: str) -> dict:
    host_ip = get_router_ip(router_name)
    
    device = {
        "device_type": "cisco_ios",
        "host": host_ip,
        "username": os.getenv("SSH_USER", "admin"),
        "password": os.getenv("SSH_PASS", "cisco"),
        "secret": os.getenv("SSH_SECRET", "cisco"),
        "timeout": 10,
    }
    
    try:
        with ConnectHandler(**device) as net_connect:
            net_connect.enable()
            running_cfg = net_connect.send_command("show running-config")
            acl_out = net_connect.send_command("show ip access-lists")
            
        parsed_state = {
            "router": router_name,
            "host_ip": host_ip,
            "last_synced": datetime.now(timezone.utc).isoformat(),
            "interfaces": parse_interfaces(running_cfg),
            "acls": parse_acls(acl_out),
            "vty_security": parse_vty_security(running_cfg)
        }
        
        load_cache()
        ROUTER_CACHE[router_name] = parsed_state
        save_cache()
        return parsed_state
        
    except (NetmikoTimeoutException, NetmikoAuthenticationException) as e:
        raise HTTPException(status_code=502, detail=f"SSH failed for {router_name} ({host_ip}): {str(e)}")

def get_cached_router_state(router_name: str) -> dict:
    load_cache()
    if router_name not in ROUTER_CACHE:
        raise HTTPException(
            status_code=404, 
            detail=f"No cached state for '{router_name}'. Call POST /api/router/{router_name}/sync first."
        )
    return ROUTER_CACHE[router_name]