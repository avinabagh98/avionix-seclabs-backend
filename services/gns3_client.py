import os
import requests
from fastapi import HTTPException

def get_topology_data():
    base_url = os.getenv("GNS3_URL", "base_url")
    auth = (os.getenv("GNS3_USER", "admin"), os.getenv("GNS3_PASS", "password"))

    try:
        # 1. Fetch active project
        projects_res = requests.get(f"{base_url}/v2/projects", auth=auth)
        projects_res.raise_for_status()
        projects = projects_res.json()
        
        active_project = next((p for p in projects if p.get("status") == "opened"), None)
        if not active_project:
            raise HTTPException(status_code=404, detail="No active GNS3 project found.")
        
        project_id = active_project["project_id"]
        
        # 2. Fetch Nodes and Links
        nodes_res = requests.get(f"{base_url}/v2/projects/{project_id}/nodes", auth=auth)
        nodes_res.raise_for_status()
        raw_nodes = nodes_res.json()
        
        links_res = requests.get(f"{base_url}/v2/projects/{project_id}/links", auth=auth)
        links_res.raise_for_status()
        raw_links = links_res.json()
        
        # 3. Transform data
        nodes = [
            {
                "node_id": node["node_id"], 
                "name": node["name"], 
                "type": node["node_type"], 
                "status": node["status"],
                "console_port": node.get("console")
            } for node in raw_nodes
        ]
        
        links = [
            {
                "link_id": link["link_id"], 
                "endpoints": [endpoint["node_id"] for endpoint in link["nodes"]]
            } for link in raw_links
        ]
        
        return {
            "status": "success",
            "project_id": project_id,
            "project_name": active_project["name"],
            "nodes": nodes,
            "links": links
        }
    except requests.exceptions.RequestException as e:
        raise HTTPException(status_code=502, detail=f"GNS3 connection failed: {str(e)}")