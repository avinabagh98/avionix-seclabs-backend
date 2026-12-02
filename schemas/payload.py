from pydantic import BaseModel
from typing import Optional

class SimulatorRequest(BaseModel):
    router: str
    interface: str
    direction: str  # "in" ba "out"
    source_ip: str
    destination_ip: str
    protocol: str  # "ip", "tcp", "udp", "icmp"
    source_port: Optional[int] = None
    destination_port: Optional[int] = None