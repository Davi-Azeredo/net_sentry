from pydantic import BaseModel
from typing import Optional

# Modelo para a resposta do SSL
class SSLData(BaseModel):
    is_valid: bool
    issuer: Optional[str] = "Unknown"
    expiry_date: Optional[str] = None
    days_until_expire: Optional[int] = None
    error: Optional[str] = None

# Modelo final da resposta da API
class SecurityReport(BaseModel):
    domain: str
    scan_date: str
    ssl_info: SSLData
    open_ports: List[int] = []