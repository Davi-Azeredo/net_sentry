import os
import asyncio
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Security, Request, Depends
from fastapi.security import APIKeyHeader
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

# Importar lógica
from core.ssl_checker import SSLChecker
from core.scanner import PortScanner
from models.schemas import SecurityReport, SSLData

# 1. Carregar variáveis de ambiente
load_dotenv()

# 2. Configurar Rate Limiter (Anti-DDoS)
# Usa o IP de quem chama para contar os pedidos
limiter = Limiter(key_func=get_remote_address)

# 3. Configuração de Segurança da API
RAPID_SECRET = os.getenv("RAPID_API_SECRET")
# Define que esperamos um header chamado 'X-RapidAPI-Proxy-Secret'
api_key_header = APIKeyHeader(name="X-RapidAPI-Proxy-Secret", auto_error=False)

async def verify_rapidapi_token(api_key: str = Security(api_key_header)):
    """
    Função Guardiã: Verifica se o pedido vem mesmo do RapidAPI.
    Se estivermos em modo 'dev', permitimos passar sem chave para testes locais.
    """
    if os.getenv("ENV") == "dev":
        return True
        
    if api_key != RAPID_SECRET:
        raise HTTPException(
            status_code=403, 
            detail="Acesso Negado: Pedido não autorizado pelo Gateway."
        )
    return True

# 4. Inicializar App (Sem docs em produção para camuflagem)
app = FastAPI(
    title="NetSentry",
    docs_url=None if os.getenv("ENV") == "prod" else "/docs",
    redoc_url=None if os.getenv("ENV") == "prod" else "/redoc"
)

# Registar o handler de erro do Rate Limit
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# Instanciar ferramentas
ssl_checker = SSLChecker()
port_scanner = PortScanner()

@app.get("/")
def read_root():
    return {"status": "System Operational"}

@app.post("/analyze", response_model=SecurityReport)
@limiter.limit("5/minute") # Limite Físico: Máximo 5 scans por minuto por IP
async def analyze_domain(
    request: Request, 
    payload: dict, # Recebe JSON: {"domain": "google.com"}
    authorized: bool = Depends(verify_rapidapi_token) # Injeta a segurança
):
    """
    Scan completo: SSL + Portas.
    Protegido por Autenticação e Rate Limit.
    """
    domain_raw = payload.get("domain", "")
    if not domain_raw:
        raise HTTPException(status_code=400, detail="Domain required")

    # Limpeza
    clean_domain = domain_raw.replace("https://", "").replace("http://", "").split("/")[0]

    # --- Execução Paralela (SSL + Port Scan) ---
    # O SSL Checker é síncrono (bloqueante), então corremos num thread separado
    # O Port Scanner já é assíncrono
    
    # --- Execução Paralela (SSL + Port Scan) ---
    loop = asyncio.get_event_loop()
    
    # run_in_executor envia funções pesadas para threads separadas para não travar a API
    future_ssl = loop.run_in_executor(None, ssl_checker.get_certificate_details, clean_domain)
    # AQUI MUDOU: O scanner.scan agora corre num executor também
    future_ports = loop.run_in_executor(None, port_scanner.scan, clean_domain)

    # Esperamos pelos dois resultados
    ssl_result, open_ports = await asyncio.gather(future_ssl, future_ports)

    # Monta relatório
    from datetime import datetime
    return SecurityReport(
        domain=clean_domain,
        scan_date=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        ssl_info=SSLData(**ssl_result),
        open_ports=open_ports
    )