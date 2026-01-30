import os
import socket
import asyncio
import logging
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Security, Request, Depends, Body
from fastapi.security import APIKeyHeader
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from datetime import datetime

# imports dos modulos internoss
from core.ssl_checker import SSLChecker
from core.scanner import PortScanner
from models.schemas import SecurityReport, SSLData

# carrega variaveis de ambiente (.env)
load_dotenv()

# config de logs para rastreabilidade
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("NetSentry")

# inicializa rate limiter usando ip do cliente
limiter = Limiter(key_func=get_remote_address)

# configs de seguranca e chaves
RAPID_SECRET = os.getenv("RAPID_API_SECRET")
api_key_header = APIKeyHeader(name="X-RapidAPI-Proxy-Secret", auto_error=False)

# instanciando as ferramentas de scan
ssl_checker = SSLChecker()
port_scanner = PortScanner()

def validate_target(domain: str):
    """
    Valida se o domínio alvo é seguro.
    Logica atualizada: Tokenização para bloquear 'gov' em qualquer lugar (ex: gov.br, gov.pt).
    """
    # normaliza
    d = domain.lower().strip()
    
    # remove ponto final se houver (ex: google.com.)
    if d.endswith('.'):
        d = d[:-1]

    # --- 1. BLOQUEIO POR PALAVRAS-CHAVE (TOKENIZAÇÃO) ---
    # separa o dominio em partes: 'planalto.gov.br' -> ['planalto', 'gov', 'br']
    parts = d.split('.')
    
    # lista de palavras que, se aparecerem isoladas, indicam site sensivel
    # 'gov' pega gov.br, gov.pt, usa.gov
    # 'mil' pega mil.br, army.mil
    # 'gob' e 'gouv' sao variantes em espanhol/frances
    forbidden_tokens = {'gov', 'mil', 'gob', 'gouv', 'edu'}
    
    # intersecao de conjuntos: se tiver alguma palavra proibida nas partes do dominio
    if not forbidden_tokens.isdisjoint(parts):
        raise HTTPException(
            status_code=400, 
            detail="alvo proibido: sites governamentais/militares detectados."
        )

    # --- 2. PROTECAO SSRF (IGUAL A ANTERIOR) ---
    if d in ['localhost', '127.0.0.1', '0.0.0.0']:
        raise HTTPException(status_code=400, detail="alvo invalido.")

    try:
        ip = socket.gethostbyname(d)
        if ip.startswith("10.") or ip.startswith("192.168.") or \
           (ip.startswith("172.") and 16 <= int(ip.split('.')[1]) <= 31):
            raise HTTPException(status_code=400, detail="proibido escanear ips internos.")
    except socket.gaierror:
        pass
    
async def verify_rapidapi_token(api_key: str = Security(api_key_header)):
    """
    Verifica a autenticidade do pedido através do cabeçalho de segurança.
    Em produção, rejeita qualquer pedido que não venha do Proxy RapidAPI.

    Args:
        api_key (str): O token recebido no header 'X-RapidAPI-Proxy-Secret'.

    Returns:
        bool: True se autorizado.

    Raises:
        HTTPException(403): Se o token for inválido ou ausente.
    """
    # modo dev libera tudo pra facilitar testes
    if os.getenv("ENV") == "dev":
        return True
        
    # validacao estrita em prod
    if api_key != RAPID_SECRET:
        logger.warning("tentativa de acesso nao autorizado detectada.")
        raise HTTPException(
            status_code=403, 
            detail="acesso negado: fale com o rapidapi."
        )
    return True

# setup da app fastapi
# oculta docs em prod pra nao dar info pra hacker
app = FastAPI(
    title="NetSentry",
    description="API de análise de segurança para monitorização de SSL e Portas.",
    version="1.0.0",
    docs_url=None if os.getenv("ENV") == "prod" else "/docs",
    redoc_url=None if os.getenv("ENV") == "prod" else "/redoc"
)

# registra handler para erros de limite de requisicoes
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

@app.get("/")
def read_root():
    """
    Health Check simples para verificar se a API está online.
    """
    return {"status": "system operational", "msg": "use o endpoint /analyze"}

@app.post("/analyze", response_model=SecurityReport)
@limiter.limit("5/minute")
async def analyze_domain(
    request: Request,
    payload: dict = Body(..., example={"domain": "google.com"}),
    authorized: bool = Depends(verify_rapidapi_token)
):
    """
    Executa uma análise de segurança completa no domínio alvo.
    
    Realiza:
    1. Verificação de validade e expiração do certificado SSL/TLS.
    2. Scan de portas TCP comuns (Multithreaded).

    Args:
        request (Request): Objeto da requisição (usado para logs e rate limit).
        payload (dict): JSON contendo o campo 'domain'.
        authorized (bool): Dependência de segurança (token check).

    Returns:
        SecurityReport: Objeto JSON com dados do SSL e lista de portas abertas.
    """
    domain_raw = payload.get("domain", "")
    if not domain_raw:
        raise HTTPException(status_code=400, detail="domain is required")

    # limpeza: remove http/https e paths extras
    clean_domain = domain_raw.replace("https://", "").replace("http://", "").split("/")[0]

    # roda validacao de seguranca (blacklists)
    validate_target(clean_domain)

    # loga id do usuario pra auditoria forense
    user_id = request.headers.get("X-RapidAPI-User", "Unknown")
    logger.info(f"user: {user_id} | target: {clean_domain}")

    # --- execucao paralela (threads) ---
    loop = asyncio.get_event_loop()
    
    # manda as funcoes pesadas pro executor pra nao travar a api
    future_ssl = loop.run_in_executor(None, ssl_checker.get_certificate_details, clean_domain)
    future_ports = loop.run_in_executor(None, port_scanner.scan, clean_domain)

    # aguarda ambos terminarem
    ssl_result, open_ports = await asyncio.gather(future_ssl, future_ports)

    return SecurityReport(
        domain=clean_domain,
        scan_date=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        ssl_info=SSLData(**ssl_result),
        open_ports=open_ports
    )