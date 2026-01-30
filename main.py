from fastapi import FastAPI

# Metadados da API
app = FastAPI(
    title="NetSentry API",
    description="API de verificação de segurança de domínios e SSL.",
    version="0.1.0"
)

# Rota Raiz (GET /)
@app.get("/")
def read_root():
    """
    Health Check: Serve para saber se a API está online.
    """
    return {"status": "online", "message": "NetSentry está operacional!"}

# Rota de Teste (GET /hello/{nome})
@app.get("/hello/{name}")
def say_hello(name: str):
    """
    Endpoint de demonstração. Recebe um nome e devolve saudação.
    """
    return {"message": f"Olá, {name}! Bem-vindo à tua primeira API."}