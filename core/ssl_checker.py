import ssl
import socket
from datetime import datetime
from typing import Dict, Any

class SSLChecker:
    def get_certificate_details(self, hostname: str) -> Dict[str, Any]:
        """
        Conecta-se à porta 443 do host e extrai informações do certificado
        """
        context = ssl.create_default_context()
        
        # Estrutura base de resposta (falha por defeito)
        result = {
            "is_valid": False,
            "issuer": None,
            "expiry_date": None,
            "days_until_expire": None,
            "error": None
        }

        try:
            # Tenta conectar com timeout de 3 segundos (para não encravar a API)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(3.0) # Timeout manual
                
                # Conecta manualmente
                sock.connect((hostname, 443))
                
                # Wrap no socket para SSL
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    # Obtém o certificado em formato dicionário
                    cert = ssock.getpeercert()
                    
                    if not cert:
                        result["error"] = "Certificado vazio ou não encontrado."
                        return result

                    # --- Extração de Dados ---
                    
                    # 1. Quem emitiu? (Issuer)
                    # A estrutura do cert é complexa tuplas dentro de tuplas...
                    # Normalmente o 'commonName' ou 'organizationName' está algures aqui.
                    issuer_info = dict(x[0] for x in cert['issuer'])
                    result["issuer"] = issuer_info.get('organizationName') or issuer_info.get('commonName')

                    # 2. Quando expira? (notAfter)
                    # Formato padrão SSL: 'May 30 12:00:00 2025 GMT'
                    date_fmt = r'%b %d %H:%M:%S %Y %Z'
                    expiry_str = cert['notAfter']
                    expiry_date = datetime.strptime(expiry_str, date_fmt)
                    
                    # 3. Cálculos de Tempo
                    days_left = (expiry_date - datetime.utcnow()).days
                    
                    result["is_valid"] = days_left > 0
                    result["expiry_date"] = expiry_str
                    result["days_until_expire"] = days_left

        except socket.gaierror:
            result["error"] = "Domínio não encontrado (DNS Error)."
        except socket.timeout:
            result["error"] = "Conexão expirou (Timeout). Servidor em baixo?"
        except ssl.SSLError as e:
            result["error"] = f"Erro de SSL: {e}"
        except Exception as e:
            result["error"] = f"Erro inesperado: {e}"

        return result