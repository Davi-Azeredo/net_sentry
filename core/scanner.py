import socket
import concurrent.futures
from typing import List

class PortScanner:
    """
    Scanner de portas usando Threads (Paralelismo).
    Mais robusto que AsyncIO em ambientes restritivos como WSL.
    """
    
    COMMON_PORTS = [
        21, 22, 23, 25, 53, 80, 110, 135, 139, 143,
        443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080
    ]

    def check_port(self, target: str, port: int) -> int | None:
        """
        Verifica uma única porta de forma síncrona (bloqueante).
        """
        try:
            # AF_INET força IPv4 (Crucial para o teu WSL)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(2.0) # 2 segundos de tolerância
                # connect_ex retorna 0 se sucesso, ou código de erro se falha
                result = s.connect_ex((target, port))
                if result == 0:
                    return port
        except:
            pass
        return None

    def scan(self, target: str) -> List[int]:
        """
        Dispara 20 threads para verificar todas as portas ao mesmo tempo.
        """
        open_ports = []
        
        # O ThreadPoolExecutor gere as threads por nós
        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as executor:
            # Cria um dicionário de {tarefa: porta}
            future_to_port = {
                executor.submit(self.check_port, target, port): port 
                for port in self.COMMON_PORTS
            }
            
            # Conforme as threads terminam, recolhemos os resultados
            for future in concurrent.futures.as_completed(future_to_port):
                port = future_to_port[future]
                try:
                    result = future.result()
                    if result:
                        open_ports.append(result)
                except Exception:
                    continue

        return sorted(open_ports)