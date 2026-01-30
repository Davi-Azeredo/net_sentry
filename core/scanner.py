import asyncio
from typing import List

class PortScanner:
    """
    Scanner de portas assíncrono (Non-blocking I/O).
    """
    
    # As portas mais comuns e perigosas (Top 20)
    COMMON_PORTS = [
        21, 22, 23, 25, 53, 80, 110, 135, 139, 143,
        443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080
    ]

    async def check_port(self, target: str, port: int) -> int | None:
        """
        Tenta conectar a uma porta específica com timeout curto.
        Retorna o número da porta se estiver aberta, ou None se fechada.
        """
        try:
            # wait_for define o limite máximo de tempo (1 segundo)
            conn = asyncio.open_connection(target, port)
            reader, writer = await asyncio.wait_for(conn, timeout=1.0)
            
            # Se chegou aqui, conectou! Fecha logo para não gastar recursos.
            writer.close()
            await writer.wait_closed()
            return port
        except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
            return None

    async def scan(self, target: str) -> List[int]:
        """
        Dispara todas as conexões simultaneamente.
        """
        tasks = []
        for port in self.COMMON_PORTS:
            tasks.append(self.check_port(target, port))
        
        # O 'gather' executa tudo ao mesmo tempo e espera pelos resultados
        results = await asyncio.gather(*tasks)
        
        # Filtra os 'None' e retorna só os números das portas abertas
        open_ports = [port for port in results if port is not None]
        return open_ports