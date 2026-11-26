from dataclasses import dataclass
from typing import List, Optional
from core.proc_reader import read_proc_file


@dataclass
class TcpSocketEntry:
    """Representa una entrada de socket/puerto extraída de /proc/net/tcp."""
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    state_hex: str
    inode: int

    @property
    def is_listening(self) -> bool:
        """0A en hexadecimal equivale a TCP_LISTEN en el kernel Linux."""
        return self.state_hex.upper() == "0A"


def _parse_hex_ipv4(hex_ip: str) -> str:
    """
    Convierte una IPv4 en hexadecimal little-endian (ej. '0100007F') a '127.0.0.1'.
    """
    if len(hex_ip) != 8:
        return hex_ip
    try:
        # En arquitecturas little-endian, los 4 bytes vienen en orden inverso
        octets = [
            str(int(hex_ip[6:8], 16)),
            str(int(hex_ip[4:6], 16)),
            str(int(hex_ip[2:4], 16)),
            str(int(hex_ip[0:2], 16)),
        ]
        return ".".join(octets)
    except ValueError:
        return hex_ip


def _parse_hex_port(hex_port: str) -> int:
    """Convierte un puerto hexadecimal (ej. '0050') a entero decimal (80)."""
    try:
        return int(hex_port, 16)
    except ValueError:
        return -1


def get_tcp_sockets(proc_path: str = "/proc/net/tcp") -> List[TcpSocketEntry]:
    """Lee y parsea las conexiones/puertos TCP desde /proc/net/tcp."""
    raw = read_proc_file(proc_path)
    if not raw:
        return []

    sockets: List[TcpSocketEntry] = []
    lines = raw.splitlines()

    # Saltar la primera línea de cabecera ('sl local_address rem_address st ...')
    for line in lines[1:]:
        parts = line.split()
        if len(parts) < 10:
            continue

        local_addr = parts[1]
        remote_addr = parts[2]
        state_hex = parts[3]
        inode_str = parts[9]

        if ":" not in local_addr or ":" not in remote_addr:
            continue

        l_ip_hex, l_port_hex = local_addr.split(":", 1)
        r_ip_hex, r_port_hex = remote_addr.split(":", 1)

        inode: Optional[int] = int(inode_str) if inode_str.isdigit() else None
        if inode is None:
            continue

        sockets.append(
            TcpSocketEntry(
                local_ip=_parse_hex_ipv4(l_ip_hex),
                local_port=_parse_hex_port(l_port_hex),
                remote_ip=_parse_hex_ipv4(r_ip_hex),
                remote_port=_parse_hex_port(r_port_hex),
                state_hex=state_hex,
                inode=inode,
            )
        )

    return sockets
