from dataclasses import dataclass
import ipaddress
from typing import List, Optional

from core.proc_reader import read_proc_file


@dataclass
class TcpSocketEntry:
    """Representa una entrada de socket/puerto extraída de /proc/net/*."""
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
    """Convierte una IPv4 en hexadecimal little-endian (ej. '0100007F') a '127.0.0.1'."""
    if len(hex_ip) != 8:
        return hex_ip
    try:
        octets = [
            str(int(hex_ip[6:8], 16)),
            str(int(hex_ip[4:6], 16)),
            str(int(hex_ip[2:4], 16)),
            str(int(hex_ip[0:2], 16)),
        ]
        return ".".join(octets)
    except ValueError:
        return hex_ip


def _parse_hex_ipv6(hex_ip: str) -> str:
    """Convierte una IPv6 de 32 hex chars en little-endian por palabra de 32 bits a formato estándar."""
    if len(hex_ip) != 32:
        return hex_ip
    try:
        raw_bytes = bytearray()
        for word_idx in range(4):
            word_hex = hex_ip[word_idx * 8 : (word_idx + 1) * 8]
            word_val = int(word_hex, 16)
            raw_bytes.extend(word_val.to_bytes(4, byteorder="little"))
        addr = ipaddress.IPv6Address(bytes(raw_bytes))
        if addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        return str(addr)
    except ValueError:
        return hex_ip


def _parse_hex_port(hex_port: str) -> int:
    """Convierte un puerto hexadecimal (ej. '0050') a entero decimal (80)."""
    try:
        return int(hex_port, 16)
    except ValueError:
        return -1


def _parse_proc_net_sockets(proc_path: str, is_ipv6: bool = False) -> List[TcpSocketEntry]:
    """Lee y parsea entradas de sockets desde archivos estilo /proc/net/{tcp,tcp6,udp,udp6}."""
    raw = read_proc_file(proc_path)
    if not raw:
        return []

    sockets: List[TcpSocketEntry] = []
    lines = raw.splitlines()
    ip_parser = _parse_hex_ipv6 if is_ipv6 else _parse_hex_ipv4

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

        l_ip_hex, l_port_hex = local_addr.rsplit(":", 1)
        r_ip_hex, r_port_hex = remote_addr.rsplit(":", 1)

        inode: Optional[int] = int(inode_str) if inode_str.isdigit() else None
        if inode is None:
            continue

        sockets.append(
            TcpSocketEntry(
                local_ip=ip_parser(l_ip_hex),
                local_port=_parse_hex_port(l_port_hex),
                remote_ip=ip_parser(r_ip_hex),
                remote_port=_parse_hex_port(r_port_hex),
                state_hex=state_hex,
                inode=inode,
            )
        )

    return sockets


def get_tcp_sockets(proc_path: str = "/proc/net/tcp") -> List[TcpSocketEntry]:
    """Lee y parsea las conexiones/puertos TCP IPv4 desde /proc/net/tcp."""
    return _parse_proc_net_sockets(proc_path, is_ipv6=False)


def get_tcp6_sockets(proc_path: str = "/proc/net/tcp6") -> List[TcpSocketEntry]:
    """Lee y parsea las conexiones/puertos TCP IPv6 desde /proc/net/tcp6."""
    return _parse_proc_net_sockets(proc_path, is_ipv6=True)


def get_udp_sockets(proc_path: str = "/proc/net/udp") -> List[TcpSocketEntry]:
    """Lee y parsea los sockets/puertos UDP IPv4 desde /proc/net/udp."""
    return _parse_proc_net_sockets(proc_path, is_ipv6=False)


def get_udp6_sockets(proc_path: str = "/proc/net/udp6") -> List[TcpSocketEntry]:
    """Lee y parsea los sockets/puertos UDP IPv6 desde /proc/net/udp6."""
    return _parse_proc_net_sockets(proc_path, is_ipv6=True)
