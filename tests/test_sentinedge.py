import tempfile
import unittest
from pathlib import Path

from sentinedge.socket_auditor import _parse_hex_ipv4, _parse_hex_port, get_tcp_sockets


class TestSentinelEdge(unittest.TestCase):
    def test_parse_hex_ipv4_and_port(self):
        # 127.0.0.1 en little-endian hex es 0100007F; puerto 0050 hex es 80
        self.assertEqual(_parse_hex_ipv4("0100007F"), "127.0.0.1")
        self.assertEqual(_parse_hex_port("0050"), 80)

    def test_get_tcp_sockets_from_sample_file(self):
        sample_content = (
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
            "   0: 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0\n"
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            tcp_file = Path(tmpdir) / "tcp"
            tcp_file.write_text(sample_content, encoding="utf-8")
            sockets = get_tcp_sockets(proc_path=str(tcp_file))
            self.assertEqual(len(sockets), 1)
            self.assertEqual(sockets[0].local_ip, "127.0.0.1")
            self.assertEqual(sockets[0].local_port, 80)


if __name__ == "__main__":
    unittest.main()
