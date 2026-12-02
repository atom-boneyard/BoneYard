import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core.models import Finding, Severity
from main import _build_synergy_correlations
from sentinedge.service_scanner import audit_network_services
from sentinedge.socket_auditor import (
    _parse_hex_ipv6,
    get_tcp6_sockets,
    get_udp6_sockets,
    get_udp_sockets,
)
from vitalguard.cpu_monitor import get_cpu_load_snapshot
from vitalguard.disk_monitor import get_disk_mounts


class TestExpandedCoverage(unittest.TestCase):
    def test_ipv6_parsing_and_sockets(self):
        loopback_hex = "00000000000000000000000001000000"
        self.assertEqual(_parse_hex_ipv6(loopback_hex), "::1")

        v4_mapped_hex = "0000000000000000FFFF00000100007F"
        self.assertEqual(_parse_hex_ipv6(v4_mapped_hex), "127.0.0.1")

        sample_ipv6 = (
            "  sl  local_address                         rem_address                           st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
            f"   0: {loopback_hex}:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 98765 1 0000000000000000 100 0 0 10 0\n"
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            tcp6_file = Path(tmpdir) / "tcp6"
            tcp6_file.write_text(sample_ipv6, encoding="utf-8")
            sockets = get_tcp6_sockets(proc_path=str(tcp6_file))
            self.assertEqual(len(sockets), 1)
            self.assertEqual(sockets[0].local_ip, "::1")
            self.assertEqual(sockets[0].local_port, 8080)
            self.assertEqual(sockets[0].inode, 98765)

    def test_udp_and_udp6_sockets_and_service_audit(self):
        udp_line = (
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n"
            "   0: 00000000:A601 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 41372 2 0000000000000000 0\n"
        )
        udp6_line = (
            "  sl  local_address                         rem_address                           st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n"
            "   0: 00000000000000000000000000000000:B678 00000000000000000000000000000000:0000 07 00000000:00000000 00:000000 00000000  1000        0 33028 2 0000000000000000 0\n"
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            udp_path = Path(tmpdir) / "udp"
            udp6_path = Path(tmpdir) / "udp6"
            udp_path.write_text(udp_line, encoding="utf-8")
            udp6_path.write_text(udp6_line, encoding="utf-8")

            udp_socks = get_udp_sockets(proc_path=str(udp_path))
            udp6_socks = get_udp6_sockets(proc_path=str(udp6_path))
            self.assertEqual(udp_socks[0].local_port, 42497)
            self.assertEqual(udp6_socks[0].local_port, 46712)

            inode_map = {41372: 777, 33028: 777}
            with patch("sentinedge.service_scanner.map_inodes_to_pids", return_value=inode_map):
                findings = audit_network_services(
                    tcp_sockets=[],
                    tcp6_sockets=[],
                    udp_sockets=udp_socks,
                    udp6_sockets=udp6_socks,
                )
            self.assertTrue(any(f.pid == 777 and f.severity == Severity.WARN for f in findings))

    def test_cpu_and_disk_monitors(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            loadavg_file = Path(tmpdir) / "loadavg"
            loadavg_file.write_text("1.50 1.25 1.00 1/120 4321\n", encoding="utf-8")
            snap = get_cpu_load_snapshot(proc_path=str(loadavg_file))
            self.assertIsNotNone(snap)
            expected_cores = os.cpu_count() or 1
            self.assertEqual(snap.cpu_count, expected_cores)
            self.assertAlmostEqual(snap.load_per_core_1m, 1.50 / expected_cores)

            mounts_file = Path(tmpdir) / "mounts"
            mounts_file.write_text(
                "proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n"
                "/dev/sda1 / ext4 rw,relatime 0 0\n",
                encoding="utf-8",
            )
            with patch("vitalguard.disk_monitor.os.statvfs") as mock_statvfs:
                mock_statvfs.return_value.f_frsize = 4096
                mock_statvfs.return_value.f_blocks = 1000
                mock_statvfs.return_value.f_bavail = 500
                mounts = get_disk_mounts(proc_mounts_path=str(mounts_file))
            self.assertEqual(len(mounts), 1)
            self.assertEqual(mounts[0].mountpoint, "/")
            self.assertAlmostEqual(mounts[0].used_percent, 50.0)

    def test_synergy_correlation_shared_pid(self):
        vital_findings = [
            Finding(
                source="vitalguard",
                severity=Severity.INFO,
                title="top rss",
                detail="top rss",
                pid=522,
                metric_value=320.0,
            )
        ]
        net_findings = [
            Finding(
                source="sentinedge",
                severity=Severity.WARN,
                title="udp6 port",
                detail="udp6 port",
                pid=522,
            )
        ]

        corr_findings = _build_synergy_correlations(
            state="CRITICAL",
            vital_findings=vital_findings,
            net_findings=net_findings,
        )
        self.assertEqual(len(corr_findings), 2)
        self.assertEqual(corr_findings[0].source, "synergy")
        self.assertEqual(corr_findings[0].severity, Severity.CRIT)
        self.assertEqual(corr_findings[0].pid, 522)
        self.assertIn("pid-overlap", corr_findings[0].tags)
        self.assertIn("system-pressure", corr_findings[1].tags)


if __name__ == "__main__":
    unittest.main()
