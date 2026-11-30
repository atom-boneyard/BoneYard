import tempfile
import unittest
from pathlib import Path

from core.models import Severity
from vitalguard.health_evaluator import evaluate_system_health
from vitalguard.memory_monitor import MemorySnapshot
from vitalguard.trend_tracker import record_and_analyze_trend, save_baseline


class TestVitalGuard(unittest.TestCase):
    def test_critical_memory_health(self):
        snap = MemorySnapshot(
            mem_total_kb=2900000,
            mem_free_kb=100000,
            mem_available_kb=200000,  # ~6.9% disponible
            swap_total_kb=1000000,
            swap_free_kb=900000,
        )
        state, findings = evaluate_system_health(snap)
        self.assertEqual(state, "CRITICAL")
        self.assertTrue(any(f.severity == Severity.CRIT for f in findings))

    def test_baseline_and_trend_initial_sample(self):
        snap = MemorySnapshot(
            mem_total_kb=2900000,
            mem_free_kb=1200000,
            mem_available_kb=1500000,
            swap_total_kb=1000000,
            swap_free_kb=950000,
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            state_path = str(Path(tmpdir) / "trend_state.json")
            save_baseline(snap, state_path=state_path)
            summary, findings = record_and_analyze_trend(snap, state_path=state_path)
            self.assertEqual(summary.samples_count, 1)
            self.assertEqual(summary.direction, "initial")
            self.assertEqual(summary.baseline_delta_mb, 0.0)
            self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
