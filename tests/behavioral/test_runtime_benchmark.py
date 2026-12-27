"""Validate performance fixture parity without timing-sensitive test assertions."""
import unittest

from scripts.behavioral_engine import MAX_EVENTS
from scripts.benchmark_behavioral_runtime import benchmark


class RuntimeBenchmarkTests(unittest.TestCase):
    def test_small_workload_has_expected_reviewed_outputs(self):
        report = benchmark(32, 1)
        self.assertEqual(report["validation_scope"], "synthetic_local")
        self.assertEqual(report["parity"], "passed")
        self.assertEqual(report["workload"]["findings"], 16)
        self.assertEqual(report["workload"]["event_windows"], 16)
        self.assertEqual(set(report["phases"]),
                         {"batch", "fit", "snapshot_store", "snapshot_replay", "event_time"})
        for measurement in report["phases"].values():
            self.assertGreaterEqual(measurement["max_seconds"], measurement["median_seconds"])

    def test_rejects_inputs_outside_bounded_envelope(self):
        for count, repetitions in ((31, 1), (MAX_EVENTS + 1, 1), (32, 0), (32, 11)):
            with self.subTest(count=count, repetitions=repetitions), self.assertRaises(ValueError):
                benchmark(count, repetitions)
