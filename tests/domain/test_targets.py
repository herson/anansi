import unittest

from domain.targets import CompletedScan, TargetSummary, summarise_targets


def scan(id_, target="10.0.0.0/24"):
    return CompletedScan(id_, target, f"2026-11-{id_:02d}T02:00:00+00:00")


class TestSummariseTargets(unittest.TestCase):

    def test_one_row_per_network_however_its_target_was_written(self):
        rows = summarise_targets([scan(1, "10.0.0.7/24"), scan(2, "10.0.0.0/24"), scan(3, "192.168.1.1")])
        self.assertEqual([r.target for r in rows], ["192.168.1.1", "10.0.0.0/24"])

    def test_each_row_names_its_latest_scan_and_counts_every_scan(self):
        rows = summarise_targets([scan(5), scan(2), scan(9, "10.0.1.0/24"), scan(7)])
        self.assertEqual(rows, [
            TargetSummary("10.0.1.0/24", latest_scan_id=9, last_completed=scan(9).completed_at, completed_scans=1),
            TargetSummary("10.0.0.0/24", latest_scan_id=7, last_completed=scan(7).completed_at, completed_scans=3),
        ])

    def test_latest_means_highest_id_whatever_the_order_given(self):
        rows = summarise_targets([scan(8, "10.0.0.8/24"), scan(3, "10.0.0.3/24")])
        self.assertEqual((rows[0].latest_scan_id, rows[0].target), (8, "10.0.0.8/24"))

    def test_rows_are_ordered_newest_scanned_first(self):
        rows = summarise_targets([scan(1, "10.0.1.1"), scan(4, "10.0.4.4"), scan(2, "10.0.2.2")])
        self.assertEqual([r.latest_scan_id for r in rows], [4, 2, 1])

    def test_no_scans_no_rows(self):
        self.assertEqual(summarise_targets([]), [])


if __name__ == "__main__":
    unittest.main()
