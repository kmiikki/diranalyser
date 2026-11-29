"""Numeric scales for Storage charts, independent of Qt and scan data."""

import math
import unittest

from diranalyser_core.chart_axis import linear_axis, logarithmic_axis, size_axis, tick_text


class NumericScales(unittest.TestCase):
    def test_si_iec_and_explicit_units(self):
        self.assertEqual(size_axis(1_100_000, "SI"), ("MB", 1_000_000))
        self.assertEqual(size_axis(1_000_000, "IEC"), ("KiB", 1024))
        self.assertEqual(size_axis(1_100_000, "IEC"), ("MiB", 1 << 20))
        self.assertEqual(size_axis(0, "IEC"), ("B", 1))
        self.assertEqual(size_axis(1_100_000, "GiB"), ("GiB", 1 << 30))
        self.assertEqual(size_axis(1_100_000, "bytes"), ("B", 1))

    def test_linear_zero_whole_counts_and_percentages_above_one_hundred(self):
        self.assertEqual(linear_axis(0, 5, integer=True).ticks, (0, 1))
        axis = linear_axis(135, 5)
        self.assertEqual(axis.ticks, (0, 50, 100, 150))
        self.assertEqual(axis.fraction(0), 0)
        self.assertEqual(axis.fraction(75), 0.5)
        self.assertEqual(axis.fraction(150), 1)
        self.assertEqual(
            [tick_text(t) for t in linear_axis(0.008, 4).ticks],
            ["0", "0.002", "0.004", "0.006", "0.008"],
        )

    def test_exact_linear_end_keeps_regular_ticks(self):
        axis = linear_axis(303, 5, integer=True, exact_end=True)
        self.assertEqual(axis.end, 303)
        self.assertEqual(axis.ticks, (0, 100, 200, 300))
        self.assertEqual(axis.major_grid, axis.ticks)
        self.assertEqual(axis.fraction(303), 1)
        self.assertAlmostEqual(axis.fraction(300), 300 / 303)
        self.assertEqual(linear_axis(303, 5, integer=True).end, 400)
        self.assertEqual(linear_axis(0, 5, integer=True, exact_end=True).fraction(0), 0)

    def test_log_decades_use_the_same_transform_as_values(self):
        axis = logarithmic_axis(1, 150, 460, 25)
        self.assertEqual(axis.ticks, (0.1, 1, 10, 100, 1000))
        self.assertEqual(axis.fraction(0), 0)
        self.assertEqual(axis.fraction(1), 0.25)
        self.assertEqual(axis.fraction(10), 0.5)
        self.assertEqual(axis.fraction(100), 0.75)
        self.assertEqual(axis.major_grid, axis.ticks)
        self.assertEqual([tick for tick in axis.minor_grid(460) if 1 < tick < 10], list(range(2, 10)))
        self.assertIn(90, axis.minor_grid(460))
        self.assertAlmostEqual(axis.fraction(2) - axis.fraction(1), math.log10(2) / 4)
        self.assertGreater(axis.fraction(2), axis.fraction(1))
        self.assertLess(axis.fraction(2), axis.fraction(3))

    def test_log_ticks_thin_with_available_space_and_equal_values_are_visible(self):
        wide = logarithmic_axis(1, 10**12, 600, 42)
        narrow = logarithmic_axis(1, 10**12, 125, 42)
        self.assertLess(len(narrow.ticks), len(wide.ticks))
        self.assertEqual(narrow.major_grid, wide.major_grid)
        self.assertTrue(set(narrow.ticks) < set(narrow.major_grid))
        self.assertFalse(narrow.minor_grid(125))
        self.assertEqual([tick for tick in narrow.minor_grid(270) if 1 < tick < 10], [2, 5])
        self.assertTrue(set(narrow.ticks) <= set(wide.ticks))
        same = logarithmic_axis(1.0000001, 1.0000001, 150, 25)
        self.assertLess(same.start, 1.0000001)
        self.assertGreater(same.fraction(1.0000001), 0.4)
        self.assertEqual(logarithmic_axis(0, 0, 150, 25).fraction(0), 0)

    def test_exact_log_end_keeps_partial_decade_and_logarithmic_spacing(self):
        axis = logarithmic_axis(1, 303, 650, 60, exact_end=True)
        self.assertEqual((axis.start, axis.end), (0.1, 303))
        self.assertEqual(axis.major_grid, (0.1, 1, 10, 100))
        self.assertEqual(axis.fraction(303), 1)
        self.assertEqual(axis.fraction(0), 0)
        self.assertAlmostEqual(
            axis.fraction(10) - axis.fraction(1), axis.fraction(100) - axis.fraction(10)
        )
        self.assertAlmostEqual(axis.fraction(300) - axis.fraction(100), math.log10(3) / math.log10(3030))
        self.assertEqual([n for n in axis.minor_grid(650) if n > 100], [200, 300])
        self.assertTrue(all(axis.start <= n <= axis.end for n in (*axis.ticks, *axis.minor_grid(650))))
        same = logarithmic_axis(303, 303, 300, 60, exact_end=True)
        self.assertLess(same.start, 303)
        self.assertEqual(same.fraction(303), 1)
        self.assertEqual(logarithmic_axis(0, 0, 300, 60, exact_end=True).fraction(0), 0)
        self.assertEqual(logarithmic_axis(1, 303, 650, 60).end, 1000)
