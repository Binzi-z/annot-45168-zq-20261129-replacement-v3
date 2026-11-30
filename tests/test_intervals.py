import unittest

from scrubguard import Interval, placeholder


class IntervalTests(unittest.TestCase):
    def test_width_and_overlap(self):
        a = Interval(0, 6)
        b = Interval(2, 4)
        self.assertEqual(a.width, 6)
        self.assertTrue(a.overlaps(b))
        self.assertTrue(a.covers(b))
        self.assertFalse(b.covers(a))

    def test_intersect(self):
        self.assertEqual(Interval(0, 4).intersect(Interval(2, 6)), Interval(2, 4))
        self.assertIsNone(Interval(0, 2).intersect(Interval(2, 4)))

    def test_invalid_intervals_rejected(self):
        with self.assertRaises(ValueError):
            Interval(3, 3)
        with self.assertRaises(ValueError):
            Interval(4, 2)
        with self.assertRaises(ValueError):
            Interval(-1, 2)

    def test_placeholder_is_generation_dependent(self):
        seen = {placeholder(g) for g in range(32)}
        self.assertGreater(len(seen), 8)
        for g in range(1000):
            self.assertTrue(0 <= placeholder(g) <= 255)


if __name__ == "__main__":
    unittest.main()
