import json
from pathlib import Path
import unittest


class PublicInputTests(unittest.TestCase):
    def test_fixture_schema(self):
        sample = json.loads(Path("fixture.json").read_text(encoding="utf-8"))
        self.assertTrue(Path("task/PROMPT.txt").read_bytes())
        self.assertEqual(len(sample['buffers']), 2)
        self.assertEqual(len(sample['erase']), 2)
        self.assertEqual(len(sample['paths']), 2)
        self.assertEqual(sample['capacity'], 6)
