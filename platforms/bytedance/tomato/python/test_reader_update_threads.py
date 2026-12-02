import unittest

from verify_reader_update_threads import task_for


class UpdateThreadsTests(unittest.TestCase):
    def snapshots(self, right):
        return [(10, 15, {70001: (11, 90, "worker")}), (25, 30, right)]

    def test_bracketed_name(self):
        snaps = self.snapshots({70001: (27, 90, "worker")})
        result = task_for(snaps, 20, 4465)
        self.assertEqual(result["tid"], 70001)
        self.assertTrue(result["same_name_in_brackets"])

    def test_renamed_task(self):
        snaps = self.snapshots({70001: (27, 90, "update")})
        result = task_for(snaps, 20, 4465)
        self.assertFalse(result["same_name_in_brackets"])
        self.assertEqual(result["names_observed"], ["worker", "update"])

    def test_reuse_or_collision(self):
        for tasks in ({70001: (27, 91, "worker")},
                      {70001: (27, 90, "worker"), 4465: (27, 100, "other")}, {}):
            with self.subTest(tasks=tasks), self.assertRaisesRegex(ValueError, "task identity"):
                task_for(self.snapshots(tasks), 20, 4465)

    def test_alias_in_overlapping_table(self):
        snaps = self.snapshots({70001: (27, 90, "worker")})
        snaps.insert(1, (18, 22, {70001: (19, 90, "worker"), 4465: (19, 100, "other")}))
        with self.assertRaisesRegex(ValueError, "task identity"):
            task_for(snaps, 20, 4465)

    def test_touching_table_is_not_a_bracket(self):
        with self.assertRaisesRegex(ValueError, "bracketing"):
            task_for(self.snapshots({70001: (27, 90, "worker")}), 15, 4465)
