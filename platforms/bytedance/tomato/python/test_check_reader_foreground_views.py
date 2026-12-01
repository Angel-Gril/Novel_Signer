import unittest

from reader_foreground_views import foreground_hierarchy, resumed_instance


class ForegroundHierarchyTest(unittest.TestCase):
    def test_second_instance_is_resumed(self):
        component = "example/.Reader"
        activities = " topResumedActivity=ActivityRecord{af u0 example/.Reader} t6}"
        dump = (" ACTIVITY example/.Reader de pid=123\n  View Hierarchy:\n  background\n"
                " ACTIVITY example/.Reader af pid=123\n  View Hierarchy:\n  foreground\n")
        instance = resumed_instance(activities, component)
        hierarchy, headers = foreground_hierarchy(dump, component, instance, "123")
        self.assertEqual(len(headers), 2)
        self.assertEqual(hierarchy.strip(), "foreground")
        with self.assertRaises(ValueError):
            foreground_hierarchy(dump, component, instance, "12")
        with self.assertRaises(ValueError):
            foreground_hierarchy(dump, component, "a", "123")
