import unittest
from datetime import date
from radar import friday,rank,digest,record

class Tests(unittest.TestCase):
    def test_week(self):
        self.assertEqual(str(friday(date(2026,12,24))),"2026-12-18")
    def test_topic(self):
        d=record("Sample finding","https://example.org/report","2026-12-15",classes=["Logic error"],source="fixture",kind="advisory")
        t=rank([d],{},False,date(2026,12,17))[0]
        self.assertIsNone(t["delta"])
        self.assertEqual(t["term"],"Logic error")
        self.assertEqual(rank([dict(d,kind="program")],{},True,date.today()),[])
    def test_report(self):
        channels,body=digest([],[],date.today())
        self.assertIn("authorized lab",body)
        self.assertFalse(channels["disclosed-reports"])
    def test_link(self):
        with self.assertRaises(ValueError): record("x","file:///x","2026-01-01")
