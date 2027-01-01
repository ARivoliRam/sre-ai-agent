import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import release_notes as rn  # noqa: E402


def commit(subject, body="", sha="abcdef1234567"):
    return rn.parse_commit(sha, subject, body)


class ParseTests(unittest.TestCase):
    def test_type_scope_and_description(self):
        parsed = commit("feat(k9s): read-only terminal")
        self.assertEqual((parsed.type, parsed.scope, parsed.description, parsed.breaking), ("feat", "k9s", "read-only terminal", None))

    def test_bang_and_footer_are_breaking(self):
        self.assertEqual(commit("feat(chart)!: drop a value").breaking, "")
        self.assertEqual(commit("fix: x", "why\n\nBREAKING CHANGE: set the new value\nand redeploy").breaking, "set the new value\nand redeploy")

    def test_non_conventional_message_has_no_type(self):
        self.assertIsNone(commit("Release 2.0.0: bundle the chart").type)

    def test_release_commits_are_recognised(self):
        self.assertTrue(rn.is_release_commit(commit("chore(release): 3.0.0")))
        self.assertFalse(rn.is_release_commit(commit("chore: tidy")))


class BumpTests(unittest.TestCase):
    def test_level_follows_the_strongest_commit(self):
        self.assertEqual(rn.level_for([commit("fix: a"), commit("feat: b")]), "minor")
        self.assertEqual(rn.level_for([commit("fix: a"), commit("feat!: b")]), "major")
        self.assertEqual(rn.level_for([commit("perf: a")]), "patch")
        self.assertIsNone(rn.level_for([commit("docs: a"), commit("chore: b"), commit("Something else")]))

    def test_next_version_auto_and_explicit(self):
        commits = [commit("feat: a")]
        self.assertEqual(rn.next_version("2.0.0", commits), "2.1.0")
        self.assertEqual(rn.next_version("2.1.3", [commit("feat!: a")]), "3.0.0")
        self.assertEqual(rn.next_version("2.0.0", [], "patch"), "2.0.1")
        self.assertEqual(rn.next_version("2.0.0", [], "2.5.0"), "2.5.0")

    def test_refuses_nothing_to_release_and_going_backwards(self):
        with self.assertRaises(ValueError):
            rn.next_version("2.0.0", [commit("docs: a")])
        with self.assertRaises(ValueError):
            rn.next_version("2.0.0", [], "2.0.0")
        with self.assertRaises(ValueError):
            rn.next_version("2.0.0", [], "sideways")


class RenderTests(unittest.TestCase):
    def test_sections_and_breaking_text(self):
        notes = rn.render(
            "3.0.0", "2026-10-28",
            [commit("feat(k9s)!: read-only terminal", "BREAKING CHANGE: the role is new\nremove the exception", "1111111aaaa"),
             commit("fix: crash", sha="2222222bbbb"), commit("docs: guide", sha="3333333cccc"), commit("odd message", sha="4444444dddd")],
            "v2.0.0",
        )
        self.assertIn("## [3.0.0] - 2026-10-28", notes)
        self.assertIn("Changes since v2.0.0.", notes)
        self.assertIn("### Breaking changes\n\n- **k9s:** read-only terminal (1111111)\n  the role is new\n  remove the exception", notes)
        self.assertLess(notes.index("### Features"), notes.index("### Fixes"))
        self.assertLess(notes.index("### Fixes"), notes.index("### Documentation"))
        self.assertIn("### Other changes\n\n- odd message (4444444)", notes)

    def test_insert_goes_under_the_marker(self):
        updated = rn.insert_section("# Changelog\n\n<!-- releases -->\n\n## [2.0.0] - x\n", "## [3.0.0] - y\n")
        self.assertLess(updated.index("[3.0.0]"), updated.index("[2.0.0]"))
        with self.assertRaises(ValueError):
            rn.insert_section("# no marker\n", "## x\n")


if __name__ == "__main__":
    unittest.main()
