"""AGENT-425 D-001: the tested build recipe docs name AWS_LC_SYS_USE_SYSTEM=0 and the linkage check."""
import pathlib, re, unittest

DOCS = pathlib.Path(__file__).resolve().parent.parent / "docs" / "development"


class BuildRecipeDocs(unittest.TestCase):
    def test_build_commands_carry_the_setting(self):
        s = (DOCS / "build-identity.md").read_text()
        sec = s.split("## Build with the tested recipe")[1].split("\n## ")[0]
        cmds = re.findall(r"^(?:AWS_LC_SYS_USE_SYSTEM=0 )?cargo \+1\.94\.0 build.*$", sec, re.M)
        self.assertEqual(len(cmds), 2)
        for c in cmds:
            self.assertTrue(c.startswith("AWS_LC_SYS_USE_SYSTEM=0 cargo"), c)

    def test_release_step_names_the_linkage_check(self):
        s = (DOCS / "branching.md").read_text()
        self.assertIn("refuses a binary that links a shared library outside its platform's base set", s)


if __name__ == "__main__":
    unittest.main()
