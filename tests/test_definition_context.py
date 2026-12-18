import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import definition_context
import lock


class DefinitionContextTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.git("init", "-q")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "user.name", "Fixture")
        for name in lock.BUILD_DEFINITION_FILES:
            path = self.repo / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(name + "\n")
        self.git("add", ".")
        self.git("commit", "-qm", "stable")
        self.commit = self.git("rev-parse", "HEAD").strip()
        self.digest = lock.build_definition_hash(self.repo)
        self.out = self.root / "context"

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.repo), *args], text=True)

    def test_historical_bytes_not_current_checkout(self):
        (self.repo / "Dockerfile").write_text("candidate")
        self.git("commit", "-qam", "candidate")
        (self.repo / "untracked").write_text("not part of definition")
        definition_context.materialize(self.repo, self.commit, self.digest, self.out)
        self.assertEqual(lock.build_definition_hash(self.out), self.digest)
        self.assertEqual((self.out / "Dockerfile").read_text(), "Dockerfile\n")
        self.assertEqual({str(p.relative_to(self.out)) for p in self.out.rglob("*") if p.is_file()},
                         set(lock.BUILD_DEFINITION_FILES))

    def test_wrong_hash_leaves_no_context(self):
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            definition_context.materialize(self.repo, self.commit, "0" * 64, self.out)
        self.assertFalse(self.out.exists())

    def test_mutable_ref_rejected(self):
        with self.assertRaises(ValueError):
            definition_context.materialize(self.repo, "HEAD", self.digest, self.out)

    def test_existing_destination_untouched(self):
        self.out.mkdir()
        marker = self.out / "marker"
        marker.write_text("keep")
        with self.assertRaises(ValueError):
            definition_context.materialize(self.repo, self.commit, self.digest, self.out)
        self.assertEqual(marker.read_text(), "keep")

    def test_symlink_rejected(self):
        path = self.repo / "Dockerfile"
        path.unlink()
        os.symlink("packages.list", path)
        self.git("add", "Dockerfile")
        self.git("commit", "-qm", "symlink")
        with self.assertRaisesRegex(ValueError, "non-regular"):
            definition_context.materialize(self.repo, self.git("rev-parse", "HEAD").strip(),
                                           self.digest, self.out)
        self.assertFalse(self.out.exists())

    def test_missing_file_rejected(self):
        self.git("rm", "-q", "Dockerfile")
        self.git("commit", "-qm", "missing")
        with self.assertRaises(ValueError):
            definition_context.materialize(self.repo, self.git("rev-parse", "HEAD").strip(),
                                           self.digest, self.out)
        self.assertFalse(self.out.exists())


if __name__ == "__main__":
    unittest.main()
