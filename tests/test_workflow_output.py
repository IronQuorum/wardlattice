"""Verify workflow output uses a fresh directory owned by the job."""

from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


class WorkflowOutputTests(unittest.TestCase):
    def launch(self, workspace):
        return subprocess.run(
            [sys.executable, "-c", "import sys; from scripts.run_workflow_job import _run; "
             "_run(sys.argv[1], 'review', 'pod-1', ['-c', 'import sys; print(42); print(84, file=sys.stderr)'])",
             str(workspace)],
            capture_output=True, text=True, check=False,
        )

    def test_captures_output_and_rejects_an_existing_pod_directory(self):
        with TemporaryDirectory() as directory:
            workspace = Path(directory)
            completed = self.launch(workspace)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            output = workspace / "results" / "review" / "pod-1"
            self.assertEqual((output / "stdout").read_text(), "42\n")
            self.assertEqual((output / "stderr").read_text(), "84\n")
            self.assertEqual((output / "stdout").stat().st_mode & 0o777, 0o600)
            self.assertNotEqual(self.launch(workspace).returncode, 0)
            self.assertEqual((output / "stdout").read_text(), "42\n")

    def test_output_directory_rejects_symlinks(self):
        with TemporaryDirectory() as directory, TemporaryDirectory() as other:
            workspace = Path(directory)
            (workspace / "results").symlink_to(other, target_is_directory=True)
            self.assertNotEqual(self.launch(workspace).returncode, 0)
            self.assertEqual(list(Path(other).iterdir()), [])
