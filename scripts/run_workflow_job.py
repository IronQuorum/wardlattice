"""Run a chart workflow and capture output in a fresh private pod directory."""

from contextlib import ExitStack
import os
import re
import sys
from pathlib import Path


DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
SEGMENT = re.compile(r"[a-z0-9][a-z0-9-]{0,127}")


def _directory(stack, parent, name, *, fresh=False):
    try:
        os.mkdir(name, mode=0o700, dir_fd=parent)
    except FileExistsError:
        if fresh:
            raise
    fd = os.open(name, DIRECTORY_FLAGS, dir_fd=parent)
    stack.callback(os.close, fd)
    return fd


def _run(workspace, workflow, pod_uid, command):
    if not SEGMENT.fullmatch(workflow) or not SEGMENT.fullmatch(pod_uid) or not command:
        raise ValueError("invalid workflow job configuration")

    os.umask(0o077)
    with ExitStack() as stack:
        root = os.open(workspace, DIRECTORY_FLAGS)
        stack.callback(os.close, root)
        results = _directory(stack, root, "results")
        folder = _directory(stack, results, workflow)
        output = _directory(stack, folder, pod_uid, fresh=True)

        streams = []
        for name in ("stdout", "stderr"):
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=output)
            stack.callback(os.close, fd)
            streams.append(fd)

        print(f"Workflow output directory: {Path(workspace) / 'results' / workflow / pod_uid}", flush=True)
        for fd, target in zip(streams, (1, 2), strict=True):
            os.dup2(fd, target)

    os.execv(sys.executable, [sys.executable, *command])


def main():
    try:
        _run("/workspace", os.environ.get("WARDLATTICE_WORKFLOW", ""),
             os.environ.get("WARDLATTICE_POD_UID", ""), sys.argv[1:])
    except (OSError, ValueError):
        print("DENIED: unable to start workflow with a private output directory", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
