import fcntl
import os
import subprocess
from contextlib import contextmanager

# Every tool that writes into the target directory (the JSON files, the
# label cache, the ledger, and the git index via `git mv`/`git rm`) must
# hold this lock while doing so, so that the watch-changes daemon, the
# label-renames daemon, one-off `-s`/`-p` runs and any future writer
# never interleave their writes.
#
# This is an advisory flock(2): it is released automatically when the
# holder closes the file or dies, so a crashed process never leaves a
# stale lock behind. The file itself is never removed (removing it would
# let two processes lock two different inodes).
LOCK_FILENAME = ".security-dashboard-backend.lock"

class GitError(Exception):
    pass

def _git(target_dir, *args):
    return subprocess.run(["git", *args], cwd=target_dir).returncode

def _head(target_dir):
    result = subprocess.run(["git", "rev-parse", "HEAD"], cwd=target_dir, capture_output=True, text=True)
    if result.returncode != 0:
        raise GitError(f"git rev-parse in {target_dir} failed (status code {result.returncode})")
    return result.stdout.strip()

def _git_commit_all(target_dir, message, trailers=()):
    # Stages additions, modifications and deletions under target_dir and
    # commits them. The target repo's .gitignore must exclude the lockfile
    # and *.tmp (half-written files a holder that died mid-write may leave
    # behind). Only ever called while holding the lock, so it can't race
    # another writer's git operations.
    #
    # Raises GitError on failure; whatever we fail to commit is picked up
    # by the next lock holder.
    status = _git(target_dir, "add", "-A", "--", ".")
    if status != 0:
        raise GitError(f"git add in {target_dir} failed (status code {status})")
    # Exit status 1 means there are staged changes; skip empty commits.
    status = _git(target_dir, "diff", "--cached", "--quiet", "--", ".")
    if status == 0:
        return False
    if status != 1:
        raise GitError(f"git diff in {target_dir} failed (status code {status})")
    # --trailer lets git merge them into a trailer block the message
    # may already end with.
    trailer_args = [arg for t in trailers for arg in ("--trailer", t)]
    status = _git(target_dir, "commit", "--quiet", "-m", message, *trailer_args, "--", ".")
    if status != 0:
        raise GitError(f"git commit in {target_dir} failed (status code {status})")
    return True

def _commit(target_dir, message, trailers=(), strict=False):
    # Returns whether a commit was made.
    try:
        return _git_commit_all(target_dir, message, trailers)
    except GitError as e:
        if strict:
            raise
        print(e)
        return False

class LockedTarget:
    """What target_lock yields."""

    def __init__(self, target_dir, message, trailers, strict):
        self._target_dir = target_dir
        self._message = message
        self._trailers = trailers
        self._strict = strict

    def commit(self):
        """Commit this holder's changes so far, before releasing the lock
        (e.g. before an external action that should only happen once
        they are committed). Returns the commit id, or None if there was
        nothing to commit. Raises GitError when strict."""
        if not _commit(self._target_dir, self._message, self._trailers, strict=self._strict):
            return None
        return _head(self._target_dir)

    def _release(self, strict):
        _commit(self._target_dir, self._message, self._trailers, strict=strict)

@contextmanager
def target_lock(target_dir, holder, title=None, details=None, strict=False):
    # holder: the tool taking the lock, used in commit messages. Must be a
    # single line.
    # title: optional subject for the commit of this holder's changes,
    # saying what changed; the holder is then recorded in a 'Via:'
    # trailer. Without it, the subject is 'Changes by <holder>'.
    # details: optional body for that commit (e.g. who requested the
    # change and why).
    # strict: raise GitError when committing fails, instead of only
    # reporting it. If committing what the previous holder left behind
    # fails, the body doesn't run; if committing this holder's changes
    # fails, they stay in the tree, uncommitted. An exception from the
    # body takes precedence over a commit failure after it.
    #
    # Yields a LockedTarget, whose commit() commits the changes so far;
    # whatever is left is committed (with the same message) on release.
    path = os.path.join(target_dir, LOCK_FILENAME)
    # Python opens fds non-inheritable, so git subprocesses started while
    # holding the lock don't keep it alive after we release it.
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o644)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print(f"Waiting for lock on {path}")
            fcntl.flock(fd, fcntl.LOCK_EX)
        # Commit anything left uncommitted since the last holder released
        # the lock (a holder that crashed, or manual edits), so that the
        # commit we make on release only holds this holder's changes.
        _commit(target_dir, f"Uncommitted changes found by {holder}", strict=strict)
        message = title or f"Changes by {holder}"
        if details:
            message += f"\n\n{details}"
        trailers = [f"Via: {holder}"] if title else []
        locked = LockedTarget(target_dir, message, trailers, strict)
        try:
            yield locked
        except BaseException:
            # Also on an exception: every file is written atomically, so
            # the tree holds only complete files even after a partial batch.
            locked._release(strict=False)
            raise
        locked._release(strict=strict)
    finally:
        # Closing the fd releases the lock.
        os.close(fd)
