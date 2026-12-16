# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

"""Shared machinery for changes to the target directory (and the mailbox).

A change checks its preconditions (in the mailbox, or with IMAP disabled
in the target directory), makes its local changes and commits them while
holding the target lock, so the watch-* jobs only ever observe the
target directory before or after it. Then, without the lock, it makes
the change in the mailbox. There is no rollback: if a step fails, the
request fails, and the operator can clean up based on the git history
(the error names the commit when the mailbox step failed after it).

The shape of a change:

    with mailbox_session(imap_cfg) as mailboxes:  # None if IMAP disabled
        with locked_target(target_dir, change, title) as locked:
            ...checks and local changes...
            commit = locked.commit()
        if mailboxes is not None:
            with mailbox_step(commit):
                ...mailbox change...
"""

import json
import os
import subprocess
from contextlib import contextmanager
from typing import Callable, Iterator

from security_dashboard_common.label_names import CACHE_FILE_PREFIX, LEDGER_FILENAME, validate_label_name
from security_dashboard_common.target_lock import GitError, LockedTarget, target_lock

from app import imap
from app.config import ImapConfig
from app.model import Change

class ChangeError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message

@contextmanager
def mailbox_session(imap_cfg: ImapConfig) -> Iterator["imap.Mailboxes | None"]:
    """Yields a logged-in Mailboxes, or None when IMAP is disabled.

    Turns IMAP failures (connecting, or checks before anything was
    changed) into ChangeError 502.
    """
    if not imap_cfg.enabled:
        yield None
        return
    try:
        with imap.connect(imap_cfg) as mailboxes:
            yield mailboxes
    except imap.ImapError as e:
        raise ChangeError(502, f"IMAP: {e}")

@contextmanager
def locked_target(target_dir: str, change: Change, title: str) -> Iterator[LockedTarget]:
    """Holds the target lock; the changes are committed under `title`.

    Turns git failures into ChangeError 500: committing leftovers before
    the change (nothing was changed), a git command during it, or
    committing it (whatever was changed locally stays in the tree, to be
    committed by the next lock holder). The mailbox isn't changed then.
    """
    try:
        with target_lock(target_dir, change.tool, title, change.commit_details(), strict=True) as locked:
            yield locked
    except GitError as e:
        raise ChangeError(500, f"git: {e}")

@contextmanager
def mailbox_step(commit: str | None) -> Iterator[None]:
    """Turns IMAP failures of a mailbox change made after committing
    `commit` (None: there were no local changes) into ChangeError 502."""
    try:
        yield
    except imap.ImapError as e:
        done = (f"the local changes were committed as {commit}" if commit
                else "no local changes were needed")
        raise ChangeError(502, f"IMAP: {e} ({done}; the mailbox change may not have been made)")

def label_path(target_dir: str, name: str) -> str:
    """The path of label `name`'s file in `target_dir`.

    Raises ChangeError 400 if `name` is not a valid label name, which
    rules out absolute paths and '.'/'..' components, so (as the target
    directory has no symlinks) the path is inside `target_dir`.
    """
    try:
        validate_label_name(name)
    except ValueError as e:
        raise ChangeError(400, str(e))
    return os.path.join(target_dir, f"{name}.json")

def has_local_children(target_dir: str, names: set[str], name: str) -> bool:
    return any(n.startswith(name + "/") for n in names) or os.path.isdir(os.path.join(target_dir, name))

def make_parents(target_dir: str, rel_path: str) -> None:
    os.makedirs(os.path.dirname(os.path.join(target_dir, rel_path)), exist_ok=True)

def git_mv(target_dir: str, src: str, dst: str) -> None:
    result = subprocess.run(["git", "mv", "--", src, dst], cwd=target_dir)
    if result.returncode != 0:
        raise GitError(f"git mv '{src}' '{dst}' failed (status code {result.returncode})")

def git_rm(target_dir: str, rel_path: str) -> None:
    result = subprocess.run(["git", "rm", "--quiet", "--", rel_path], cwd=target_dir)
    if result.returncode != 0:
        raise GitError(f"git rm '{rel_path}' failed (status code {result.returncode})")

def cache_files(target_dir: str) -> list[str]:
    return sorted(
        os.path.join(target_dir, fn)
        for fn in os.listdir(target_dir)
        if fn.startswith(CACHE_FILE_PREFIX) and fn.endswith(".json")
    )

def ledger_file(target_dir: str) -> str | None:
    path = os.path.join(target_dir, LEDGER_FILENAME)
    return path if os.path.isfile(path) else None

def local_label_names(target_dir: str) -> set[str]:
    """Label names known to the label caches and the ledger."""
    names: set[str] = set()
    for path in cache_files(target_dir):
        with open(path) as f:
            names.update(json.load(f).values())
    ledger = ledger_file(target_dir)
    if ledger:
        with open(ledger) as f:
            names.update(e.get("name") for e in json.load(f).values())
    return names

def update_json(path: str, change: Callable[[dict], bool]) -> None:
    """Apply `change` to the JSON object in `path`; rewrite it if it returns True.

    Writes in exactly the format the watch-* jobs use for the caches and
    the ledger (indent=2, sort_keys=True), so that when they later write
    the same content the bytes are identical and nothing gets committed.
    """
    with open(path) as f:
        data = json.load(f)
    if change(data):
        write_atomic(path, json.dumps(data, indent=2, sort_keys=True).encode())

def write_atomic(path: str, content: bytes) -> None:
    with open(path + ".tmp", "wb") as f:
        f.write(content)
    os.replace(path + ".tmp", path)

# The caches and the ledger are keyed by Gmail API label id, which IMAP
# doesn't expose; label names are unique, so entries are matched by name.
