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

"""Rename a label in the target directory and then in Gmail.

Everything happens while holding the target lock, so the watch-* jobs
only ever observe the state before or after the whole rename. The local
changes are made so that, once the jobs catch up with the Gmail rename,
they find nothing left to do:

* watch-label-renames sees the rename, but there is no old.json left to
  move, and the label cache it writes is byte-identical to the one we
  already updated on disk, so its lock release commits nothing.
* watch-changes is not triggered by a label rename (Gmail records no
  history for it); a -s/-p run loads a cache that already has the new
  name.
"""

import json
import os
import subprocess
from typing import Callable

from security_dashboard_common.label_names import CACHE_FILE_PREFIX, LEDGER_FILENAME, validate_label_name
from security_dashboard_common.target_lock import GitError, target_lock

from app import imap
from app.config import ImapConfig
from app.model import Change

class RenameError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message

def rename_label(target_dir: str, imap_cfg: ImapConfig, change: Change, old: str, new: str) -> None:
    """Rename label `old` to `new`. Raises RenameError."""
    try:
        validate_label_name(old)
        validate_label_name(new)
    except ValueError as e:
        raise RenameError(400, str(e))
    if old == new:
        raise RenameError(400, "old and new label name are identical")

    title = f"Rename label '{old}' to '{new}'"
    try:
        with target_lock(target_dir, change.tool, title, change.commit_details(), strict=True):
            if not imap_cfg.enabled:
                _rename_locked(target_dir, None, old, new)
                return
            try:
                with imap.connect(imap_cfg) as mailboxes:
                    _rename_locked(target_dir, mailboxes, old, new)
            except imap.ImapError as e:
                raise RenameError(502, f"IMAP: {e}")
    except GitError as e:
        # Committing leftovers before the rename, or git mv during it,
        # failed: nothing was changed (or it was rolled back). Or
        # committing the rename failed: then it is done (in the mailbox
        # too, unless IMAP is disabled) but uncommitted; the next lock
        # holder commits it.
        raise RenameError(500, f"git: {e}")

def _rename_locked(target_dir: str, mailboxes: "imap.Mailboxes | None", old: str, new: str) -> None:
    """With mailboxes None (IMAP disabled), only the target directory is
    changed, and the checks are made against it instead."""
    if mailboxes is not None:
        # Check upstream while holding the lock, so watch-label-renames
        # can't process a concurrent rename in between.
        kind = mailboxes.kind(old)
        if kind is None:
            raise RenameError(404, f"label {old!r} not found")
        if kind != "user":
            raise RenameError(400, f"label {old!r} is not a user label")
        if mailboxes.kind(new) is not None:
            raise RenameError(409, f"label {new!r} already exists")
        has_children = mailboxes.has_children(old)
    else:
        names = _local_label_names(target_dir)
        if old not in names and not os.path.isfile(os.path.join(target_dir, f"{old}.json")):
            raise RenameError(404, f"label {old!r} not found in the target directory")
        if new in names:
            raise RenameError(409, f"label {new!r} already exists in the target directory")
        has_children = any(n.startswith(old + "/") for n in names) or os.path.isdir(os.path.join(target_dir, old))
    if has_children:
        # IMAP RENAME would move 'old/...' along, but the target
        # directory and caches would then need the same for every child;
        # keep it simple and refuse.
        raise RenameError(409, f"label {old!r} has nested labels")
    if os.path.exists(os.path.join(target_dir, f"{new}.json")):
        raise RenameError(409, f"{new}.json already exists in the target directory")

    undo: list[Callable[[], None]] = []
    try:
        _move_label_file(target_dir, old, new, undo)
        for path in _cache_files(target_dir):
            _update_json(path, undo, lambda d: _rename_in_cache(d, old, new))
        ledger = os.path.join(target_dir, LEDGER_FILENAME)
        if os.path.isfile(ledger):
            _update_json(ledger, undo, lambda d: _rename_in_ledger(d, old, new))

        # If the server applies this but the reply is lost, we roll back
        # locally; watch-label-renames then sees an ordinary upstream
        # rename and moves the file itself.
        if mailboxes is not None:
            mailboxes.rename(old, new)
    except BaseException:
        for step in reversed(undo):
            try:
                step()
            except Exception as e:
                # Keep undoing the rest; target_lock commits whatever
                # state we end up in, and a -p run can repair it.
                print(f"rollback step failed: {e}")
        raise

def _git_mv(target_dir: str, src: str, dst: str) -> None:
    result = subprocess.run(["git", "mv", "--", src, dst], cwd=target_dir)
    if result.returncode != 0:
        raise GitError(f"git mv '{src}' '{dst}' failed (status code {result.returncode})")

def _git_or_replace(target_dir: str, src: str, dst: str) -> None:
    # Rollback only: get the file back in place even if git fails.
    result = subprocess.run(["git", "mv", "--", src, dst], cwd=target_dir)
    if result.returncode != 0:
        print(f"git mv '{src}' '{dst}' failed (status code {result.returncode}), just moving")
        os.replace(os.path.join(target_dir, src), os.path.join(target_dir, dst))

def _move_label_file(target_dir: str, old: str, new: str, undo: list) -> None:
    src = f"{old}.json"
    dst = f"{new}.json"
    if not os.path.isfile(os.path.join(target_dir, src)):
        # Never refreshed (or not a thread label): nothing to move.
        return

    # Remember which parent directories we create, to remove them again
    # on rollback.
    created = []
    parent = os.path.dirname(os.path.join(target_dir, dst))
    while not os.path.exists(parent):
        created.append(parent)
        parent = os.path.dirname(parent)
    os.makedirs(os.path.dirname(os.path.join(target_dir, dst)), exist_ok=True)
    undo.append(lambda: [os.rmdir(d) for d in created])

    _git_mv(target_dir, src, dst)
    undo.append(lambda: _git_or_replace(target_dir, dst, src))

def _cache_files(target_dir: str) -> list[str]:
    return sorted(
        os.path.join(target_dir, fn)
        for fn in os.listdir(target_dir)
        if fn.startswith(CACHE_FILE_PREFIX) and fn.endswith(".json")
    )

def _local_label_names(target_dir: str) -> set[str]:
    """Label names known to the label caches and the ledger."""
    names: set[str] = set()
    for path in _cache_files(target_dir):
        with open(path) as f:
            names.update(json.load(f).values())
    ledger = os.path.join(target_dir, LEDGER_FILENAME)
    if os.path.isfile(ledger):
        with open(ledger) as f:
            names.update(e.get("name") for e in json.load(f).values())
    return names

def _update_json(path: str, undo: list, change: Callable[[dict], bool]) -> None:
    """Apply `change` to the JSON object in `path`; rewrite it if it returns True.

    Writes in exactly the format the watch-* jobs use (indent=2,
    sort_keys=True), so that when they later write the same content the
    bytes are identical and nothing gets committed.
    """
    with open(path, "rb") as f:
        original = f.read()
    data = json.loads(original)
    if not change(data):
        return
    _write_atomic(path, json.dumps(data, indent=2, sort_keys=True).encode())
    undo.append(lambda: _write_atomic(path, original))

def _write_atomic(path: str, content: bytes) -> None:
    with open(path + ".tmp", "wb") as f:
        f.write(content)
    os.replace(path + ".tmp", path)

# Both files are keyed by Gmail API label id, which IMAP doesn't expose;
# label names are unique, so match entries by name instead.

def _rename_in_cache(cache: dict, old: str, new: str) -> bool:
    # cache: labelId -> name
    changed = False
    for label_id, name in cache.items():
        if name == old:
            cache[label_id] = new
            changed = True
    return changed

def _rename_in_ledger(ledger: dict, old: str, new: str) -> bool:
    # ledger: labelId -> {"name": ..., "history_id": ...}
    # The file moved along with the rename and its content is unchanged,
    # so the entry is still valid under the new name.
    changed = False
    for entry in ledger.values():
        if entry.get("name") == old:
            entry["name"] = new
            changed = True
    return changed
