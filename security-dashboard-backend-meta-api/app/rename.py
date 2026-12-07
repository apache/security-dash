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

The local changes are made so that, once the watch-* jobs catch up with
the Gmail rename, they find nothing left to do:

* watch-label-renames sees the rename, but there is no old.json left to
  move, and the label cache it writes is byte-identical to the one we
  already updated on disk, so its lock release commits nothing.
* watch-changes is not triggered by a label rename (Gmail records no
  history for it); a -s/-p run loads a cache that already has the new
  name.

The Gmail rename happens after the lock is released, so a job can run in
between. It then sees the old name upstream: watch-label-renames writes
the old name back into its cache, and watch-changes may write old.json
again. Once the Gmail rename is made, watch-label-renames sees it and
puts things right (removing such an old.json, as new.json exists); this
just costs some extra commits.
"""

import os

from security_dashboard_common.label_names import validate_label_name

from app import imap
from app.config import ImapConfig
from app.model import Change
from app.target import (ChangeError, cache_files, git_mv, has_local_children, label_path, ledger_file,
                        local_label_names, locked_target, mailbox_session, mailbox_step, make_parents,
                        update_json)

def rename_label(target_dir: str, imap_cfg: ImapConfig, change: Change, old: str, new: str,
                 title: str | None = None) -> None:
    """Rename label `old` to `new`, committed under `title` (default: says
    it's a rename). Raises ChangeError."""
    try:
        validate_label_name(old)
        validate_label_name(new)
    except ValueError as e:
        raise ChangeError(400, str(e))
    if old == new:
        raise ChangeError(400, "old and new label name are identical")

    with mailbox_session(imap_cfg) as mailboxes:
        with locked_target(target_dir, change, title or f"Rename label '{old}' to '{new}'") as locked:
            _rename_locally(target_dir, mailboxes, old, new)
            commit = locked.commit()
        if mailboxes is not None:
            with mailbox_step(commit):
                mailboxes.rename(old, new)

def _rename_locally(target_dir: str, mailboxes: "imap.Mailboxes | None", old: str, new: str) -> None:
    """Checks, then renames in the target directory. With mailboxes None
    (IMAP disabled), the checks are made against the target directory."""
    if mailboxes is not None:
        # Check upstream while holding the lock, so watch-label-renames
        # can't process a concurrent rename in between.
        kind = mailboxes.kind(old)
        if kind is None:
            raise ChangeError(404, f"label {old!r} not found")
        if kind != "user":
            raise ChangeError(400, f"label {old!r} is not a user label")
        if mailboxes.kind(new) is not None:
            raise ChangeError(409, f"label {new!r} already exists")
        has_children = mailboxes.has_children(old)
    else:
        names = local_label_names(target_dir)
        if old not in names and not os.path.isfile(label_path(target_dir, old)):
            raise ChangeError(404, f"label {old!r} not found in the target directory")
        if new in names:
            raise ChangeError(409, f"label {new!r} already exists in the target directory")
        has_children = has_local_children(target_dir, names, old)
    if has_children:
        # IMAP RENAME would move 'old/...' along, but the target
        # directory and caches would then need the same for every child;
        # keep it simple and refuse.
        raise ChangeError(409, f"label {old!r} has nested labels")
    if os.path.exists(label_path(target_dir, new)):
        raise ChangeError(409, f"{new}.json already exists in the target directory")

    if os.path.isfile(label_path(target_dir, old)):
        # (If absent: never refreshed, or not a thread label.)
        make_parents(target_dir, f"{new}.json")
        git_mv(target_dir, f"{old}.json", f"{new}.json")
    for path in cache_files(target_dir):
        update_json(path, lambda d: _rename_in_cache(d, old, new))
    ledger = ledger_file(target_dir)
    if ledger:
        update_json(ledger, lambda d: _rename_in_ledger(d, old, new))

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
