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

"""Merge one report into another, and remove the source.

A report is a thread label: its entries are in <label>.json in the target
directory. That is an implementation detail: the API (and the messages
and commits it produces) only speak of reports.

Locally, the source's entries are added to the target's report file, the
source's report file is removed, and the source is dropped from the
label caches and the ledger. In Gmail, every message with the source
label gets the target label, and the source label is deleted.

Once the watch-* jobs catch up:

* watch-changes sees the target label added to the source's messages
  and refreshes the target report from Gmail, replacing our merged file
  with the authoritative one (normally the same entries).
* watch-label-renames sees the source label deleted; there is no file
  left to delete, and the cache it writes no longer has the source,
  like the one we already updated on disk.

The Gmail changes happen after the lock is released, so a job can run in
between and still see the source upstream: watch-label-renames writes it
back into its cache, and watch-changes may write the source's report
again. Once the source label is deleted, watch-label-renames sees that
and removes both; this just costs some extra commits.
"""

import json
import os

from security_dashboard_common.label_names import validate_label_name

from app import imap
from app.config import ImapConfig
from app.model import Change
from app.target import (ChangeError, cache_files, git_rm, has_local_children, label_path, ledger_file,
                        local_label_names, locked_target, mailbox_session, mailbox_step, make_parents,
                        update_json, write_atomic)

def merge_reports(target_dir: str, imap_cfg: ImapConfig, change: Change, source: str, target: str) -> None:
    """Merge report `source` into `target` and remove `source`. Raises ChangeError."""
    try:
        validate_label_name(source)
        validate_label_name(target)
    except ValueError as e:
        raise ChangeError(400, str(e).replace("label name", "report name"))
    if source == target:
        raise ChangeError(400, "source and target report are identical")

    with mailbox_session(imap_cfg) as mailboxes:
        with locked_target(target_dir, change, f"Merge report '{source}' into '{target}'") as locked:
            _merge_locally(target_dir, mailboxes, source, target)
            commit = locked.commit()
        if mailboxes is not None:
            with mailbox_step(commit):
                # Copying first: if deleting then fails, the messages have
                # both labels, and repeating both steps is safe.
                mailboxes.copy_all(source, target)
                mailboxes.delete(source)

def _merge_locally(target_dir: str, mailboxes: "imap.Mailboxes | None", source: str, target: str) -> None:
    """Checks, then merges in the target directory. With mailboxes None
    (IMAP disabled), the checks are made against the target directory."""
    if mailboxes is not None:
        for name in (source, target):
            kind = mailboxes.kind(name)
            if kind is None:
                raise ChangeError(404, f"report {name!r} not found")
            if kind != "user":
                raise ChangeError(400, f"{name!r} is not a report")
        has_children = mailboxes.has_children(source)
    else:
        names = local_label_names(target_dir)
        for name in (source, target):
            if name not in names and not os.path.isfile(label_path(target_dir, name)):
                raise ChangeError(404, f"report {name!r} not found in the target directory")
        has_children = has_local_children(target_dir, names, source)
    if has_children:
        # Deleting the source label would leave its nested labels behind
        # (or take them along); keep it simple and refuse.
        raise ChangeError(409, f"report {source!r} has nested reports")

    source_file = label_path(target_dir, source)
    if os.path.isfile(source_file):
        # (If absent: never refreshed, so no entries to move locally;
        # watch-changes picks them up from Gmail.)
        target_file = label_path(target_dir, target)
        source_entries = _read_report(source_file)
        target_entries = _read_report(target_file) if os.path.isfile(target_file) else []
        merged = _merge_entries(target_entries, source_entries)
        # Remove the source first: if that fails, nothing was changed yet.
        git_rm(target_dir, f"{source}.json")
        make_parents(target_dir, f"{target}.json")
        # The format watch-changes writes reports in.
        write_atomic(target_file, json.dumps(merged, indent=2).encode())

    for path in cache_files(target_dir):
        update_json(path, lambda d: _remove_from_cache(d, source))
    ledger = ledger_file(target_dir)
    if ledger:
        update_json(ledger, lambda d: _remove_from_ledger(d, source))

def _read_report(path: str) -> list:
    with open(path) as f:
        entries = json.load(f)
    if not isinstance(entries, list):
        raise ChangeError(500, f"{os.path.basename(path)} is not a list of entries (malformed report)")
    return entries

def _merge_entries(target_entries: list, source_entries: list) -> list:
    """Target's entries plus the source's not already there, by mail time.

    Entries are the same message if they have the same Message-ID (or,
    without one, are identical). The sort is stable, so entries with the
    same time keep their order, target's first.
    """
    def key(entry):
        message_id = entry.get("message_id") if isinstance(entry, dict) else None
        return ("id", message_id) if message_id else ("entry", json.dumps(entry, sort_keys=True))

    seen = {key(e) for e in target_entries}
    merged = list(target_entries)
    for entry in source_entries:
        k = key(entry)
        if k not in seen:
            seen.add(k)
            merged.append(entry)
    merged.sort(key=lambda e: e.get("mailtime", 0) if isinstance(e, dict) else 0)
    return merged

def _remove_from_cache(cache: dict, name: str) -> bool:
    # cache: labelId -> name
    ids = [label_id for label_id, n in cache.items() if n == name]
    for label_id in ids:
        del cache[label_id]
    return bool(ids)

def _remove_from_ledger(ledger: dict, name: str) -> bool:
    # ledger: labelId -> {"name": ..., "history_id": ...}
    ids = [label_id for label_id, e in ledger.items() if e.get("name") == name]
    for label_id in ids:
        del ledger[label_id]
    return bool(ids)
