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

"""Add a single email to a report.

The caller supplies the email's report entry (the fields watch-changes
keeps for each email, e.g. as found in another report).

Locally, the entry is added to the report file as given. Then, in Gmail,
the email is looked up by its Message-ID in 'All Mail' (so it can be any
message in the mailbox, whether it is in another report or none at all;
it stays in any report it is already in) and gets the report's label.

Once watch-changes catches up, it sees the label added to the email and
refreshes the report from Gmail, replacing our file with the
authoritative one (including the entry as Gmail has it, should the
caller's differ). If the report has no file yet (it was never
refreshed), none is created: watch-changes will.

The checks are made against the target directory only. If the email
turns out not to be in the mailbox, the request fails after the local
change was committed (and watch-changes won't undo it, as the report's
label didn't change): the operator can revert that commit.
"""

import dataclasses
import json
import os
import re

from security_dashboard_common.label_names import validate_label_name

from app import imap
from app.config import ImapConfig
from app.merge import _merge_entries, _read_report
from app.model import Change, ReportEntry
from app.target import (ChangeError, label_path, local_label_names, locked_target, mailbox_session,
                        mailbox_step, write_atomic)

# Kept narrow: it ends up in an IMAP SEARCH and a commit message.
_MESSAGE_ID = re.compile(r'^<[!-;=?-~]+>$')  # printable ASCII except '<', '>'

def validate_message_id(message_id: str) -> None:
    """Raises ChangeError."""
    if not _MESSAGE_ID.match(message_id) or '"' in message_id or "\\" in message_id:
        raise ChangeError(400, f"Message-ID {message_id!r} must look like '<local@domain>'")

def add_message(target_dir: str, imap_cfg: ImapConfig, change: Change, report: str, entry: ReportEntry) -> None:
    """Add the email `entry` describes to `report`. Raises ChangeError."""
    try:
        validate_label_name(report)
    except ValueError as e:
        raise ChangeError(400, str(e).replace("label name", "report name"))
    message_id = entry.message_id
    validate_message_id(message_id)

    with mailbox_session(imap_cfg) as mailboxes:
        with locked_target(target_dir, change, f"Add email {message_id} to report '{report}'") as locked:
            _add_locally(target_dir, report, entry)
            commit = locked.commit()
        if mailboxes is not None:
            with mailbox_step(commit):
                all_mail = mailboxes.all_mail()
                uids = mailboxes.find_messages(all_mail, message_id)
                if not uids:
                    raise imap.ImapError(f"email {message_id} not found in {all_mail!r}")
                # Copying again is a no-op if it is already in the report.
                mailboxes.copy(all_mail, uids, report)

def _add_locally(target_dir: str, report: str, entry: ReportEntry) -> None:
    """Checks, then adds the entry in the target directory."""
    report_file = label_path(target_dir, report)
    has_file = os.path.isfile(report_file)
    if not has_file and report not in local_label_names(target_dir):
        raise ChangeError(404, f"report {report!r} not found in the target directory")
    if has_file:
        entries = _read_report(report_file)
        if any(isinstance(e, dict) and e.get("message_id") == entry.message_id for e in entries):
            raise ChangeError(409, f"email {entry.message_id} is already in report {report!r}")
        merged = _merge_entries(entries, [report_entry(entry)])
        # The format watch-changes writes reports in.
        write_atomic(report_file, json.dumps(merged, indent=2).encode())

def report_entry(entry: ReportEntry) -> dict:
    d = dataclasses.asdict(entry)
    d["from"] = d.pop("from_")
    return {key: d[key] for key in ("mailtime", "subj", "from", "to", "cc", "reply_to", "message_id")}
