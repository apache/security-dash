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

"""Reject a report: file it under the non-issue prefix.

'apisix/2026-05-18 configs wf non-issue-docs' becomes
'zzz-non-issue/apisix/2026-05-18 configs': the report keeps its project
and title, but the 'wf ...' (workflow state) postfix is dropped, as a
rejected report has no workflow left. This is a rename of the report's
label, see app/rename.py for how that plays with the watch-* jobs.
"""

import re

from security_dashboard_common.label_names import validate_label_name

from app.config import ImapConfig
from app.model import Change
from app.rename import rename_label
from app.target import ChangeError

REJECTED_PREFIX = "zzz-non-issue"

# The last ' wf' in the final path component, and anything after it.
_WF_POSTFIX = re.compile(r"^(.*) wf(?: [^/]*)?$")

def rejected_name(report: str) -> str:
    """The name `report` gets when rejected. Raises ChangeError."""
    try:
        validate_label_name(report)
    except ValueError as e:
        raise ChangeError(400, str(e).replace("label name", "report name"))
    if report == REJECTED_PREFIX or report.startswith(REJECTED_PREFIX + "/"):
        raise ChangeError(409, f"report {report!r} is already rejected")
    match = _WF_POSTFIX.match(report)
    base = match.group(1).rstrip() if match else report
    if not base or base.endswith("/"):
        raise ChangeError(400, f"report {report!r} has no name besides its 'wf' postfix")
    return f"{REJECTED_PREFIX}/{base}"

def reject_report(target_dir: str, imap_cfg: ImapConfig, change: Change, report: str) -> str:
    """Move `report` under the non-issue prefix; returns its new name.
    Raises ChangeError."""
    new = rejected_name(report)
    rename_label(target_dir, imap_cfg, change, report, new,
                 title=f"Reject report '{report}' as '{new}'")
    return new
