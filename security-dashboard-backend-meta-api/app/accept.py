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

"""Accept a report, by renaming its label.

Without a CVE id, the report moves on to CVE allocation: its 'wf ...'
(workflow state) postfix becomes 'wf cve-allocation' (added if there
was none):

    'apisix/2026-05-18 configs wf triage'
        -> 'apisix/2026-05-18 configs wf cve-allocation'

With a CVE id, the date the report's name starts with is replaced by
the CVE id; the rest of the name stays as it is:

    'apisix/2026-05-18 configs wf cve-allocation'
        -> 'apisix/CVE-2026-12345 configs wf cve-allocation'

See app/rename.py for how a rename plays with the watch-* jobs.
"""

import re

from security_dashboard_common.label_names import WF_POSTFIX, validate_label_name

from app.config import ImapConfig
from app.model import Change
from app.reject import REJECTED_PREFIX
from app.rename import rename_label
from app.target import ChangeError

CVE_ALLOCATION_WF = "cve-allocation"

_CVE_ID = re.compile(r"^CVE-[0-9-]+$")

# The date at the start of the final path component.
_DATE = re.compile(r"^(.*/)?[0-9]{4}-[0-9]{2}-[0-9]{2}(?= |$)")

def accepted_name(report: str, cve_id: str | None) -> str:
    """The name `report` gets when accepted (with `cve_id`, if not None or
    empty). Raises ChangeError."""
    try:
        validate_label_name(report)
    except ValueError as e:
        raise ChangeError(400, str(e).replace("label name", "report name"))
    if report == REJECTED_PREFIX or report.startswith(REJECTED_PREFIX + "/"):
        raise ChangeError(409, f"report {report!r} was rejected")

    if cve_id:
        if not _CVE_ID.match(cve_id):
            raise ChangeError(400, f"CVE id {cve_id!r} must be 'CVE-' followed by digits and dashes")
        match = _DATE.match(report)
        if not match:
            raise ChangeError(409, f"report {report!r} has no date to replace with a CVE id")
        new = (match.group(1) or "") + cve_id + report[match.end():]
    else:
        match = WF_POSTFIX.match(report)
        base = match.group(1).rstrip() if match else report
        if not base or base.endswith("/"):
            raise ChangeError(400, f"report {report!r} has no name besides its 'wf' postfix")
        new = f"{base} wf {CVE_ALLOCATION_WF}"

    if new == report:
        raise ChangeError(409, f"report {report!r} is already accepted")
    return new

def accept_report(target_dir: str, imap_cfg: ImapConfig, change: Change, report: str,
                  cve_id: str | None) -> str:
    """Accept `report` (see the module docstring); returns its new name.
    Raises ChangeError."""
    new = accepted_name(report, cve_id)
    rename_label(target_dir, imap_cfg, change, report, new,
                 title=f"Accept report '{report}' as '{new}'")
    return new
