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

import dataclasses
from typing import Annotated

import pydantic

# Ends up in commit message trailers, so one non-empty line.
_Line = Annotated[str, pydantic.StringConstraints(strip_whitespace=True, min_length=1, pattern=r"^[^\r\n]*$")]

@dataclasses.dataclass(kw_only=True)
class Change:
    """Fields every call that changes data takes; recorded in the commit."""

    user: _Line
    """Who is making the change"""

    tool: _Line
    """Through which tool the change was made (e.g. the dashboard)"""

    comment: str
    """Why the change is made; may be empty"""

    def commit_details(self) -> str:
        """Commit message body; the tool is the target_lock holder."""
        trailer = f"Requested-by: {self.user}"
        comment = self.comment.strip()
        return f"{comment}\n\n{trailer}" if comment else trailer

@dataclasses.dataclass(kw_only=True)
class RenameLabel(Change):
    old_name: str
    new_name: str

    message_id: str | None = None
    """Message-ID of a message in the thread to be renamed. Not used yet."""

@dataclasses.dataclass(kw_only=True)
class RejectReport(Change):
    report: str
    """The report to file under 'zzz-non-issue/' (dropping its 'wf ...' postfix)"""

    message_id: str | None = None
    """Message-ID of a message in the report. Not used yet."""

@dataclasses.dataclass(kw_only=True)
class AcceptReport(Change):
    report: str
    """The report to accept"""

    cve_id: str | None = None
    """If set (e.g. 'CVE-2026-12345'), replaces the date in the report's
    name; if not, its 'wf ...' postfix becomes 'wf cve-allocation'"""

    message_id: str | None = None
    """Message-ID of a message in the report. Not used yet."""

@dataclasses.dataclass(kw_only=True)
class MergeReports(Change):
    # Reports are identified by name (the implementation keeps each one
    # as a Gmail label of that name).

    source: str
    """The report whose entries are moved; removed afterwards"""

    source_message_id: str | None = None
    """Message-ID of a message in the source report. Not used yet."""

    target: str
    """The report the entries are moved into"""

    target_message_id: str | None = None
    """Message-ID of a message in the target report. Not used yet."""
