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

    message_id: str
    """Message-ID of a message in the thread to be renamed. Not used yet."""
