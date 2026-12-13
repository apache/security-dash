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

"""Severity assessments recorded by PMCs during triage.

The issue data is read-only, so assessments are kept in the state directory,
keyed by project and message id. They disappear from the dashboard once the
report itself is closed, but stay available in the store if it is reopened.
"""

from __future__ import annotations

import dataclasses
import datetime
import json
import pathlib
import threading

from app import config

SEVERITIES: dict[str, str] = {
    "low": "Low",
    "medium": "Medium",
    "high": "High",
    "critical": "Critical",
}
_STORE_FILE = "severity.json"
_lock = threading.Lock()


class UnknownSeverity(ValueError):
    """The assessment is not one of the known levels."""


@dataclasses.dataclass(frozen=True)
class Assessment:
    severity: str
    uid: str
    name: str
    at: datetime.datetime


def normalize(value: object) -> str | None:
    """Validate a submitted assessment, treating empty as 'not assessed'."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise UnknownSeverity("severity must be text")
    value = value.strip().lower()
    if not value:
        return None
    if value not in SEVERITIES:
        raise UnknownSeverity(f"unknown severity: {value!r}")
    return value


def _store_path() -> pathlib.Path | None:
    state_dir = getattr(config.get(), "state_dir_path", None)
    return state_dir / _STORE_FILE if state_dir is not None else None


def _read_all(path: pathlib.Path) -> dict[str, dict[str, object]]:
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {
        project: entries
        for project, entries in data.items()
        if isinstance(entries, dict)
    }


def _write_all(path: pathlib.Path, data: dict[str, dict[str, object]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    temporary.replace(path)


def load(project: str) -> dict[str, str]:
    """The severity recorded for each report of `project`, by message id."""
    path = _store_path()
    if path is None:
        return {}
    result = {}
    for message_id, entry in _read_all(path).get(project, {}).items():
        if not isinstance(message_id, str) or not isinstance(entry, dict):
            continue
        severity = entry.get("severity")
        if severity in SEVERITIES:
            result[message_id] = severity
    return result


def record(
    project: str,
    message_id: str,
    severity: str,
    uid: str,
    name: str,
    now: datetime.datetime | None = None,
) -> Assessment:
    assessment = Assessment(
        severity=severity,
        uid=uid,
        name=name,
        at=now or datetime.datetime.now(tz=datetime.timezone.utc),
    )
    path = _store_path()
    if path is None:
        return assessment
    with _lock:
        data = _read_all(path)
        data.setdefault(project, {})[message_id] = {
            "severity": assessment.severity,
            "uid": assessment.uid,
            "name": assessment.name,
            "at": assessment.at.isoformat(),
        }
        _write_all(path, data)
    return assessment
