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

"""Human-readable names for PMCs.

PMC ids are what the data directory and urls use, but they are not what the
project calls itself: `logging-log4j2` is "Apache Log4j 2", and `httpd` is
"Apache HTTP Server". The names come from projects.apache.org, are cached in
the state directory, and refreshed periodically.
"""

from __future__ import annotations

import asyncio
import datetime
import json
import pathlib

import aiohttp

_COMMITTEES_URL = "https://projects.apache.org/json/foundation/committees.json"
_RETIRED_COMMITTEES_URL = "https://projects.apache.org/json/foundation/committees-retired.json"
_CACHE_FILE = "project-names.json"
_REFRESH_INTERVAL = datetime.timedelta(days=1)
_TIMEOUT_SECONDS = 30

_names: dict[str, str] = {}


def display_name(pmc: str) -> str:
    """How a PMC is named in prose, with a fallback for ids we don't know."""
    return _names.get(pmc) or pmc.capitalize()


def _short_name(name: str) -> str:
    return name.removeprefix("Apache ").strip()


def parse_names(entries: object) -> dict[str, str]:
    """Map PMC ids to their names from the projects.apache.org JSON."""
    if not isinstance(entries, list):
        return {}
    names = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        pmc = entry.get("id")
        name = entry.get("name")
        if isinstance(pmc, str) and pmc.strip() and isinstance(name, str):
            short_name = _short_name(name)
            if short_name:
                names[pmc] = short_name
    return names


def load_cached(state_dir: pathlib.Path) -> None:
    """Use the last known names, so a failed refresh does not lose them."""
    try:
        cached = json.loads((state_dir / _CACHE_FILE).read_text())
    except (OSError, ValueError):
        return
    if isinstance(cached, dict):
        _names.update({pmc: name for pmc, name in cached.items() if isinstance(name, str)})


def _store(state_dir: pathlib.Path, names: dict[str, str]) -> None:
    path = state_dir / _CACHE_FILE
    temporary = path.with_suffix(".json.tmp")
    try:
        temporary.write_text(json.dumps(names, indent=2, sort_keys=True) + "\n")
        temporary.replace(path)
    except OSError as e:
        print(f"Could not cache project names in {path}: {e!r}")


async def refresh(state_dir: pathlib.Path) -> None:
    """Fetch the current names, keeping the cached ones on failure."""
    names: dict[str, str] = {}
    timeout = aiohttp.ClientTimeout(total=_TIMEOUT_SECONDS)
    try:
        async with aiohttp.ClientSession(timeout=timeout) as session:
            for url in (_COMMITTEES_URL, _RETIRED_COMMITTEES_URL):
                async with session.get(url) as response:
                    response.raise_for_status()
                    names.update(parse_names(await response.json()))
    except (aiohttp.ClientError, asyncio.TimeoutError, ValueError) as e:
        print(f"Could not fetch project names: {e!r}")
        return
    if not names:
        return
    _names.update(names)
    _store(state_dir, _names)


async def refresh_periodically(state_dir: pathlib.Path) -> None:
    while True:
        await refresh(state_dir)
        await asyncio.sleep(_REFRESH_INTERVAL.total_seconds())
