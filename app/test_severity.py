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

import datetime
import types

import pytest

from app import severity


def _config(tmp_path, monkeypatch):
    monkeypatch.setattr(
        severity.config, "get",
        lambda: types.SimpleNamespace(state_dir_path=tmp_path),
    )


def test_normalize_accepts_the_known_levels():
    for level in severity.SEVERITIES:
        assert severity.normalize(level) == level


def test_normalize_trims_and_lowercases():
    assert severity.normalize("  HIGH ") == "high"


def test_normalize_treats_empty_as_not_assessed():
    assert severity.normalize(None) is None
    assert severity.normalize("") is None
    assert severity.normalize("  ") is None


def test_normalize_rejects_an_unknown_level():
    with pytest.raises(severity.UnknownSeverity):
        severity.normalize("severe")
    with pytest.raises(severity.UnknownSeverity):
        severity.normalize(3)


def test_record_and_load(tmp_path, monkeypatch):
    _config(tmp_path, monkeypatch)
    at = datetime.datetime(2024, 3, 1, 12, 0, tzinfo=datetime.timezone.utc)

    severity.record("cassandra", "<abc@cassandra.apache.org>", "high", "jdoe", "J. Doe", at)

    assert severity.load("cassandra") == {"<abc@cassandra.apache.org>": "high"}
    assert severity.load("kafka") == {}


def test_record_keeps_the_other_projects(tmp_path, monkeypatch):
    _config(tmp_path, monkeypatch)

    severity.record("cassandra", "<abc@cassandra.apache.org>", "low", "jdoe", "J. Doe")
    severity.record("kafka", "<def@kafka.apache.org>", "critical", "asmith", "A. Smith")

    assert severity.load("cassandra") == {"<abc@cassandra.apache.org>": "low"}
    assert severity.load("kafka") == {"<def@kafka.apache.org>": "critical"}


def test_load_ignores_invalid_entries(tmp_path, monkeypatch):
    _config(tmp_path, monkeypatch)
    (tmp_path / "severity.json").write_text(
        '{"cassandra": {"<a>": {"severity": "severe"}, "<b>": {"severity": "low"}}, "kafka": []}'
    )

    assert severity.load("cassandra") == {"<b>": "low"}
    assert severity.load("kafka") == {}


def test_load_without_a_state_directory(monkeypatch):
    monkeypatch.setattr(
        severity.config, "get",
        lambda: types.SimpleNamespace(),
    )

    assert severity.load("cassandra") == {}
