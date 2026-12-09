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

from app import project_names


def test_parse_names_maps_ids_to_short_names():
    assert project_names.parse_names([
        {"id": "cassandra", "name": "Apache Cassandra"},
        {"id": "logging-log4j2", "name": "Apache Log4j 2"},
    ]) == {"cassandra": "Cassandra", "logging-log4j2": "Log4j 2"}


def test_parse_names_ignores_incomplete_entries():
    assert project_names.parse_names([
        {"id": "cassandra"},
        {"name": "Apache Cassandra"},
        {"id": "", "name": "Apache "},
        "not an entry",
    ]) == {}


def test_display_name_falls_back_to_capitalized_id(monkeypatch):
    monkeypatch.setattr(project_names, "_names", {})
    assert project_names.display_name("cassandra") == "Cassandra"


def test_display_name_uses_a_known_name(monkeypatch):
    monkeypatch.setattr(project_names, "_names", {"logging-log4j2": "Log4j 2"})
    assert project_names.display_name("logging-log4j2") == "Log4j 2"


def test_load_cached_restores_names(tmp_path, monkeypatch):
    (tmp_path / "project-names.json").write_text('{"cassandra": "Cassandra"}')
    names = {}
    monkeypatch.setattr(project_names, "_names", names)

    project_names.load_cached(tmp_path)

    assert names == {"cassandra": "Cassandra"}


def test_load_cached_ignores_a_missing_or_broken_cache(tmp_path, monkeypatch):
    names = {}
    monkeypatch.setattr(project_names, "_names", names)

    project_names.load_cached(tmp_path)
    (tmp_path / "project-names.json").write_text("not json")
    project_names.load_cached(tmp_path)

    assert names == {}
