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

import pytest

from app import accept
from app.accept import accepted_name, accept_report
from app.config import ImapConfig
from app.model import Change
from app.target import ChangeError


@pytest.mark.parametrize("report, expected", [
    # 'wf ...' postfix is replaced
    ("apisix/2026-05-18 configs wf triage", "apisix/2026-05-18 configs wf cve-allocation"),
    # bare 'wf' postfix
    ("apisix/2026-05-18 configs wf", "apisix/2026-05-18 configs wf cve-allocation"),
    # no postfix: one is added
    ("apisix/2026-05-18 configs", "apisix/2026-05-18 configs wf cve-allocation"),
    # a 'wf' in a parent component is not a postfix
    ("a wf b/report", "a wf b/report wf cve-allocation"),
])
def test_without_cve_id(report, expected):
    assert accepted_name(report, None) == expected


def test_empty_cve_id_is_like_none():
    assert accepted_name("apisix/x wf triage", "") == "apisix/x wf cve-allocation"


@pytest.mark.parametrize("report, expected", [
    ("apisix/2026-05-18 configs wf cve-allocation", "apisix/CVE-2026-12345 configs"),
    ("apisix/2026-05-18 configs wf triage", "apisix/CVE-2026-12345 configs"),
    ("apisix/2026-05-18", "apisix/CVE-2026-12345"),
    ("2026-05-18 configs", "CVE-2026-12345 configs"),
    ("a/b/2026-05-18 configs", "a/b/CVE-2026-12345 configs"),
])
def test_with_cve_id(report, expected):
    assert accepted_name(report, "CVE-2026-12345") == expected
