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

import os

import pytest

from app.target import ChangeError, label_path


@pytest.mark.parametrize("name", ["apisix/2026-05-18 configs wf triage", "a", "a/b/c"])
def test_label_path(tmp_path, name):
    assert label_path(str(tmp_path), name) == os.path.join(str(tmp_path), f"{name}.json")


@pytest.mark.parametrize("name", ["", "/etc/passwd", "../x", "a/../../x", "a/./b", "a//b", "a/", ".x", "a\\b", "a\0b"])
def test_label_path_invalid_name(tmp_path, name):
    with pytest.raises(ChangeError) as e:
        label_path(str(tmp_path), name)
    assert e.value.status == 400

