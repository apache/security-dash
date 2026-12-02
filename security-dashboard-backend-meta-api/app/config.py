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

from asfquart.base import QuartApp
import pathlib
import pydantic
from typing import cast

class ImapOAuthConfig(pydantic.BaseModel):
    """Gmail OAuth client; the refresh token needs the
    https://mail.google.com/ scope (Gmail has no narrower scope that
    allows IMAP)."""

    client_id: str
    client_secret: str
    refresh_token: str

class ImapConfig(pydantic.BaseModel):
    enabled: bool = True
    """When false, renames only change the target directory (git repo),
    not the labels in the mailbox."""

    host: str = "imap.gmail.com"
    port: int = 993
    user: str | None = None
    oauth: ImapOAuthConfig | None = None

    @pydantic.model_validator(mode="after")
    def _check_credentials(self) -> "ImapConfig":
        if self.enabled and (self.user is None or self.oauth is None):
            raise ValueError("imap.user and imap.oauth are required unless imap.enabled is false")
        return self

class AppConfig(pydantic.BaseModel):
    imap: ImapConfig
    """Mailbox access for renaming and merging labels (see app/imap.py)"""

    data_dir: str
    """The target directory the watch-* jobs populate (email-classification)"""

    state_dir: str

    @property
    def data_dir_path(self) -> pathlib.Path:
        return pathlib.Path(self.data_dir)

    @property
    def state_dir_path(self) -> pathlib.Path:
        return pathlib.Path(self.state_dir)

def load_app_config(cfg_path: pathlib.Path) -> AppConfig:
    import yaml

    if not cfg_path.exists():
        raise RuntimeError(f"Config file {cfg_path} does not exist")

    return AppConfig.model_validate(yaml.safe_load(cfg_path.read_text()))

def setup_app_config(quart_app: QuartApp, app_config: AppConfig) -> None:
    quart_app.extensions["app_config"] = app_config

def get() -> AppConfig:
    import asfquart

    return cast("AppConfig", asfquart.APP.extensions["app_config"])
