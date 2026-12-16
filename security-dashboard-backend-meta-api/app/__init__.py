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

"""Security dashboard 'meta' API: administrative actions on the tracked data"""

import asyncio
import os
import pathlib

import asfquart
import quart
import quart_schema

from app import config
from app.config import AppConfig
from app.accept import accept_report
from app.add_message import add_message
from app.merge import merge_reports
from app.model import AcceptReport, AddMessageToReport, MergeReports, RejectReport, RenameLabel
from app.reject import reject_report
from app.rename import rename_label
from app.target import ChangeError

def _ensure_state_dir(app_config: AppConfig) -> None:
    state_dir_path = app_config.state_dir_path
    if not state_dir_path.exists():
        state_dir_path.mkdir(parents=True)
    elif not state_dir_path.is_dir():
        raise NotADirectoryError(f"State directory '{state_dir_path}' is not a directory")

API = quart.Blueprint(
        "client",
        __name__,
        url_prefix="/",
)

@API.errorhandler(quart_schema.RequestSchemaValidationError)
async def log_schema_error(e: quart_schema.RequestSchemaValidationError):
    print(
        f"quart schema error on {quart.request.path}: {e.validation_error}"
    )
    return e

@API.route("/labels/rename", methods=["POST"])
@quart_schema.validate_request(RenameLabel)
async def labels_rename(data: RenameLabel):
    app_config = config.get()
    target_dir = str(app_config.data_dir_path)
    try:
        # Blocking (the lock may be held for a while by a watch-* job, and
        # the Gmail and git calls are synchronous), so keep it off the
        # event loop.
        await asyncio.to_thread(rename_label, target_dir, app_config.imap, data, data.old_name, data.new_name)
    except ChangeError as e:
        print(f"rename '{data.old_name}' to '{data.new_name}' by {data.user} via {data.tool} refused: {e.message}")
        quart.abort(e.status, e.message)
        return
    print(f"renamed '{data.old_name}' to '{data.new_name}' by {data.user} via {data.tool}")
    return quart.jsonify({'success': True})

@API.route("/reports/merge", methods=["POST"])
@quart_schema.validate_request(MergeReports)
async def reports_merge(data: MergeReports):
    app_config = config.get()
    target_dir = str(app_config.data_dir_path)
    try:
        # Blocking, like rename.
        await asyncio.to_thread(merge_reports, target_dir, app_config.imap, data, data.source, data.target)
    except ChangeError as e:
        print(f"merge report '{data.source}' into '{data.target}' by {data.user} via {data.tool} refused: {e.message}")
        quart.abort(e.status, e.message)
        return
    print(f"merged report '{data.source}' into '{data.target}' by {data.user} via {data.tool}")
    return quart.jsonify({'success': True})

@API.route("/reports/reject", methods=["POST"])
@quart_schema.validate_request(RejectReport)
async def report_reject(data: RejectReport):
    app_config = config.get()
    target_dir = str(app_config.data_dir_path)
    try:
        # Blocking, like rename.
        new_name = await asyncio.to_thread(reject_report, target_dir, app_config.imap, data, data.report)
    except ChangeError as e:
        print(f"reject report '{data.report}' by {data.user} via {data.tool} refused: {e.message}")
        quart.abort(e.status, e.message)
        return
    print(f"rejected report '{data.report}' as '{new_name}' by {data.user} via {data.tool}")
    return quart.jsonify({'success': True})

@API.route("/reports/accept", methods=["POST"])
@quart_schema.validate_request(AcceptReport)
async def report_accept(data: AcceptReport):
    app_config = config.get()
    target_dir = str(app_config.data_dir_path)
    try:
        # Blocking, like rename.
        new_name = await asyncio.to_thread(accept_report, target_dir, app_config.imap, data, data.report, data.cve_id)
    except ChangeError as e:
        print(f"accept report '{data.report}' by {data.user} via {data.tool} refused: {e.message}")
        quart.abort(e.status, e.message)
        return
    print(f"accepted report '{data.report}' as '{new_name}' by {data.user} via {data.tool}")
    return quart.jsonify({'success': True})

@API.route("/reports/add-message", methods=["POST"])
@quart_schema.validate_request(AddMessageToReport)
async def report_add_message(data: AddMessageToReport):
    app_config = config.get()
    target_dir = str(app_config.data_dir_path)
    try:
        # Blocking, like rename.
        await asyncio.to_thread(add_message, target_dir, app_config.imap, data, data.report, data.email)
    except ChangeError as e:
        print(f"add email {data.email.message_id} to report '{data.report}' by {data.user} via {data.tool} refused: {e.message}")
        quart.abort(e.status, e.message)
        return
    print(f"added email {data.email.message_id} to report '{data.report}' by {data.user} via {data.tool}")
    return quart.jsonify({'success': True})

def _register_routes(quart_app: asfquart.base.QuartApp) -> None:
    quart_schema.QuartSchema(
        quart_app,
        openapi_path=None,
        swagger_ui_path=None,
        convert_casing=True,
    )

    quart_app.register_blueprint(API)

def create_app(test_environment: bool = False) -> asfquart.base.QuartApp:
    app_dir = None
    cfg_file = asfquart.base.CONFIG_FNAME

    app_path = pathlib.Path(os.getcwd())
    app_config = config.load_app_config(app_path / cfg_file)

    if not test_environment:
        _ensure_state_dir(app_config)
        token_file = str((app_config.state_dir_path / "apptoken.txt").absolute())
    else:
        token_file = None

    quart_app = asfquart.construct("security-dashboard-meta-api", app_dir, cfg_file, token_file)

    config.setup_app_config(quart_app, app_config)

    _register_routes(quart_app)

    return quart_app
