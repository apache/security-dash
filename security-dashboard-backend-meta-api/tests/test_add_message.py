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

import contextlib
import json
import subprocess

import pytest

from app import imap
from app.add_message import add_message, report_entry, validate_message_id
from app.config import ImapConfig, ImapOAuthConfig
from app.model import Change, ReportEntry
from app.target import ChangeError

MID = "<CAexample123@mail.gmail.com>"
REPORT = "apisix/2026-05-18 configs wf triage"

HEADERS = b"Subject: x\r\nMessage-ID: " + MID.encode() + b"\r\n\r\n"

ENTRY = ReportEntry(mailtime=1700000000, subj="Café issue", from_="Alice <alice@example.org>",
                    to="security@example.org", message_id=MID)

def test_report_entry():
    # Same keys, in the same order, as watch-changes writes
    assert list(report_entry(ENTRY).items()) == [
        ("mailtime", 1700000000),
        ("subj", "Café issue"),
        ("from", "Alice <alice@example.org>"),
        ("to", "security@example.org"),
        ("cc", ""),
        ("reply_to", ""),
        ("message_id", MID),
    ]

@pytest.mark.parametrize("message_id", [MID, "<a.b+c=d/e@[127.0.0.1]>"])
def test_valid_message_id(message_id):
    validate_message_id(message_id)

@pytest.mark.parametrize("message_id", [
    "", "a@b", "<a@b", "<a@b> ", "<a b@c>", '<a"b@c>', "<a\\b@c>", "<a<b@c>", "<a@b>\r\nX: y", "<>",
])
def test_invalid_message_id(message_id):
    with pytest.raises(ChangeError) as e:
        validate_message_id(message_id)
    assert e.value.status == 400

def test_parse_fetch():
    data = [
        (b'1 (UID 5 BODY[HEADER.FIELDS (MESSAGE-ID)] {9}', b"Subj: x\r\n"),
        b")",
        (b'2 (BODY[HEADER.FIELDS (MESSAGE-ID)] {9}', b"Subj: y\r\n"),
        b" UID 6)",
    ]
    assert imap._parse_fetch(data) == [("5", b"Subj: x\r\n"), ("6", b"Subj: y\r\n")]

class FakeMailboxes:
    def __init__(self, mailboxes: dict[str, dict[str, bytes]]):
        # mailbox -> uid -> headers
        self.mailboxes = mailboxes
        self.copied = []

    def all_mail(self):
        return "[Gmail]/All Mail"

    def find_messages(self, mailbox, message_id):
        return [uid for uid, headers in self.mailboxes.get(mailbox, {}).items()
                if imap._header_message_id(headers) == message_id]

    def copy(self, source, uids, target):
        self.copied.append((source, uids, target))

    def __getattr__(self, name):
        # Only the mailbox step may use the mailbox.
        raise AssertionError(f"unexpected Mailboxes.{name}")

@pytest.fixture
def target_dir(tmp_path):
    def git(*args):
        subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)
    git("init", "-q")
    git("config", "user.email", "test@example.org")
    git("config", "user.name", "test")
    (tmp_path / ".gitignore").write_text(".security-dashboard-backend.lock\n*.tmp\n")
    (tmp_path / "apisix").mkdir()
    (tmp_path / "apisix" / f"{REPORT.split('/')[1]}.json").write_text(json.dumps([
        {"mailtime": 1600000000, "subj": "old", "from": "", "to": "", "cc": "", "reply_to": "",
         "message_id": "<old@example.org>"},
        {"mailtime": 1800000000, "subj": "new", "from": "", "to": "", "cc": "", "reply_to": "",
         "message_id": "<new@example.org>"},
    ], indent=2))
    git("add", "-A")
    git("commit", "-q", "-m", "init")
    return tmp_path

@pytest.fixture
def mailboxes(monkeypatch):
    fake = FakeMailboxes({
        REPORT: {},
        "[Gmail]/All Mail": {"42": HEADERS},
    })

    @contextlib.contextmanager
    def connect(cfg):
        yield fake
    monkeypatch.setattr(imap, "connect", connect)
    return fake

IMAP_CFG = ImapConfig(user="x", oauth=ImapOAuthConfig(client_id="a", client_secret="b", refresh_token="c"))
CHANGE = Change(user="alice", tool="pytest", comment="belongs here")

def test_add_message(target_dir, mailboxes):
    add_message(str(target_dir), IMAP_CFG, CHANGE, REPORT, ENTRY)

    entries = json.loads((target_dir / f"{REPORT}.json").read_text())
    assert [e["message_id"] for e in entries] == ["<old@example.org>", MID, "<new@example.org>"]
    assert entries[1] == report_entry(ENTRY)
    assert mailboxes.copied == [("[Gmail]/All Mail", ["42"], REPORT)]

    log = subprocess.run(["git", "log", "-1", "--format=%B"], cwd=target_dir,
                         capture_output=True, text=True, check=True).stdout
    assert log.startswith(f"Add email {MID} to report '{REPORT}'")
    assert "Requested-by: alice" in log

def head(target_dir):
    return subprocess.run(["git", "rev-parse", "HEAD"], cwd=target_dir,
                          capture_output=True, text=True, check=True).stdout.strip()

def test_add_message_without_report_file(target_dir, mailboxes):
    (target_dir / f"{REPORT}.json").unlink()
    (target_dir / "gmail_label_cache-watch-changes.json").write_text(json.dumps({"Label_1": REPORT}))
    add_message(str(target_dir), IMAP_CFG, CHANGE, REPORT, ENTRY)
    assert not (target_dir / f"{REPORT}.json").exists()
    assert mailboxes.copied == [("[Gmail]/All Mail", ["42"], REPORT)]

def test_already_in_report(target_dir, mailboxes):
    add_message(str(target_dir), IMAP_CFG, CHANGE, REPORT, ENTRY)
    before = head(target_dir)
    with pytest.raises(ChangeError) as e:
        add_message(str(target_dir), IMAP_CFG, CHANGE, REPORT, ENTRY)
    assert e.value.status == 409
    assert head(target_dir) == before
    assert len(mailboxes.copied) == 1

def test_email_not_in_mailbox(target_dir, mailboxes):
    # Only found out in the mailbox step, after committing locally.
    other = ReportEntry(mailtime=1, from_="", message_id="<other@example.org>")
    with pytest.raises(ChangeError) as e:
        add_message(str(target_dir), IMAP_CFG, CHANGE, REPORT, other)
    assert e.value.status == 502
    assert head(target_dir) in e.value.message
    assert mailboxes.copied == []

@pytest.mark.parametrize("report, status", [("nope/x", 404), ("[Gmail]/All Mail", 400)])
def test_bad_report(target_dir, mailboxes, report, status):
    before = head(target_dir)
    with pytest.raises(ChangeError) as e:
        add_message(str(target_dir), IMAP_CFG, CHANGE, report, ENTRY)
    assert e.value.status == status
    assert head(target_dir) == before
    assert mailboxes.copied == []

def test_imap_disabled(target_dir):
    add_message(str(target_dir), ImapConfig(enabled=False), CHANGE, REPORT, ENTRY)
    entries = json.loads((target_dir / f"{REPORT}.json").read_text())
    assert MID in [e["message_id"] for e in entries]

def test_endpoint_request_body(monkeypatch):
    import quart
    import quart_schema
    import app as app_module

    calls = []
    monkeypatch.setattr(app_module, "add_message", lambda *args: calls.append(args))
    monkeypatch.setattr(app_module.config, "get", lambda: type("C", (), {"data_dir_path": "/t", "imap": None})())
    quart_app = quart.Quart(__name__)
    quart_schema.QuartSchema(quart_app, openapi_path=None, swagger_ui_path=None, convert_casing=True)
    quart_app.register_blueprint(app_module.API)

    async def post(body):
        return await quart_app.test_client().post("/reports/add-message", json=body)

    body = {
        "report": REPORT,
        "email": {"mailtime": 1700000000, "subj": "s", "from": "a@example.org",
                  "replyTo": "r@example.org", "messageId": MID},
        "user": "alice", "tool": "pytest", "comment": "",
    }
    import asyncio
    response = asyncio.run(post(body))
    assert response.status_code == 200
    (_, _, data, report, entry), = calls
    assert report == REPORT
    assert report_entry(entry) == {"mailtime": 1700000000, "subj": "s", "from": "a@example.org", "to": "",
                                   "cc": "", "reply_to": "r@example.org", "message_id": MID}

    del body["email"]["from"]
    assert asyncio.run(post(body)).status_code == 400
