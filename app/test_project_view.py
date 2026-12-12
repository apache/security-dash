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

"""End-to-end tests of the project view and its triage endpoint."""

import asfquart
import asyncio
import base64
import functools
import hashlib
import html
import json
import pytest
import re
import types
import urllib.parse

import app as app_module
from app.reports import normalized_message_id

MESSAGE_ID = "<abc@cassandra.apache.org>"
REPORTER = "Jane Reporter <jane@aisle.com>"


def sync(test):
    """Run an async test on its own loop; the suite has no pytest-asyncio."""
    @functools.wraps(test)
    def wrapper(*args, **kwargs):
        return asyncio.run(test(*args, **kwargs))
    return wrapper

_CONFIG = """\
data_dir: {data_dir}
state_dir: {state_dir}
old_cve_close_dates: {{}}
"""


def _write_report(data_dir, pmc, label, *, message_id=MESSAGE_ID, sender=REPORTER):
    pmc_dir = data_dir / pmc
    pmc_dir.mkdir(parents=True, exist_ok=True)
    (pmc_dir / f"{label}.json").write_text(json.dumps([
        {
            "subj": "[SECURITY] a flaw",
            "from": sender,
            "to": f"security@{pmc}.apache.org",
            "message_id": message_id,
            "mailtime": 1700000000,
        }
    ]))


def _build_app(tmp_path, monkeypatch, label="2024-03-01 a flaw", extra="", config=None, sender=REPORTER):
    data_dir = tmp_path / "data"
    _write_report(data_dir, "cassandra", label, sender=sender)
    (tmp_path / "config.yaml").write_text(
        (config or _CONFIG).format(data_dir=data_dir, state_dir=tmp_path / "state") + extra
    )
    monkeypatch.chdir(tmp_path)
    return app_module.create_app(test_environment=True)


@pytest.fixture
def quart_app(tmp_path, monkeypatch):
    return _build_app(tmp_path, monkeypatch)


def _login(monkeypatch, uid="jdoe", fullname="J. Doe", committees=("cassandra",), projects=()):
    async def read(*args, **kwargs):
        return types.SimpleNamespace(
            uid=uid,
            fullname=fullname,
            committees=list(committees),
            projects=list(projects),
            isRoot=False,
        )
    monkeypatch.setattr(asfquart.session, "read", read)


def _anonymous(monkeypatch):
    async def read(*args, **kwargs):
        return None
    monkeypatch.setattr(asfquart.session, "read", read)


async def _triage(client, data, **kwargs):
    return await client.post("/api/project/cassandra/triage", form=data, **kwargs)


@pytest.fixture(autouse=True)
def notification_api(monkeypatch):
    """Stand in for the notification API: record what triage hands it.

    Set `unavailable` to have it fail the way an unreachable API does.
    """
    api = types.SimpleNamespace(decisions=[], unavailable=None)

    async def submit(decision):
        api.decisions.append(decision)
        if api.unavailable:
            raise app_module.triage.TriageUnavailable(api.unavailable)

    monkeypatch.setattr(app_module.triage, "submit", submit)
    return api


@sync
async def test_untriaged_report_gets_a_triage_form(quart_app, monkeypatch):
    _login(monkeypatch)
    response = await quart_app.test_client().get("/project/cassandra")
    body = await response.get_data(as_text=True)

    assert response.status_code == 200
    assert 'action="/api/project/cassandra/triage"' in body
    assert 'name="message_id" value="&lt;abc@cassandra.apache.org&gt;"' in body
    assert 'type="radio" name="action" value="accept"' in body
    assert 'type="radio" name="action" value="reject"' in body
    assert body.count('type="submit"') == 1


@sync
async def test_triage_form_links_to_allocate_a_cve(quart_app, monkeypatch):
    _login(monkeypatch)
    response = await quart_app.test_client().get("/project/cassandra")
    body = await response.get_data(as_text=True)

    assert 'class="triage-if-accept"' in body
    assert 'href="https://cveprocess.apache.org/allocatecve?pmc=cassandra' in body
    assert "messageid=%3Cabc%40cassandra.apache.org%3E" in body
    assert ">Allocate a CVE</a>" in body


@sync
async def test_triage_control_sits_in_the_report_row(quart_app, monkeypatch):
    _login(monkeypatch)
    response = await quart_app.test_client().get("/project/cassandra")
    body = await response.get_data(as_text=True)
    table = body[body.index('<table class="reports-table">'):body.index("</table>")]

    assert '<td class="reports-triage">' in table
    # one row per report: the form is a cell of it, not a row of its own
    assert table.count("<tr") == 1


@sync
async def test_report_row_has_a_stable_anchor(quart_app, monkeypatch):
    """Rows can be linked to, and the link keeps working across reloads."""
    _login(monkeypatch)
    client = quart_app.test_client()
    first = await (await client.get("/project/cassandra")).get_data(as_text=True)
    second = await (await client.get("/project/cassandra")).get_data(as_text=True)

    anchor = re.search(r'<tr id="(AS-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4})">', first)
    assert anchor, first
    assert anchor.group(0) in second
    assert re.search(
        rf'<td class="reports-date"><a href="#{anchor.group(1)}"'
        rf' title="Link to this report: {anchor.group(1)}">\d{{4}}-\d{{2}}-\d{{2}}</a></td>',
        first,
    )


@sync
async def test_report_anchor_is_derived_from_the_message_id(tmp_path, monkeypatch):
    """The anchor identifies the thread, not the title or the state it is in."""
    _login(monkeypatch)
    renamed = _build_app(tmp_path, monkeypatch, label="2024-03-05 a reworded flaw")
    body = await (await renamed.test_client().get("/project/cassandra")).get_data(as_text=True)

    anchor = re.search(r'<tr id="(AS-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4})">', body)
    assert anchor
    expected = base64.b32encode(
        hashlib.sha256(b"abc@cassandra.apache.org").digest()
    ).decode()
    expected = "-".join(expected.rstrip("=")[:12][i:i + 4] for i in range(0, 12, 4))
    assert anchor.group(1) == f"AS-{expected}"


def test_message_id_normalization_keeps_the_anchor_stable():
    """Delimiters, folding whitespace and domain case do not change the anchor."""
    variants = [
        "<abc@cassandra.apache.org>",
        " abc@CASSANDRA.apache.org ",
        "<abc@cassandra.apache.org> (comment)",
        "abc@cassandra.apache.org",
    ]
    assert {normalized_message_id(v) for v in variants} == {
        "abc@cassandra.apache.org"
    }
    # The local part is case-sensitive (RFC 5322, 3.6.4), so it is preserved.
    assert normalized_message_id("<ABC@cassandra.apache.org>") == "ABC@cassandra.apache.org"


@sync
async def test_project_view_loads_the_triage_script(quart_app, monkeypatch):
    """The preview is revealed by triage.js, so the page has to pull it in."""
    _login(monkeypatch)
    client = quart_app.test_client()
    body = await (await client.get("/project/cassandra")).get_data(as_text=True)

    assert '<script src="/assets/js/triage.js"></script>' in body
    assert (await client.get("/assets/js/triage.js")).status_code == 200


@sync
async def test_triage_form_previews_the_email_to_the_reporter(quart_app, monkeypatch):
    _login(monkeypatch)
    response = await quart_app.test_client().get("/project/cassandra")
    body = await response.get_data(as_text=True)

    assert "Jane Reporter &lt;jane@aisle.com&gt;" in body
    # cassandra has no dedicated security list in this config
    assert "security@apache.org, private@cassandra.apache.org" in body
    assert "Re: a flaw" in body
    # both decision paragraphs are rendered; CSS shows the selected one
    assert "confirmed the issue you reported as a vulnerability" in body
    assert "is NOT a vulnerability in Apache Cassandra" in body
    assert "Kind regards,\nJ. Doe\nPMC member for Apache Cassandra" in body


@sync
async def test_preview_falls_back_to_the_asf_id_when_the_name_is_unknown(quart_app, monkeypatch):
    _login(monkeypatch, fullname=None)
    response = await quart_app.test_client().get("/project/cassandra")
    body = await response.get_data(as_text=True)

    assert "Kind regards,\njdoe\nPMC member for Apache Cassandra" in body


@sync
async def test_confirmed_report_gets_a_triage_form(tmp_path, monkeypatch):
    quart_app = _build_app(tmp_path, monkeypatch, label="CVE-2024-1234 a flaw")
    _login(monkeypatch)

    response = await quart_app.test_client().get("/project/cassandra")
    body = await response.get_data(as_text=True)

    assert response.status_code == 200
    assert 'action="/api/project/cassandra/triage"' in body


@sync
async def test_triage_form_offers_the_message_for_editing(quart_app, monkeypatch):
    _login(monkeypatch)
    body = await (await quart_app.test_client().get("/project/cassandra")).get_data(as_text=True)

    assert 'name="body"' in body
    assert f'maxlength="{app_module.triage.MAX_BODY_LENGTH}"' in body


@sync
async def test_form_post_hands_the_edited_body_to_the_notification_api(quart_app, monkeypatch, notification_api):
    _login(monkeypatch)
    message = "Dear reporter,\n\nwe are looking into it."
    await _triage(
        quart_app.test_client(),
        {"message_id": MESSAGE_ID, "action": "accept", "tag": "2024-03-01 a flaw", "body": message},
    )

    decision = notification_api.decisions[0]
    assert decision.body == message


@sync
async def test_duplicate_with_an_edited_body_needs_no_separate_reference(quart_app, monkeypatch, notification_api):
    _login(monkeypatch)
    response = await _triage(
        quart_app.test_client(),
        {
            "message_id": MESSAGE_ID,
            "action": "duplicate",
            "tag": "2024-03-01 a flaw",
            "body": "Dear reporter,\n\nthis is a duplicate of CVE-2024-12345.",
        },
    )

    assert response.status_code == 303
    assert notification_api.decisions[0].action is app_module.triage.TriageAction.DUPLICATE


@sync
async def test_preview_ccs_a_dedicated_security_list_when_the_pmc_has_one(tmp_path, monkeypatch):
    quart_app = _build_app(
        tmp_path, monkeypatch, extra="pmcs_with_security_emails:\n  - cassandra\n"
    )
    _login(monkeypatch)

    response = await quart_app.test_client().get("/project/cassandra")
    body = await response.get_data(as_text=True)

    assert "<dd>security@cassandra.apache.org</dd>" in body
    assert "private@cassandra.apache.org" not in body


@sync
async def test_form_post_redirects_back_to_the_project_view(quart_app, monkeypatch):
    _login(monkeypatch)
    response = await _triage(
        quart_app.test_client(),
        {"message_id": MESSAGE_ID, "action": "accept", "tag": "2024-03-01 a flaw", "feedback": "agreed"},
    )

    assert response.status_code == 303
    assert response.headers["Location"].endswith("/project/cassandra")


@sync
async def test_form_post_hands_the_decision_to_the_notification_api(quart_app, monkeypatch, notification_api):
    _login(monkeypatch)
    await _triage(
        quart_app.test_client(),
        {"message_id": MESSAGE_ID, "action": "accept", "tag": "2024-03-01 a flaw", "feedback": "agreed"},
    )

    decision = notification_api.decisions[0]
    assert decision.action is app_module.triage.TriageAction.ACCEPT
    assert decision.feedback == "agreed"
    assert decision.uid == "jdoe"
    assert decision.report.message_id == MESSAGE_ID


@sync
async def test_form_post_outcome_is_shown_on_the_project_view(quart_app, monkeypatch):
    _login(monkeypatch)
    client = quart_app.test_client()
    response = await _triage(
        client,
        {"message_id": MESSAGE_ID, "action": "accept", "tag": "2024-03-01 a flaw", "feedback": "agreed"},
        follow_redirects=True,
    )
    body = await response.get_data(as_text=True)

    assert response.status_code == 200
    assert "banner-success" in body
    assert "Thanks for triaging and accepting this report" in body


@sync
async def test_form_post_says_so_when_the_notification_api_is_unavailable(
    quart_app, monkeypatch, notification_api
):
    _login(monkeypatch)
    notification_api.unavailable = "the notification API could not be reached"
    response = await _triage(
        quart_app.test_client(),
        {"message_id": MESSAGE_ID, "action": "accept", "tag": "2024-03-01 a flaw", "feedback": "agreed"},
        follow_redirects=True,
    )
    body = await response.get_data(as_text=True)

    # the user is told on the page they came from rather than on an error page
    assert response.status_code == 200
    assert "banner-error" in body
    assert "the notification API could not be reached" in body


@sync
async def test_api_call_gets_json(quart_app, monkeypatch):
    _login(monkeypatch)
    response = await quart_app.test_client().post(
        "/api/project/cassandra/triage",
        json={"message_id": MESSAGE_ID, "action": "accept", "tag": "2024-03-01 a flaw", "feedback": "agreed"},
    )

    assert response.status_code == 200
    assert (await response.get_json())["status"] == "success"


@sync
async def test_api_call_rejects_an_unknown_action(quart_app, monkeypatch):
    _login(monkeypatch)
    response = await quart_app.test_client().post(
        "/api/project/cassandra/triage",
        json={"message_id": MESSAGE_ID, "action": "delete"},
    )

    assert response.status_code == 400


@sync
async def test_api_call_rejects_a_report_of_another_project(quart_app, monkeypatch):
    _login(monkeypatch)
    response = await quart_app.test_client().post(
        "/api/project/cassandra/triage",
        json={"message_id": "<elsewhere@kafka.apache.org>", "action": "accept", "tag": "2024-03-01 a flaw"},
    )

    assert response.status_code == 404


@sync
async def test_triage_requires_membership_of_the_pmc(quart_app, monkeypatch):
    _login(monkeypatch, committees=("kafka",))
    response = await quart_app.test_client().post(
        "/api/project/cassandra/triage",
        json={"message_id": MESSAGE_ID, "action": "accept"},
    )

    assert response.status_code == 403


@sync
async def test_triage_requires_a_login(quart_app, monkeypatch):
    _anonymous(monkeypatch)
    response = await quart_app.test_client().post(
        "/api/project/cassandra/triage",
        json={"message_id": MESSAGE_ID, "action": "accept"},
    )

    assert response.status_code == 401
    assert (await response.get_json())["message"] == "You need to be logged in to access this endpoint."


@sync
async def test_triage_form_has_a_status_element(quart_app, monkeypatch):
    _login(monkeypatch)
    response = await quart_app.test_client().get("/project/cassandra")
    body = await response.get_data(as_text=True)

    assert 'class="triage-status"' in body
    assert 'aria-live="polite"' in body


@sync
async def test_triage_json_success_includes_a_redirect(quart_app, monkeypatch):
    _login(monkeypatch)
    response = await _triage(
        quart_app.test_client(),
        {"message_id": MESSAGE_ID, "action": "accept", "tag": "2024-03-01 a flaw"},
        headers={"Accept": "application/json"},
    )

    assert response.status_code == 200
    body = await response.get_json()
    assert body["status"] == "success"
    assert body["redirect"] == "/project/cassandra"


@sync
async def test_triage_json_success_shows_a_confirmation_on_the_next_page(quart_app, monkeypatch):
    _login(monkeypatch)
    client = quart_app.test_client()
    response = await _triage(
        client,
        {"message_id": MESSAGE_ID, "action": "accept", "tag": "2024-03-01 a flaw"},
        headers={"Accept": "application/json"},
    )

    assert response.status_code == 200
    follow_up = await client.get("/project/cassandra")
    body = await follow_up.get_data(as_text=True)
    assert "Thanks for triaging and accepting this report" in body


@sync
async def test_cross_site_form_post_is_refused(quart_app, monkeypatch):
    _login(monkeypatch)
    response = await _triage(
        quart_app.test_client(),
        {"message_id": MESSAGE_ID, "action": "accept"},
        headers={"Sec-Fetch-Site": "cross-site"},
    )

    assert response.status_code == 403


@sync
async def test_same_site_form_post_is_refused(quart_app, monkeypatch):
    """Another apache.org app is same-site, which SameSite=Strict would allow."""
    _login(monkeypatch)
    response = await _triage(
        quart_app.test_client(),
        {"message_id": MESSAGE_ID, "action": "accept"},
        headers={"Sec-Fetch-Site": "same-site"},
    )

    assert response.status_code == 403


@sync
async def test_same_origin_form_post_is_accepted(quart_app, monkeypatch):
    _login(monkeypatch)
    response = await _triage(
        quart_app.test_client(),
        {"message_id": MESSAGE_ID, "action": "accept"},
        headers={"Sec-Fetch-Site": "same-origin"},
    )

    assert response.status_code == 303


@sync
async def test_post_without_fetch_metadata_is_accepted(quart_app, monkeypatch):
    """API clients send no Sec-Fetch-Site; they are authenticated as usual."""
    _login(monkeypatch)
    response = await quart_app.test_client().post(
        "/api/project/cassandra/triage",
        json={"message_id": MESSAGE_ID, "action": "accept", "tag": "2024-03-01 a flaw"},
    )

    assert response.status_code == 200


# --- allocating a CVE in cveprocess -----------------------------------------


def _allocate_cve_query(body):
    """The query that the report's "allocate CVE" link hands to cveprocess."""
    link = re.search(r'href="(https://cveprocess\.apache\.org/allocatecve\?[^"]*)"', body)
    assert link, "no 'allocate CVE' link on the page"
    return urllib.parse.parse_qs(urllib.parse.urlsplit(html.unescape(link.group(1))).query)


@sync
async def test_allocate_cve_link_passes_the_reporter(tmp_path, monkeypatch):
    """So that cveprocess can credit the reporter and Bcc them on the notification emails."""
    # a '+' has to survive the query string, where it would otherwise read as a space
    quart_app = _build_app(tmp_path, monkeypatch, label="2024-03-01 a flaw wf cve-allocation",
                           sender="Jane Reporter <jane+asf@aisle.com>")
    _login(monkeypatch)

    response = await quart_app.test_client().get("/project/cassandra")
    query = _allocate_cve_query(await response.get_data(as_text=True))

    assert query["reportername"] == ["Jane Reporter"]
    assert query["reporteremail"] == ["jane+asf@aisle.com"]


@sync
async def test_allocate_cve_link_never_passes_the_address_as_the_name(tmp_path, monkeypatch):
    """The name ends up in a public credit, so it must not fall back to the address."""
    quart_app = _build_app(tmp_path, monkeypatch, label="2024-03-01 a flaw wf cve-allocation",
                           sender="jane@aisle.com")
    _login(monkeypatch)

    response = await quart_app.test_client().get("/project/cassandra")
    query = _allocate_cve_query(await response.get_data(as_text=True))

    assert "reportername" not in query
    assert query["reporteremail"] == ["jane@aisle.com"]


@sync
async def test_allocate_cve_link_leaves_out_an_unknown_reporter(tmp_path, monkeypatch):
    # shouldn't happen with a correctly configured list, but reply_to is optional in the
    # case data, and without it the reporter behind a sender the list rewrote is unknown
    quart_app = _build_app(tmp_path, monkeypatch, label="2024-03-01 a flaw wf cve-allocation",
                           sender="Jane Reporter via Security <security@cassandra.apache.org>")
    _login(monkeypatch)

    response = await quart_app.test_client().get("/project/cassandra")
    query = _allocate_cve_query(await response.get_data(as_text=True))

    assert "reportername" not in query
    assert "reporteremail" not in query


# --- dev mode: extra memberships for local development ----------------------

_DEV_CONFIG = _CONFIG + """\
dev_mode: true
dev_committees: [cassandra]
"""


@pytest.fixture
def dev_app(tmp_path, monkeypatch):
    """A server whose config gives logged-in users extra memberships."""
    return _build_app(tmp_path, monkeypatch, config=_DEV_CONFIG)


@sync
async def test_dev_mode_still_needs_a_login(dev_app, monkeypatch):
    _anonymous(monkeypatch)
    response = await dev_app.test_client().get("/project/cassandra")

    assert response.status_code != 200


@sync
async def test_dev_mode_adds_the_dev_committees(dev_app, monkeypatch):
    _login(monkeypatch, committees=("kafka",))
    response = await dev_app.test_client().get("/project/cassandra")
    body = await response.get_data(as_text=True)

    assert response.status_code == 200
    assert 'action="/api/project/cassandra/triage"' in body


@sync
async def test_dev_mode_triages_as_the_logged_in_user(dev_app, monkeypatch, notification_api):
    _login(monkeypatch, uid="jane", fullname="Jane Developer", committees=("kafka",))
    response = await _triage(
        dev_app.test_client(),
        {"message_id": MESSAGE_ID, "action": "accept", "tag": "2024-03-01 a flaw"},
    )

    assert response.status_code == 303
    assert [(d.uid, d.name) for d in notification_api.decisions] == [("jane", "Jane Developer")]


@sync
async def test_dev_committees_are_ignored_without_dev_mode(tmp_path, monkeypatch):
    quart_app = _build_app(tmp_path, monkeypatch, config=_CONFIG + "dev_committees: [cassandra]\n")
    _login(monkeypatch, committees=("kafka",))
    response = await quart_app.test_client().get("/project/cassandra")

    assert response.status_code == 403


def test_dev_mode_defaults_to_off(tmp_path, monkeypatch):
    quart_app = _build_app(tmp_path, monkeypatch)
    assert quart_app.extensions["app_config"].dev_mode is False
