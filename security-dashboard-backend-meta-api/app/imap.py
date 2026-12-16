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

"""Label (mailbox) access over IMAP.

Gmail exposes each label as an IMAP mailbox, with '/' as the hierarchy
delimiter, so renaming the mailbox renames the label.

Authentication is XOAUTH2 with a token obtained from the configured
refresh token (imap.oauth in config.yaml), which needs the
https://mail.google.com/ scope: Gmail has no narrower scope that allows
IMAP.
"""

import base64
import imaplib
import re
import ssl
from contextlib import contextmanager

from app.config import ImapConfig, ImapOAuthConfig

class ImapError(Exception):
    pass

# RFC 6154 special-use mailboxes (and Gmail's \Important): system labels,
# never renamed or merged through this API.
_SPECIAL_USE = {b"\\all", b"\\archive", b"\\drafts", b"\\flagged",
                b"\\junk", b"\\sent", b"\\trash", b"\\important"}
# Not actual labels (e.g. an implied parent of 'foo/bar').
_NOT_A_LABEL = {b"\\noselect", b"\\nonexistent"}

def encode_mailbox(name: str) -> str:
    """Encode a mailbox name in IMAP modified UTF-7 (RFC 3501 5.1.3)."""
    out = []
    pending = []

    def flush():
        if pending:
            b64 = base64.b64encode("".join(pending).encode("utf-16-be")).decode("ascii")
            out.append("&" + b64.rstrip("=").replace("/", ",") + "-")
            pending.clear()

    for c in name:
        if 0x20 <= ord(c) <= 0x7e:
            flush()
            out.append("&-" if c == "&" else c)
        else:
            pending.append(c)
    flush()
    return "".join(out)

def decode_mailbox(name: str) -> str:
    """Decode an IMAP modified UTF-7 mailbox name."""
    def replace(m):
        b64 = m.group(1)
        if not b64:
            return "&"
        b64 = b64.replace(",", "/")
        return base64.b64decode(b64 + "=" * (-len(b64) % 4)).decode("utf-16-be")
    return re.sub(r"&([A-Za-z0-9+,]*)-", replace, name)

def _quote(s: str) -> str:
    # imaplib sends arguments verbatim
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'

def _unquote(s: bytes) -> bytes:
    if s.startswith(b'"') and s.endswith(b'"'):
        return re.sub(rb"\\(.)", rb"\1", s[1:-1])
    return s

_LIST_RE = re.compile(rb'\((?P<flags>[^)]*)\) (?:"(?:[^"\\]|\\.)*"|NIL) (?P<name>.*)$', re.I)

def _parse_list(data) -> list[tuple[set[bytes], str]]:
    """Parse imaplib LIST data into (lowercased flags, decoded name) pairs."""
    result = []
    for item in data:
        if item is None:
            # imaplib's representation of an empty result
            continue
        if isinstance(item, tuple):
            # name sent as a literal: (b'(flags) "/" {n}', b'name')
            head, name = item[0], item[1]
            m = _LIST_RE.match(head)
        else:
            m = _LIST_RE.match(item)
            name = _unquote(m.group("name")) if m else b""
        if not m:
            raise ImapError(f"unexpected LIST response {item!r}")
        flags = {f.lower() for f in m.group("flags").split()}
        result.append((flags, decode_mailbox(name.decode("ascii"))))
    return result

_UID_RE = re.compile(rb"\bUID (\d+)")

def _parse_fetch(data) -> list[tuple[str, bytes]]:
    """Parse imaplib UID FETCH data for (UID BODY[...]) into (uid, body)
    tuples."""
    # Each message is a (text before the literal, literal) tuple followed
    # by the rest of the response (b')', which may hold items too).
    result = []
    current = None
    for item in data:
        if isinstance(item, tuple):
            if current:
                result.append(current)
            current = [item[0], item[1]]
        elif item is not None and current is not None:
            current[0] += b" " + item
    if current:
        result.append(current)
    parsed = []
    for text, body in result:
        uid = _UID_RE.search(text)
        if not uid:
            raise ImapError(f"no UID in FETCH response {text!r}")
        parsed.append((uid.group(1).decode("ascii"), body))
    return parsed

def _header_message_id(headers: bytes) -> str | None:
    import email.parser
    value = email.parser.BytesHeaderParser().parsebytes(headers).get("Message-ID")
    return str(value).strip() if value is not None else None

def _oauth_token(oauth: ImapOAuthConfig) -> str:
    from google.auth.transport.requests import Request
    from google.oauth2.credentials import Credentials

    creds = Credentials(
        token=None,
        refresh_token=oauth.refresh_token,
        token_uri="https://oauth2.googleapis.com/token",
        client_id=oauth.client_id,
        client_secret=oauth.client_secret,
        scopes=["https://mail.google.com/"],
    )
    creds.refresh(Request())
    return creds.token

class Mailboxes:
    def __init__(self, conn: imaplib.IMAP4):
        self._conn = conn

    def _list(self, pattern: str) -> list[tuple[set[bytes], str]]:
        typ, data = self._conn.list('""', _quote(pattern))
        if typ != "OK":
            raise ImapError(f"LIST {pattern!r} failed: {data!r}")
        return _parse_list(data)

    def kind(self, name: str) -> str | None:
        """'user' for a renameable label, 'system' for INBOX/special-use, None if absent."""
        for flags, found in self._list(encode_mailbox(name)):
            if found != name or flags & _NOT_A_LABEL:
                continue
            if name.upper() == "INBOX" or name.startswith("[") or flags & _SPECIAL_USE:
                return "system"
            return "user"
        return None

    def has_children(self, name: str) -> bool:
        # '%' matches one hierarchy level; any child at all is enough.
        return bool(self._list(encode_mailbox(name) + "/%"))

    def rename(self, old: str, new: str) -> None:
        typ, data = self._conn.rename(_quote(encode_mailbox(old)), _quote(encode_mailbox(new)))
        if typ != "OK":
            raise ImapError(f"RENAME {old!r} to {new!r} failed: {data!r}")

    def copy_all(self, source: str, target: str) -> None:
        """Copy every message in `source` to `target`.

        On Gmail this adds the target label to the messages (adding it
        again is a no-op).
        """
        typ, data = self._conn.select(_quote(encode_mailbox(source)), readonly=True)
        if typ != "OK":
            raise ImapError(f"EXAMINE {source!r} failed: {data!r}")
        try:
            if int(data[0]) > 0:
                typ, data = self._conn.uid("COPY", "1:*", _quote(encode_mailbox(target)))
                if typ != "OK":
                    raise ImapError(f"COPY from {source!r} to {target!r} failed: {data!r}")
        finally:
            self._conn.close()

    def all_mail(self) -> str:
        """The name of the mailbox holding every message (Gmail's 'All
        Mail', whose name depends on the account's language)."""
        for flags, name in self._list("*"):
            if b"\\all" in flags:
                return name
        raise ImapError("no \\All mailbox found")

    def find_messages(self, mailbox: str, message_id: str) -> list[str]:
        """The UIDs of the messages in `mailbox` whose Message-ID is
        `message_id`."""
        typ, data = self._conn.select(_quote(encode_mailbox(mailbox)), readonly=True)
        if typ != "OK":
            raise ImapError(f"EXAMINE {mailbox!r} failed: {data!r}")
        try:
            typ, data = self._conn.uid("SEARCH", "HEADER", "Message-ID", _quote(message_id))
            if typ != "OK":
                raise ImapError(f"SEARCH {message_id!r} in {mailbox!r} failed: {data!r}")
            uids = b" ".join(d for d in data if d).split()
            if not uids:
                return []
            # SEARCH HEADER matches substrings: check the actual header.
            typ, data = self._conn.uid("FETCH", b",".join(uids).decode("ascii"),
                                       "(UID BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)])")
            if typ != "OK":
                raise ImapError(f"FETCH {message_id!r} in {mailbox!r} failed: {data!r}")
            return [uid for uid, headers in _parse_fetch(data) if _header_message_id(headers) == message_id]
        finally:
            self._conn.close()

    def copy(self, source: str, uids: list[str], target: str) -> None:
        """Copy messages `uids` in `source` to `target`.

        On Gmail this adds the target label to the messages (adding it
        again is a no-op).
        """
        typ, data = self._conn.select(_quote(encode_mailbox(source)), readonly=True)
        if typ != "OK":
            raise ImapError(f"EXAMINE {source!r} failed: {data!r}")
        try:
            typ, data = self._conn.uid("COPY", ",".join(uids), _quote(encode_mailbox(target)))
            if typ != "OK":
                raise ImapError(f"COPY from {source!r} to {target!r} failed: {data!r}")
        finally:
            self._conn.close()

    def delete(self, name: str) -> None:
        """Delete mailbox `name`. On Gmail this removes the label; the
        messages themselves stay (in All Mail and their other labels)."""
        typ, data = self._conn.delete(_quote(encode_mailbox(name)))
        if typ != "OK":
            raise ImapError(f"DELETE {name!r} failed: {data!r}")

@contextmanager
def connect(cfg: ImapConfig):
    """Yields a logged-in Mailboxes. Raises ImapError on connection/login failure."""
    assert cfg.enabled and cfg.user is not None and cfg.oauth is not None
    host, port, user = cfg.host, cfg.port, cfg.user
    try:
        conn = imaplib.IMAP4_SSL(host, port, ssl_context=ssl.create_default_context(), timeout=60)
    except (OSError, imaplib.IMAP4.error) as e:
        raise ImapError(f"connecting to {host}:{port} failed: {e}")
    try:
        try:
            token = _oauth_token(cfg.oauth)
            conn.authenticate("XOAUTH2", lambda _: f"user={user}\x01auth=Bearer {token}\x01\x01".encode())
        except imaplib.IMAP4.error as e:
            raise ImapError(f"login as {user} failed: {e}")
        yield Mailboxes(conn)
    finally:
        try:
            conn.logout()
        except Exception:
            pass
