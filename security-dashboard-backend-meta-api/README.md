Separate API for administrative ('meta') actions on the tracked data

Like security-dashboard-backend-api, this API trusts its callers: it
is only for use by the dashboard and must be restricted at the network
level. Operations are intentionally restrictive to reduce the chance of
invalid/unwanted actions.

Unlike security-dashboard-backend-api, this application has write access
to the mailbox over IMAP (Gmail exposes each label as an IMAP mailbox)
and to the target directory (email-classification). It writes there through the
same lock as the watch-* jobs, from the shared `security-dashboard-common`
package in this uv workspace (see the root `pyproject.toml`).

## Endpoints

### `POST /labels/rename`

    {"oldName": "foo/2025-01-bar", "newName": "foo/2025-01-baz"}

Renames a (user) label. Holding the target lock, it first applies
the rename to the target directory:

* `git mv` the label's `.json` file, if there is one,
* update the label's name in every `gmail_label_cache-*.json` and in
  `refreshed_labels.json` (matched by name: IMAP has no Gmail label ids),

then renames the mailbox with IMAP `RENAME`. If that fails the local
changes are rolled back before the lock is released, so the other jobs
never see a half-applied rename. The changes are committed as
"Changes by meta-api rename ...".

Because the files already match the new state, the watch-* jobs do no
further work: watch-label-renames sees the rename, finds no `old.json`
to move, and writes a label cache identical to the one already on disk
(so nothing new is committed). A label rename does not create Gmail
history records, so watch-changes is not triggered at all.

Refused with:

* 400: invalid label name, identical names, or a system mailbox
  (INBOX, `[Gmail]/...`, special-use)
* 404: `oldName` is not an existing label
* 409: `newName` already exists (upstream or on disk), or `oldName` has
  nested labels
* 502: the IMAP connection, login or `RENAME` failed (local changes were
  rolled back)

## Running

Copy `config.yaml.example` to `config.yaml`, and provide in the
environment or in a `.env` file in this directory:

* `IMAP_USER`: the mailbox to log in to
* `IMAP_HOST` / `IMAP_PORT`: default `imap.gmail.com` / `993` (TLS)
* either `IMAP_PASSWORD` (for Gmail: an app password), or
  `GMAIL_OAUTH_CLIENT_ID`, `GMAIL_OAUTH_CLIENT_SECRET` and
  `GMAIL_OAUTH_REFRESH_TOKEN` for XOAUTH2. For IMAP, Gmail requires the
  token to have the full `https://mail.google.com/` scope, so use a
  separate token from the (`gmail.readonly`) one the watch-* jobs use.

Then, from this directory (uv picks up the workspace from the root):

    uv run hypercorn 'app:create_app()'
