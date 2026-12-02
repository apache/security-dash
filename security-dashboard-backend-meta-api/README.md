Separate API for administrative ('meta') actions on the tracked data

Like security-dashboard-backend-api, this API trusts its callers: it
is only for use by the dashboard and must be restricted at the network
level. Operations are intentionally restrictive to reduce the chance of
invalid/unwanted actions.

Unlike security-dashboard-backend-api, this application has write access
to the mailbox over IMAP (Gmail exposes each label as an IMAP mailbox)
and to the target directory (email-classification).

## Running

Copy `config.yaml.example` to `config.yaml` and populate.

Then, from this directory (uv picks up the workspace from the root):

    uv run hypercorn 'app:create_app()'
