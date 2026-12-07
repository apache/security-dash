import re

_LABEL_NAME_EXTRA_CHARS = set("., /-_():=+#")

# Per-tool label caches in the target directory are named
# gmail_label_cache-<tool>.json (see gmail_label_cache.py in the repository root).
CACHE_FILE_PREFIX = "gmail_label_cache-"

# watch-changes' record of which labels it has refreshed (see
# security-dashboard-backend-watch-changes.py).
LEDGER_FILENAME = "refreshed_labels.json"

# A report label's workflow state postfix: the last ' wf' in the final
# path component, and anything after it. Group 1 is the name before it:
# 'apisix/2026-05-18 configs wf triage' -> 'apisix/2026-05-18 configs'.
WF_POSTFIX = re.compile(r"^(.*) wf(?: [^/]*)?$")

def validate_label_name(name):
    """Reject label names that would escape a target directory when used as a relative path.

    Raises ValueError on disallowed characters, absolute paths, or any '.'/'..'/empty
    path components. Uses an exception rather than `assert` so the check still runs
    under `python -O`.
    """
    if not name:
        raise ValueError(f"label name is empty")
    if not name[0].isalnum():
        raise ValueError(f"label name must start with alphanumeric")
    for c in name:
        if not (c.isalnum() or c in _LABEL_NAME_EXTRA_CHARS):
            raise ValueError(f"label name {name!r} contains disallowed character {c!r}")
    if name.startswith("/"):
        raise ValueError(f"label name {name!r} must not be absolute")
    for part in name.split("/"):
        if part in ("", ".", ".."):
            raise ValueError(f"label name {name!r} contains invalid path component {part!r}")
