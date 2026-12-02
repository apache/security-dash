"""Code shared by the watch-* jobs and the meta-api.

Kept free of any Gmail/Google imports (and of third-party dependencies)
so every tool can use it without pulling in the others' dependencies or
triggering the import-time read-only login in gmail_gcloud.
"""
