<!-- SPDX-License-Identifier: Apache-2.0
     https://www.apache.org/licenses/LICENSE-2.0 -->

# Apache Security Dashboard — project manifest

This is the **project configuration** for the Apache Security Dashboard.
Magpie skills load this manifest to resolve the project's identity, repositories and mailing lists;
anything not declared here is inherited from the `ASF` organization profile or the framework defaults.

The dashboard is a service the ASF deploys at <https://dash.security.apache.org>,
not software the ASF releases.
Sections of the framework template that only apply to released software
(CVE allocation, advisories, release trains, product identity) are left out on purpose.

## Identity

| Key | Value |
|---|---|
| `organization` | `ASF` |
| `project_name` | `Apache Security Dashboard` |
| `short_name` | `security-dash` |
| `product_family_url` | `https://github.com/apache/security-dash` |

The project has no website of its own:
the GitHub repository is its project URL,
and <https://dash.security.apache.org> is the deployment.

## Repositories

| Key | Value | Purpose |
|---|---|---|
| `upstream_repo` | `apache/security-dash` | Public codebase where fixes land |
| `upstream_repo_url` | `https://github.com/apache/security-dash` | |
| `upstream_default_branch` | `frontend` | Upstream's default branch — what `<default-branch>` resolves to |
| `upstream_contributing_docs_url` | `https://github.com/apache/security-dash/blob/frontend/CONTRIBUTING.md` | |
| `upstream_security_policy_url` | `https://github.com/apache/security-dash/security/policy` | Inherited from the `apache` organization's policy |

There is no private tracker repository, and no other private repository the skills need to read.
There is no GitHub Projects board.

## Mailing lists

| Key | Value | Notes |
|---|---|---|
| `security_list` | `security@apache.org` | Inbound reports; **not** publicly archived |
| `private_list` | `private@security.apache.org` | Private escalation; **not** publicly archived |
| `users_list` | `security-discuss@community.apache.org` | Public discussion of the dashboard (alongside the repository's GitHub issues); publicly archived |
| `dev_list` | `security-discuss@community.apache.org` | Public discussion of the dashboard (alongside the repository's GitHub issues); publicly archived |
| `commits_list` | `commit@security.apache.org` | Publicly archived |

There is no announcement list:
the dashboard has no releases to announce.

## Source control

The code lives in Git on GitHub.

```yaml
vcs_backend: git
```

## Mail sources

Mail is read from the ASF archives through PonyMail only;
the project does not use the organization's default Gmail backend.

| Backend | Role | Mandatory | Notes |
|---|---|---|---|
| `ponymail` | `primary` | `yes` | ASF mail archive; install per `tools/ponymail/tool.md` in the framework |

```yaml
mail_provider:
  primary: ponymail
  fallback: none
```

## Security workflow configuration

### CVE authority

**This project never publishes CVEs.**
The dashboard is a service the ASF deploys,
not software the ASF releases,
so no CVE is ever allocated or published against this repository.
Reports that the software is faulty are still welcome:
they go to `security@apache.org`
(non-sensitive ones may go to the repository's GitHub issues or `security-discuss@community.apache.org`),
and are fixed without a CVE or an advisory.

```yaml
cve_authority:
  tool: none                   # disable CVE allocation: service, not released software
```

### Security inbox

```yaml
security_inbox:
  address: security@apache.org
```

### Tracker

The project has no Magpie security tracker:
the dashboard at <https://dash.security.apache.org/project/security> is its own tracker.
The tracker-based security skills do not apply to this repository.

### Security cross-reference

```yaml
security_cross_ref:
  tool: osv
  ecosystem: PyPI
```
