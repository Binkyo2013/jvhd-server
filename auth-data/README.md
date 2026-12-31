# JVHD authentication data mirror

These three files are a runtime mirror of the canonical public files in:

`https://gitlab.com/binmedia-group/jvhd-sever2/-/tree/main`

- `Member.txt`
- `Hash4.txt`
- `Salt.txt`

Snapshot refreshed from GitLab on 2026-12-31. Render's outbound requests to GitLab were returning HTTP 429, so the server reads this mirror from `raw.githubusercontent.com` instead.

When the canonical GitLab files change, refresh all three files together. Before publishing, verify that every member has a matching entry in Hash4:

`SHA-256(lowercase(username) + trimmed Salt.txt)`

Do not update only one or two files; the server checks the three-file consistency at startup and disables authentication if they disagree.
