# Security

## Reporting a vulnerability

Please don't describe it in a public issue, discussion or pull request.

Use GitHub's private reporting: open the **Security** tab of this repository and choose
**Report a vulnerability**. If you don't see that option, open a public issue that only
asks for a private contact.

**Never attach data from a real device**, not even to a private report: no evidence packages,
audit logs, backups, serial numbers, phone numbers or account names. Use an emulator without
personal data, or describe the structure of the file.

Please say:

- which version or commit you used, and your operating system
- what could happen, and the steps to reproduce it

No response time is promised.

## Supported versions

Corrobora Mobile is in pre-alpha, and nothing has been released. Only the newest commit on `main`
receives fixes. Its acquisition method is **unverified** and not meant for casework.

## What counts

Evidence comes from someone else and is not trusted. Of particular interest:

- a change to a device by a step that is described as read-only
- an acquisition that starts without the authorization, the acknowledged changes or the final
  confirmation that it asks for
- a device or an evidence package that runs code on the examiner's computer, or writes outside
  the chosen output folder
- a changed or incomplete package that the verifier accepts
- content of a device that is sent over a network

Weaknesses in Android, iOS or a phone belong to their makers. Please report those to them.

A wrong or missing result is serious too. Please report it as a normal issue, with a public
test image, unless it also exposes a vulnerability.
