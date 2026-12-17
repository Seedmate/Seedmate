# Security policy

Seedmate is an offline device that holds bitcoin seeds while it is in use
and signs transactions. A security problem in it can cost someone their
funds, so reports are welcome and taken seriously.

## How to report a problem

Write to **support@seedmate.net**.

- Use the subject "SECURITY:" followed by a short title for a security
  problem, and "SUPPORT:" for any other problem or question.
- Say which firmware and bootloader you have (SETTINGS > MCU SERIAL NUMBER
  shows both, and the screen of the bootloader its version), and the
  hardware revision printed on the board if you know it.
- Describe what you did, what you expected and what the device did. Steps
  that reproduce it, a photo of the screen or a test file help most.
- **Never send a real seed, passphrase, xpub, descriptor, address or PSBT
  of a wallet that holds funds.** Rebuild the case with test seeds, or describe it.

Please do not publish a security problem (issue tracker, forum, social
media) until a fix is released or we agree on a date. If we do not answer
within 14 days, write again; if there is still no answer you may publish it.

**Before the first release:** no device has shipped yet, so until the first
release is announced every problem can be discussed in public, and the
audit campaign of [AUDIT.md](AUDIT.md) is open.

## What happens next

1. We acknowledge the report within 7 days and say whether we can reproduce
   it.
2. A security problem is assessed against the risks of the security
   analysis (`SW/docs/qa/security-analysis.md`) and recorded in the register
   of field reports (`SW/docs/qa/field-security-reports.md`), by id only
   until the fix is out.
3. The fix goes into a signed firmware release; the release notes
   (`SW/docs/release-notes.md`) say what was fixed and, if the reporter
   agrees, credit them. If there is something users can do before the fix
   (a work-around), it is published as soon as it does not put others at
   risk.
4. We tell the reporter what was done and when.

## Supported versions

The latest release of the firmware and of the bootloader. Since an older
firmware can always be installed by choice (the device shows its signature
result), fixes are made on the latest release only.

## Third-party code

The firmware reuses some open source libraries (listed in
`THIRD_PARTY_NOTICES.md` and assessed in `SW/docs/qa/software-reuse-file.md`).
Their security advisories are watched as that file says; a problem found
in one of them can be reported here too.
