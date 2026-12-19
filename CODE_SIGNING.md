# Code signing policy

## Status

The current public EXE is unsigned. The application to SignPath Foundation
has been submitted through its official form, which displayed a submission
confirmation. Approval, integration and a signed release are pending.

If accepted, the planned attribution is
“Free code signing provided by [SignPath.io](https://signpath.io/),
certificate by [SignPath Foundation](https://signpath.org/).”
This describes the requested arrangement and does not claim current sponsorship.

## Roles

- Author and maintainer — [Harsh-9110](https://github.com/Harsh-9110)
- Reviewer — Harsh-9110 reviews incoming changes before release
- Release approver — Harsh-9110 manually approves each signing request

The release approver must use MFA for GitHub and SignPath before signing is enabled.
Signing credentials must stay within the signing provider. They must never be
committed to this repository. Only this project's builds from reviewed source
are eligible for signing. Upstream libraries retain their own notices.

## Build and release

The Windows build workflow tests the source and produces an unsigned artifact
with a SHA-256 checksum. A future SignPath integration will consume an artifact
from that verified build and require approval before signing.
No workflow currently publishes releases or requests signatures automatically.
The older v1.0.0 GitHub asset was built locally before this workflow existed.

## Privacy

FileMatch does not transfer any information to other networked systems unless
specifically requested by the user or the person installing or operating it.
See [Privacy policy](PRIVACY.md).
