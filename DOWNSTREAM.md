# Attestation service boundaries

Upstream provenance is recorded in [UPSTREAM.json](UPSTREAM.json). The upstream license is retained in [LICENSE](LICENSE). Package IDs and protocol names remain unchanged.

The trusted device record controls StrongBox requirements. An allowlisted record that does not require StrongBox permits TEE-backed attestation only after certificate-chain, verified-boot key and locked-boot checks. Other records require StrongBox by default. A display-name change cannot alter that policy.

DiamaneOS and GrapheneOS release signatures use distinct Auditor pairing variants. Empty signature pins accept nothing. Verified-boot keys come from explicit allowlist entries. Sample submission is removed, and request diagnostics are disabled.

## DiamaneOS phones with a manufacturer root

A phone whose chain ends at one of the pinned Google roots pairs under the same rules as upstream's phones with an OS key of their own. It must be locked, report self-signed verified boot with a configured OS key, attest at the configured security level and meet the minimum attestation and KeyMint versions. No release list, bound challenge or approval is involved.

A phone paired without a manufacturer root can pair again once its keys chain to one. The new pairing is a device of its own, and the old one keeps verifying until Auditor drops it after the server accepted the new one. The account holder then retires the old record.

## Pairings without a manufacturer root

Some phones attest only with keys that chain to no manufacturer root. A second trust profile accepts their first pairing under these conditions:

- The report comes from `de.diamaneos.auditor` with the DiamaneOS Auditor signer.
- The phone is locked, boots with a configured OS key and reports self-signed verified boot.
- Boot hash, OS version, patch levels, KeyMint and attestation versions exactly match an entry of the signed release list.
- The challenge was issued to the same account and answered within 30 seconds.

The person pairing confirms in Auditor how the phone was set up. The web interface and emails label these devices "First pairing not verified by hardware". Response time and certificate encoding only flag a pairing for review.

A new device of this kind waits until the logged-in account holder approves it, after an email with its details. Until then it is not monitored and raises no alerts. Rejecting it removes it. An account can have at most three such devices waiting.

Later checks follow the pinned chain like any other pairing. Their boot hash must stay on the release list. A paired device's report is authenticated with its pinned key first, so any failed check from it raises a failure alert. A replayed report cannot.

Without an accepted release list the server answers 503 and records nothing.

Device details and trusted keys are in `src/main/resources/app/attestation/server/diamaneos-trust.json`. Test deployments can replace it with `-Ddiamaneos.trust=<file>`.

The release pipeline places the signed list in the working directory as `releases.json`, or at `-Ddiamaneos.releases=<file>`. A list that fails verification or has a lower sequence than an accepted one is ignored.

The account page's Add this phone link carries the account, so a site could make its own. Auditor therefore takes that link only with a one-time code it put in the page's address itself. Without the code it opens the account page instead.

When a device stops checking in after a newer device joined the same account, the web interface and an email ask whether the old phone was reset.

Retiring it is one explicit action by the logged-in account holder. The record and its history stay, alerts stop and its checks are refused.

An alert address must be one ASCII mailbox, since alerts are sent without SMTPUTF8 and to one recipient, and cannot be one of the project's own mailboxes. Addresses already stored stay as they are.

The database retains accounts, device pairing information, verification history and optional alert addresses. Retention behavior is implemented in [Maintenance.java](src/main/java/app/attestation/server/Maintenance.java).

The [Debian deployment](https://github.com/DiamaneOS/infrastructure/tree/main/debian) separates root-owned code from application-writable encrypted state. The service account has no login or deployment permissions. `nginx/service-state.conf` controls public enrollment.

The inherited website publisher is disabled. The site's pages are rewritten for DiamaneOS, and the donation pages are removed. The staged server configuration excludes upstream website assets and identity files. Nginx blocks their legacy donation and signing paths even when enrollment is enabled.
