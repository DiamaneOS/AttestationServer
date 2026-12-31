# Attestation service boundaries

Upstream provenance is recorded in [UPSTREAM.json](UPSTREAM.json). The upstream license is retained in [LICENSE](LICENSE). Package IDs and protocol names remain unchanged.

The trusted device record controls StrongBox requirements. An allowlisted record that does not require StrongBox permits TEE-backed attestation only after certificate-chain, verified-boot key and locked-boot checks. Other records require StrongBox by default. A display-name change cannot alter that policy.

DiamaneOS and GrapheneOS release signatures use distinct Auditor pairing variants. Empty signature pins accept nothing. Verified-boot keys come from explicit allowlist entries. Sample submission is removed, and request diagnostics are disabled.

## DiamaneOS phones

A chain is accepted only if it ends at one of the pinned Google roots. A DiamaneOS phone then pairs under the same rules as upstream's phones with an OS key of their own. It must be locked, report self-signed verified boot with a configured OS key, attest at the configured security level and meet the minimum attestation and KeyMint versions.

Device details and trusted keys are in `src/main/resources/app/attestation/server/diamaneos-trust.json`. Test deployments can replace it with `-Ddiamaneos.trust=<file>`.

A paired phone's report is authenticated with its pinned key before the other checks. Any failed check of a DiamaneOS phone after that raises an alert with its reason, at most once a day per phone. The stored reason is short and holds no text from the report. A replayed report raises none. Other phones raise the same alerts as upstream.

A chain under any other root is refused with status 400. The log names that reason at most once an hour. A stored record whose chain ends at another root is retired when the server starts. It raises no alerts, and the account page shows how to pair the phone again instead of its details.

The database schema has version 19. Beyond upstream's version 16 it has the GrapheneOS release variant and the columns `failureReason`, `retiredTime` and `retireSuggestedTime`. A stored database can have further columns, which stay unused. The next table rebuild leaves them out.

## Account page and alerts

The account page's Add this phone link carries the account, so a site could make its own. Auditor therefore takes that link only with a one-time code it put in the page's address itself. Without the code it opens the account page instead.

When a device stops checking in after a newer device joined the same account, the web interface and an email ask whether the old phone was reset.

Retiring it is one explicit action by the logged-in account holder. The record and its history stay, alerts stop and its checks are refused.

An alert address must be one ASCII mailbox, since alerts are sent without SMTPUTF8 and to one recipient, and cannot be one of the project's own mailboxes. Addresses already stored stay as they are.

The database retains accounts, device pairing information, verification history and optional alert addresses. Retention behavior is implemented in [Maintenance.java](src/main/java/app/attestation/server/Maintenance.java).

The [Debian deployment](https://github.com/DiamaneOS/infrastructure/tree/main/debian) separates root-owned code from application-writable encrypted state. The service account has no login or deployment permissions. `nginx/service-state.conf` controls public enrollment.

The inherited website publisher is disabled. The site's pages are rewritten for DiamaneOS, and the donation pages are removed. The staged server configuration excludes upstream website assets and identity files. Nginx blocks their legacy donation and signing paths even when enrollment is enabled.

The privacy policy is served while enrollment is closed, so its style sheet `static/privacy.css` has a fixed name. It's a copy of `static/main.css`, and `PagesTest` keeps the two equal. The Impressum page redirects to the main site's while enrollment is closed. The same test checks that every page has the same menu and that the Impressum and the privacy policy name the same address.

`static/releases.json` is the signed release list that Auditor 93.1 checks phones against. The server itself doesn't read it. Nginx serves it as a plain file until the system releases with that version are out of use.
