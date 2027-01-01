# Changelog

Versions 1.19.3–1.19.13 were assigned retrospectively to completed main-branch updates when version tracking was corrected in 1.19.13. These entries describe source changes, not separately published releases or Docker tags. The existing published v1.19.2 tag is unchanged and includes some subsequently numbered work.

## 1.20.38 — Deployment documentation for v1.20.37

1. Pin Docker Hub and fixed-version installation examples to the published 1.20.37 image and matching Git tag.
2. Explain the temporary HTTP 503 response while the saved TLS settings are restored. This revision updates documentation and source version metadata only.

## 1.20.37 — Session and API key revocation, list integrity and startup protection

1. Serialize login and session creation with credential changes. Commit password updates and session revocation together. Prevent overlapping API key reloads from restoring revoked keys.
2. Reject incomplete downloads when their byte count differs from Content-Length, preserving the previous list.
3. Return HTTP 503 from the Caddy bootstrap until Blockinator applies the saved HTTP and TLS configuration.

## 1.20.36 — Deployment documentation for v1.20.35

1. Pair the published Docker image `1.20.35` with the `v1.20.35` configuration in installation and development examples.
2. Recreate both Compose services during the upgrade so Caddy and Blockinator share loopback. This revision only changes documentation and source version metadata.

## 1.20.35 — Protect Caddy management, console pages and list refreshes

1. Bind the Caddy admin API to shared loopback in Compose and trust forwarded headers only from loopback by default. Recreate both services using the matching Compose and bootstrap files.
2. Prevent other pages from embedding the management console in a frame.
3. Enforce an overall 30-second list download deadline. Activate completed list changes while slower sources are still being fetched.

## 1.20.34 — Endpoint matching and resolver resource limits

1. Match IPv4-mapped endpoint targets consistently on save, policy reload and preview, including existing stored targets.
2. Limit PTR tracking to 16,384 clients and retire clients after seven idle days without removing query history.
3. Reject unknown API key hints before expensive verification, isolate budgets by hint and cache verified bootstrap, created and rotated keys.

## 1.20.33 — Hostname policy and authentication security

1. Require forward confirmation of PTR names, limit identity lifetime to both DNS answers and the refresh interval, and revoke names on lookup failures. Recheck previously learned identities after upgrade.
2. Enforce possible hostname blocks for unverified clients without waiting for DNS. Preserve exact endpoint priority and active IP and network exemptions. Reject ambiguous `24:00` schedule boundaries consistently across Python versions.
3. Bound the rate and concurrency of uncached API key checks. Verify a password hash even for unknown administrator names and recheck the session after reading admin forms.
4. Restrict SQLite files on POSIX systems and use a private container umask. Select P-384 for new Caddy ACME certificate keys.

## 1.20.32 — Documentation for the v1.20.31 release

1. Explain how to read the sidebar status card and find update settings on desktop and mobile.
2. Pair the published Docker image `1.20.31` with the `v1.20.31` configuration in the README and installation examples.

## 1.20.31 — Sidebar service and update status

1. Show service status, the installed version and the latest update check result together in the sidebar and mobile menu. Select the card to open Runtime settings.
2. Show both versions when an update is available, even after dismissal. Distinguish pending, disabled and failed checks from a confirmed up-to-date result.

## 1.20.30 — Documentation for the v1.20.29 release

1. Show how to keep a year of query history by age alone and link to the retention settings.
2. Update the Docker Hub and fixed-version installation examples to pair the published `1.20.29` image with the `v1.20.29` configuration. This documentation revision changes only the source version and guides.

## 1.20.29 — Age-only query log retention

1. Allow **Maximum rows** to be 0 under **System Settings → DNS & logs**, which turns the row limit off so query history is kept by age alone (for example 365 days regardless of row count). A non-zero row limit still ranges from 1,000 to 5,000,000.
2. Keep both limits optional but require at least one: saving with the age limit and the row limit both off is refused, so the query log cannot grow without bound.
3. Show the active limits in the retention summary and report a disabled row limit under **System Settings → Runtime**. Existing settings are unchanged.

## 1.20.28 — Release update notifications

1. Check GitHub once a day for a newer published Blockinator release and show a notice on every console page with a link to the release notes. Dismissing the notice hides it until a later release; a sidebar indicator stays until the upgrade.
2. Add **System Settings → Runtime → Software updates** with the installed and latest versions, the last check result, a **Check now** button, and a switch that turns the checks off. Checks are on by default.
3. Send no installation data with the check, and never download or install anything. Only `vX.Y.Z` release tags are accepted, and no notice is shown when the running source matches or is ahead of the latest release.
4. Report update status in the administrator-only `/api/v1/runtime` response.

## 1.20.27 — FastAPI update

1. Update FastAPI from 0.168.3 to 0.168.5 (#75).

## 1.20.26 — Web server and API dependency updates

1. Update Uvicorn from 0.54.0 to 0.58.0 (#71).
2. Update FastAPI from 0.165.1 to 0.168.3 (#72).
3. Update python-multipart from 0.0.34 to 0.0.37 (#73).

## 1.20.25 — Docker runtime and dependency updates

1. Move the Docker base image from Python 3.12-slim to 3.15-slim (#61).
2. Update FastAPI to 0.165.1, Pydantic to 2.14.4, and python-multipart to 0.0.34 (#69, #65, #67).
3. Update cryptography to 51.0.1 and raise the PyMySQL minimum to 1.2.4 while retaining the <2 upper bound (#68, #62).

## 1.20.24 — FastAPI update

1. Update FastAPI from 0.116.1 to 0.162.0.

## 1.20.23 — Uvicorn update

1. Update Uvicorn from 0.35.0 to 0.54.0.

## 1.20.22 — Docker login action update

1. Update the pinned docker/login-action from v4.7.0 to v4.8.0.

## 1.20.21 — python-multipart update

1. Update python-multipart from 0.0.31 to 0.0.33.

## 1.20.20 — dnspython security update

1. Require dnspython 2.9.2 or later to address CVE-2026-128089 (GHSA-vvf4-9x63-8xvv), which allows excessive memory and CPU consumption when parsing malicious WKS records in text format.

## 1.20.19 — Complete local redirect hardening

1. Rebuild validated redirect destinations from a fixed application-local root, so request-derived list identifiers cannot control the URL prefix. Resolves the remaining CodeQL URL-redirection finding (#19).
2. Verify that local queries and fragments survive redirects even when notice and error messages contain external URLs.

## 1.20.18 — Test cleanup for code scanning

1. Represent pre-1.20.17 API keys in tests with a fixed legacy-format placeholder instead of hashing sample keys with SHA-256, which code scanning reported as weak hashing of a credential. No application changes.

## 1.20.17 — Code-scanning remediations

1. **Breaking — rotate API keys after upgrading.** API keys are now stored as salted scrypt digests (per-installation salt) instead of unsalted SHA-256, and keys created before 1.20.17 no longer authenticate. They are marked "Rotation required" in Access & Security and listed on the dashboard; rotate each one (or create a new key) and update the DNS server plugin. Verified keys are cached in memory so DNS decision requests do not re-run the KDF.
2. Validate every console redirect as a local application path, rejecting absolute, scheme-relative, and browser-normalized network paths.
3. Stop showing raw exception text in the console and runtime API: policy-preview input errors use fixed messages, unexpected list/target/TLS save failures and PTR resolver errors are summarized and logged server-side, and `/api/v1/runtime` reports a generic policy reload failure.
4. HTML-escape every request-derived value on the list editor, manual-domain, target, and query pages, and render list links from the stored list ID.
5. Build the live query-log refresh request from a fixed `/queries/rows` path and the known filter parameters only.
6. Write all managed TLS files (certificate, key, custom CA root, EAB HMAC) owner-only (0600); the bundled Caddy container reads them as root.
7. Give the test workflow explicit read-only `contents` permissions and pin the Docker publishing actions to verified commit SHAs.
8. Make blocklist, TLS, and manual-list search tests assert exact results instead of substring matches.

## 1.20.16 — Dependency updates

1. Update pydantic to 2.14.2, cryptography to 50.0.2, and dnspython to 2.9.1; require PyMySQL 1.2.3 or later (includes the 1.2.1 SQL-escaping security fix) and tzdata 2026.6 or later.
2. Update GitHub Actions workflows to actions/checkout v7 and actions/setup-python v7.
3. Retrospective note: the python-multipart 0.0.31 and dnspython 2.9.0 updates from Dependabot pull request #17 were merged to main after 1.20.14 without a version number and first shipped as part of 1.20.15.

## 1.20.15 — Restore complete application source

1. Restore the application routes and console code accidentally replaced by a truncation marker in the 1.20.13 documentation update. Preserve the subsequent dependency security configuration.
2. Allow version comparison against a syntactically broken historical revision while retaining full syntax validation for the current source.

## 1.20.14 — Dependency security checks

1. Enable weekly Dependabot updates for Python packages, Docker base images, and GitHub Actions, mirroring MrPatchy.
2. Enable dependency alerts, grouped security updates, CodeQL extended scans, and AI scans in repository settings.

## 1.20.13 — README release overview

- Summarize the v1.20.12 application fixes and upgrade considerations in the README.
- Document multiple recurring schedule windows, scoped-list target priority, and the PTR cache flush control in the feature overview.
- Distinguish the published application release from subsequent source documentation updates; keep Docker image examples pinned until a newer image is verified.

## 1.20.12 — Code review fixes

- Detach a list from its source URL when its contents are replaced by paste or upload, so a later save or refresh cannot silently overwrite them; make Save, not Refresh, the Enter-key default on the list editor.
- Make dashboard, list, policy-target, and API-key toggles apply the state shown on the button, so stale tabs or repeated submits cannot flip it back.
- Serialize API key disable/delete so concurrent requests cannot leave no enabled key.
- Return 403 for malformed non-ASCII CSRF tokens and 400 for out-of-range numeric IDs and cursors instead of 500 errors.
- Treat LIKE wildcards in manual-list domain search literally, and show list refresh/update and API key last-used times in the configured timezone.
- Keep the active Settings tab after JavaScript form saves and send expired sessions on the Statistics page to sign in.
- Run the legacy client-identity backfill once, so restarts no longer restore PTR names that were removed or flushed, and keep identity removals made during a full policy reload.
- Match IPv4-mapped IPv6 client addresses (`::ffff:a.b.c.d`) against IPv4 targets.
- Widen MySQL `query_log.qname` to 255 characters so maximum-length names no longer drop log batches, and use locking reads for list memberships so concurrent domain inserts are not missed.
- Let TLS settings be saved when the stored mode can no longer render, and serialize the TLS reconciler with configuration changes.
- Isolate per-list refresh failures so other refreshed lists still reload into policy, and ignore UTF-8 byte-order marks in list files.
- Detect SQLite list/target names that would collide under MySQL's case-insensitive unique keys before a migration clears the destination.

## 1.20.11 — Multiple daily schedule windows

- Add up to 32 independent day/time windows to blocklists, whitelists, and policy targets with a shared timezone and OR matching.
- Preserve existing single-window schedules through SQLite/MySQL schema upgrades.
- Add window controls, per-window day presets, complete summaries, and next-transition calculations across overlapping and overnight windows.
- Validate every saved window and cover weekday/weekend boundaries, DST, round trips, and migration.

## 1.20.10 — Apply target precedence to scoped lists

- Use only the highest-priority scheduled target’s list assignments instead of combining endpoint, hostname, and network assignments.
- Preserve global lists, whitelist-target bypass, and fallback outside target schedules.
- Keep Policy Tester list explanations consistent with the decision engine and document the precedence change.

## 1.20.9 — Flush PTR cache

- Add an authenticated, CSRF-protected PTR cache flush control in Settings → Runtime.
- Clear learned identities and cached answers, queue tracked clients for fresh resolution, and preserve query history.
- Discard stale in-flight results and serialize invalidation with policy reloads.

## 1.20.8 — Compact policy target search

- Keep Search and Reset sized to their content and aligned with the target filters, with wrapping on narrow screens.

## 1.20.7 — Compact policy target actions

- Shorten policy target action labels to Pause, Resume, and Edit.
- Restore pause/resume controls on whitelist targets using the existing target-state action.

## 1.20.6 — Clear policy target terminology and polished controls

- Distinguish blocklist targets from whitelist targets in cards, editors, schedules, and creation buttons.
- Hide blocking state and pause/resume controls for whitelist targets, whose bypass follows their schedule independently of blocking state.
- Polish policy target actions with consistent sizing, icons, theme-aware colors, responsive layouts, and keyboard focus states.
- Advance beyond the versions already used on main; this change is based on dev.

## 1.20.5 — Streamlined README

- Focus the README on a concise overview, one complete recommended setup, and the stable-main update procedure.
- Move optional tag installation and checkout-transition instructions into the alternative-installation guide; consolidate setup and navigation text.
- Preserve every Reddit review and attribution unchanged as the final README section.

## 1.20.4 — Stable main installation workflow

- Recommend standard clone and fast-forward pull on stable `main`, keeping exact release-tag installation as an option.
- Add safe instructions for moving an existing single-branch tag checkout to `main`; retain matching release configuration for pinned Docker Hub images.
- Document `dev` as the home for unreleased application changes and `main` for stable code and current documentation, including contributor instructions.

## 1.20.3 — Pin installation instructions to the stable release

- Use the current published `v1.20.1` tag in both source-build and Docker Hub configuration clone instructions.
- Replace branch-pull upgrade instructions with explicit tag fetch/checkouts and explain detached HEAD behavior and matching Docker image versions.
- Clarify the distinction between current source and published release versions; keep release-maintenance guidance consistent.

## 1.20.2 — Documentation consolidation

- Keep the recommended source-built Compose quick start in the README and move detailed deployment, user, API, operations, and contributor material into linked guides.
- Correct ignored-question semantics, system-theme options, incremental PTR reconciliation, and statistics/retention guidance; clarify migration prerequisites and runtime authentication.
- Consolidate repeated setup, security, and release instructions, and replace the completed TLS implementation checklist with links to current documentation.
- Update Docker Hub examples to the successfully published 1.20.1 image.
- Preserve all Reddit reviews unchanged as the final README section. Existing release tags and branches remain unchanged.

## 1.20.1 — MySQL statistics compatibility

- Maintain MySQL retained statistics in log-write and pruning transactions without requiring trigger creation or server-level SUPER privileges.
- Rebuild derived statistics after verified offline migrations, including imports whose settings already contain the initialization marker.
- Keep SQLite trigger-based summaries and add regression coverage for MySQL rollback and imported history.

## 1.20.0 — Reliable policy recovery, efficient history, and console tools

- Retry failed policy rebuilds independently of list changes and expose pending activation and operational warnings.
- Isolate console reads from policy workers; pass the public HTTPS port through Compose.
- Enforce HH:MM schedules defensively, align multipart limits with list imports, and run bounded age retention during idle periods.
- Maintain transactional retained-query totals and minute rollups for SQLite/MySQL, including upgrades and offline imports.
- Add cursor-based Next/Previous log navigation, cached counts/filter choices, literal exact/prefix searches, and incremental durable PTR backfill.
- Add searchable/paginated targets with dedicated editors, effective status and next schedule transition.
- Add a read-only Policy Tester and query shortcuts for target/list navigation and manual domain assignment.
- Preserve editable forms in the browser on failed saves without storing form data; document limits, counter semantics and deployment requirements.

## 1.19.14 — System theme preference

- Add Use system theme to Appearance and make it the default for new settings in SQLite and MySQL.
- Resolve the device preference before styles load on all pages, including sign-in, and follow live preference changes.
- Preserve saved explicit Dark/Light choices and synchronize browser theme color and native controls.

## 1.19.13 — Dedicated whitelist target panel and version tracking

- Place Whitelist target in its own clickable panel with a highlighted enabled state, clearer spacing, and concise schedule/logging hints in both themes and on mobile.
- Correct the application version from 1.19.2 to 1.19.13 across the UI, health endpoint, and OpenAPI metadata.
- Backfill missing version history and add a CI version/changelog check and contributor versioning instructions.
- Source update: `1c71b82`; version-history correction follows in this update.

## 1.19.12 — Whitelist all policy target types

- Source update: `9800f07`.

- Allow networks and exact/wildcard reverse-DNS targets to be whitelisted, including dual-stack networks.
- Give any matching, scheduled-active whitelist precedence over filtering targets, including older or more-specific matches.
- Hide list assignments while whitelisting is selected, preserve saved assignments, and identify target exemptions in Whitelisted query results.

## 1.19.11 — Policy target schedule layout

- Source update: `474eb29`.

- Make enforcement schedules fit both target editors and the narrow add-target panel on desktop and mobile.
- Add Every day, Weekdays, and Weekends shortcuts, a live schedule summary, and collapsible controls when scheduling is off.
- Improve selected-day contrast and preserve existing scheduling behavior and saved values.

## 1.19.10 — Endpoint whitelisting

- Source update: `4ab36bb`.

- Add a **Whitelist endpoint** option when creating or editing IPv4/IPv6 endpoints, with a visible whitelist badge.
- Bypass all lists for whitelisted endpoints during their configured schedule while preserving query logging and existing list assignments.
- Upgrade existing SQLite and MySQL databases automatically; existing endpoints remain filtered by default.

## 1.19.9 — Query Log pagination and date ranges

- Add numbered pagination and configurable page sizes of 25–500 records.
- Add timezone-aware date/time range filtering and preserve filters while paging and refreshing.
- Source update: `0aa9e5e`.

## 1.19.8 — Primary Compose installation guidance

- Make Git clone plus Docker Compose the primary installation path, with Docker Hub as an alternative.
- Source update: `1c8599a`.

## 1.19.7 — Docker Hub installation documentation

- Document prebuilt-image installation, credentials, HTTPS deployment, and upgrades.
- Source update: `fec7839`.

## 1.19.6 — Multi-platform Docker Hub publishing

- Add validated stable-release publishing for Linux AMD64 and ARM64 images, with pinned release sources and controlled latest-tag updates.
- Source update: `5bbd20e`.

## 1.19.5 — Policy, security, and responsiveness fixes

- Improve policy reload consistency, asynchronous log-write handling, admin responsiveness, and runtime readiness reporting.
- Harden source fetching and administrative request handling, with regression coverage.
- Remove the experimental automatic updater and Git fallback before merging the retained review fixes.
- Source update: merge `f0586e7` (including `92e7815` and `ad6c0d9`).

## 1.19.4 — Interface polish

- Source update: merge `ec81e50` (`cbc9d31`).

- Preserve the navy/cyan identity with scalable local SVG branding, circuit artwork, and consistent navigation icons.
- Add shared typography and surface tokens, readable table text, quieter cards, and equal dark/light theme coverage.
- Shorten the dashboard banner and reorganize settings into a responsive section menu.
- Group query history into five main columns with expandable metadata and browser-local table density.
- Refresh query rows in place, preserving filters and scroll position and pausing during interaction.
- Add mobile navigation, visible keyboard focus, a skip link, reduced-motion support, and responsive SVG chart sizing.
- Keep policy APIs, database schemas, filtering semantics, and authentication behavior unchanged.

## 1.19.3 — Complete timezone selection

- Expand the settings timezone dropdown to the available IANA timezone database.
- Source update: merge `fe47bb2` (`8b6538a`).

## 1.19.2 — Ignored DNS record types

- Added a dedicated **System Settings → Ignored records** tab with checkboxes for common DNS record types.
- Selected record types now short-circuit the policy path before PTR observation, scope/list evaluation, and query-log creation.
- Ignored policy requests return an immediate allow decision so the DNS server can continue without waiting for an HTTP timeout.
- Ignored requests are not written to Query Log and do not contribute response-time samples.
- Added SQLite/MySQL defaults and regression coverage for ignored record-type settings.
- Updated the application version to 1.19.2.

## 1.19.1 — Offline database migration utility

- Added `tools/migrate_database.py` for complete offline SQLite ↔ MySQL Blockinator migrations.
- The tool requires an explicit offline confirmation before destructive writes and supports a source-only dry run.
- Destination schemas are initialized with the current Blockinator schema, cleared, and repopulated in foreign-key-safe dependency order while preserving IDs and relationships.
- Migrations include settings, block/whitelist data, normalized domain memberships, policy targets, query history, learned PTR identities and durable PTR state, administrator accounts/sessions, and API keys.
- Added cross-backend timestamp normalization for MySQL DATETIME columns.
- Added post-copy sequence/auto-increment repair, foreign-key validation, row-count verification, and optional SHA-256 content verification for every Blockinator table.
- Added MySQL TLS/connection CLI options and non-interactive migration support.
- Added SQLite regression coverage and a real SQLite → MySQL CI migration test.
- Documented that filesystem TLS/Caddy state remains outside the database and must be retained/copied separately when moving hosts.
- Updated the application version to 1.19.1.

## 1.19.0 — Durable parallel PTR resolver

- Replaced query-logger-coupled reverse-DNS discovery with a dedicated PTR resolution manager that runs entirely beside the DNS decision pipeline.
- Every policy request now performs only a fast in-memory client-IP observation; PTR DNS lookups and persistence never block the decision response.
- Added durable `client_ptr_status` tracking on SQLite and MySQL with pending, resolved, authoritative no-PTR, and transient-retry states.
- Added exponential retry/backoff for temporary resolver failures while preserving the last known successful hostname through transient outages.
- Added periodic refresh of resolved PTR names and authoritative no-PTR results so DHCP/reverse-zone changes are learned automatically.
- Added startup and periodic reconciliation against retained Query Log history so unresolved clients recover across restarts or missed in-memory work.
- Resolved identities continue to populate `client_identities`, backfill missing Query Log hostnames, and update hostname-policy snapshots without rebuilding list-domain indexes.
- Authoritative PTR removal now removes stale current identities so hostname policy does not continue matching a name that no longer exists.
- Added Runtime status for tracked/resolved/no-PTR/pending/retrying clients, queued observations, in-flight work, worker count, and resolver source.
- Added configurable resolver worker and refresh settings plus Docker Compose/.env examples.
- Added regression coverage for durable schema creation, nonblocking observation, successful resolution/backfill, retries, and stale-identity removal.
- Updated the application version to 1.19.0.

## 1.18.5 — Global light/dark appearance

- Restored the redesigned Block List and Whitelist editors to Blockinator's native dark control-plane palette by default.
- Added a persistent application-wide **Appearance** setting with Dark and Light options under System Settings.
- Theme selection is stored in the configured SQLite or MySQL database and applies to all administrator pages and the sign-in screen.
- Dark remains the default for existing and new installations.
- Added a full light palette for navigation, workspace headers, cards, tables, forms, list/scopes management, query logging, statistics, TLS/settings surfaces, manual-domain management, and sign-in.
- Added theme previews and current-theme status in the Appearance settings tab.
- Added database, MySQL, settings-UI, and editor-theme regression coverage.
- Updated the application version to 1.18.5.

## 1.18.4 — Rendered block-list and whitelist editor redesign

- Reworked the dedicated Block List and Whitelist editor pages to match the rendered dashboard concept.
- Added a prominent editor header with list type, back navigation, and delete action.
- Added a tab-style section navigator for General, Policy & Targeting, Schedule, Import & Update, and Preview.
- Added summary tiles for entries, state, scope, and refresh interval.
- Reorganized editing into paired cards for list details, source configuration, targeting, scheduling, import/update, and list preview.
- Added a live 10-entry database preview of the currently stored list contents.
- Added a persistent save bar with Cancel and Save Changes actions.
- Preserved the existing edit POST contract, schedule controls, scope assignment behavior, URL refresh behavior, manual-domain management, and delete behavior.
- Added a light editor workspace inspired by the approved rendering while retaining Blockinator's dark navigation shell.
- Added responsive styling and regression coverage for the redesigned editor.
- Updated the application version to 1.18.4.

## 1.18.3 — Dedicated block-list and whitelist editors

- Block-list and whitelist cards now open a dedicated edit page instead of expanding an inline editor.
- Added `/lists/<id>/edit` and `/whitelists/<id>/edit` pages with the existing name, format, source URL, refresh interval, enabled state, global reach, schedule, policy-target assignment, and content-replacement controls.
- Save, validation-error, replacement-error, and immediate URL-refresh results now return to the dedicated editor page.
- Manual lists retain direct access to the existing per-domain management page from both the list card and the new editor.
- Removed the inline list editor markup from the main Block Lists and Whitelists pages, reducing page size and visual clutter.
- Added responsive styling and regression coverage for the dedicated editor routes and controls.
- Updated the application version to 1.18.3.

## 1.18.2 — Live statistics dashboard

- Added a dedicated **Statistics** page to the main navigation with a Technitium-inspired live monitoring layout.
- Added headline totals for retained DNS queries, retained blocked queries, and average measured policy response time.
- Added a dependency-free SVG line chart showing query and block volume with selectable 15-minute, 1-hour, 6-hour, and 24-hour windows.
- Live statistics refresh every five seconds without reloading the page and pause background polling while the page is hidden.
- Added an authenticated read-only statistics API used by the dashboard.
- Long windows automatically use larger aggregation buckets to keep the chart efficient and readable.
- Statistics are derived from retained query-log history, so configured query-log retention limits also define the available historical statistics.
- Added regression coverage for statistics aggregation, window sizing, navigation, and live chart wiring.
- Updated the application version to 1.18.2.

## 1.18.1 — Policy response-time logging

- Added end-to-end response-time measurement for policy decision requests.
- Timing starts when the ASGI application receives `/api/v1/decision` and ends after the final response body has been sent downstream.
- Query logs now persist `response_time_ms` on both SQLite and MySQL.
- Dashboard Recent DNS activity and the Query Log now display response time in milliseconds.
- Existing query-log databases are migrated automatically; historical rows show no response time.
- Updated the application version to 1.18.1.

## 1.18.0 — Concurrent policy engine and CPU efficiency

- Replaced the decision-path-wide policy lock with immutable policy snapshots that are rebuilt off-path and swapped atomically.
- Added indexed endpoint, reverse-DNS hostname, wildcard-hostname, and IPv4/IPv6 network lookups so policy matching no longer scans every configured target.
- Precompiled schedule timezones/times and added a per-minute active-list mask cache.
- Replaced per-list in-memory domain sets with one canonical domain-to-list bitmask index, preserving whitelist precedence while reducing duplicate memory and Python lookup work.
- Bulk-loads list memberships during policy reload instead of issuing one domain query per list.
- Moved request JSON serialization and reverse-DNS enrichment out of the DNS request thread; query-log database writes remain single-writer and batched.
- Cached query-log retention settings and reduced pruning frequency; age pruning now uses the timestamp index directly.
- Reused one reverse-DNS resolver/cache across the UI and query logger and reused resolver objects per PTR worker thread.
- Added concurrent URL-list downloads/parsing with serialized database commits and one policy reload per changed refresh batch.
- Added HTTP ETag/Last-Modified support plus parser-aware content fingerprints so unchanged sources skip parsing, membership writes, and policy reloads.
- Changed list synchronization to apply only membership deltas instead of deleting/reinserting an entire list.
- Added query-log indexes for matched policy targets and querying DNS server IDs on SQLite and MySQL.
- Expanded the HTTP benchmark for concurrent throughput/latency and added a direct policy-engine microbenchmark.
- Added concurrency, no-op refresh, parallel refresh, whitelist-precedence, and delta-storage regression coverage.
- Updated the application version to 1.18.0.

## 1.17.0 — Selectable SQLite / MySQL database backend

- Added `DATABASE_BACKEND=sqlite|mysql`; SQLite remains the default and requires no external database service.
- Added support for remote MySQL 8.x databases using PyMySQL.
- Added MySQL schema creation for settings, policy lists, canonical domains, assignments, policy targets, query logs, learned PTR identities, administrator sessions, and API keys.
- Added a compatibility SQL layer for qmark parameters, transactions, case-insensitive lookups, SQLite-style upserts, and other runtime SQL differences.
- Preserved normalized domain storage across both backends so duplicate domains are still stored once globally.
- Added backend-aware URL-list scheduling, atomic list refreshes, transient lock/deadlock retries, query-log retention, and orphan-domain cleanup.
- Added optional MySQL TLS settings for CA, client certificate/key, certificate verification, and identity verification.
- MySQL sessions are pinned to UTC so scheduling and timestamps remain consistent with SQLite behavior.
- System Settings → Runtime now shows the active database backend and connection target without exposing credentials.
- Docker Compose and `.env.example` now expose the database backend and MySQL connection settings.
- Added a real MySQL 8.4 GitHub Actions service and integration tests covering schema initialization, settings, authentication, policy decisions, whitelist precedence, canonical domain storage, query logging, retention, refresh scheduling, and list refresh.
- Database backend changes take effect at startup; selecting a different backend does not automatically migrate data between SQLite and MySQL.
- Updated the application version to 1.17.0.

## 1.16.0 — Whitelists

- Added first-class whitelists with the same source, upload/paste, manual-domain, URL refresh, scheduling, enable/disable, Global, and policy-target assignment features as block lists.
- Added a dedicated **Whitelists** administration page and integrated whitelist choices into Policy Targets.
- Added a persisted list type with automatic migration of all existing lists to the Block type.
- Whitelist matches are evaluated before block-list matches and explicitly allow a query even when the same domain is present in active block lists.
- Global whitelists follow the existing Global list reach setting and scoped whitelists follow the same endpoint, reverse-DNS hostname, and network targeting rules as block lists.
- Added whitelist support for common Adblock exception syntax such as `@@||example.com^`.
- URL-backed whitelists use the same per-list automatic refresh scheduler and last-known-good failure behavior.
- Query logging and the decision API now record the matched list type; Dashboard and Query Log surfaces identify whitelist allows.
- Block lists and whitelists share the normalized canonical domain table, so a domain appearing in both is still stored only once.
- Fixed manual list add/remove result detection with normalized domain-storage compatibility views.
- Added migration, precedence, schedule, scoped assignment, parser, refresh, query-log, storage, and UI regression coverage.
- Updated the application version to 1.16.0.

## 1.15.10 — Dashboard block-list reason

- Dashboard Recent DNS activity now shows the triggering block-list name in the **Reason** column for block-list matches.
- Non-list blocks continue to show their policy reason, such as an unmatched-target default deny.
- Allowed rows remain blank in the Reason column.
- Added regression coverage for the Dashboard display behavior.
- Updated the application version to 1.15.10.

## 1.15.9 — Deduplicated domain storage

- Normalized block-list storage so each domain string is stored only once globally, regardless of how many block lists contain it.
- Added a many-to-many membership table linking block lists to canonical domain rows.
- Added an automatic startup migration that deduplicates existing per-list domain rows without changing list membership or blocking behavior.
- Preserved the existing `block_entries` SQL interface through a compatibility view and triggers.
- Added automatic orphan cleanup so canonical domain rows are removed only after their final list membership is deleted.
- Dashboard Block entries now reports unique domains across enabled lists rather than summing duplicate per-list counts.
- Added regression coverage for shared-domain storage, orphan cleanup, and legacy-schema migration.
- Updated the application version to 1.15.9.

## 1.15.8 — SQLite refresh contention fix

- Fixed intermittent URL block-list refresh failures that could report `database is locked` while query logging or admin writes were active.
- SQLite WAL mode is now established once during database startup instead of reissuing `PRAGMA journal_mode=WAL` on every connection.
- Block-list refresh replacement transactions now use `BEGIN IMMEDIATE` so the writer slot is acquired before taking the metadata snapshot, avoiding deferred read-to-write upgrade races.
- Added bounded retries for transient SQLite busy/locked errors during refresh commits.
- Refresh error bookkeeping no longer allows a secondary SQLite lock to terminate the background refresh operation.
- Added a concurrency regression test covering refresh behavior while another writer temporarily owns the database.
- Updated the application version to 1.15.8.

## 1.15.7 — Global block-list scope mode

- Added a System Settings option controlling whether globally assigned block lists apply to all clients or only clients with a matching active policy target.
- Existing installations default to All clients, preserving current behavior.
- In Matched policy targets only mode, unmatched clients skip global block lists and then use the configured unmatched Allow/Deny fallback.
- Matching endpoint, reverse-DNS hostname, and network targets continue to receive globally assigned lists normally.
- Added policy, persistence, and UI regression coverage for both modes.
- Updated the application version to 1.15.7.

## 1.15.6 — Configurable unmatched-scope fallback

- Added a System Settings control for the default action when no active policy target matches a client.
- The fallback can be set to Allow or Deny and defaults to Allow for backward-compatible upgrades.
- Global block-list matches are evaluated before the unmatched-scope fallback, preserving existing global-list enforcement.
- Deny returns the configured block response with reason `no_scope_default_deny`.
- Added policy, settings, and UI regression coverage for the new fallback.
- Updated the application version to 1.15.6.

## 1.15.5 — Query log policy-target filter

- Added a Policy Target selector to the Query Log filters.
- The filter uses logged matched policy-target names and performs an exact target match.
- Policy Target selection is retained in the query string, so auto-refresh preserves the active target filter.
- Updated the application version to 1.15.5.

## 1.15.4 — Query log policy metadata and refresh

- Query Log and Dashboard activity now show the matched policy target for each DNS decision.
- Query Log and Dashboard activity now show whether the policy API request arrived over HTTP or HTTPS.
- Added persisted `policy_scheme` metadata with automatic migration for existing SQLite databases.
- Added a Query Log block-list name filter with historical match-name suggestions.
- Added optional Query Log auto-refresh intervals of 5, 10, 15, 30, or 60 seconds; refresh preserves the active URL filters.
- Added an index for matched block-list names and regression coverage for the new query-log metadata.
- Updated the application version to 1.15.4.

## 1.15.3 — TLS efficiency hardening

- Replaced generated Caddyfiles and the separate `/adapt` request with deterministic native Caddy JSON loaded directly through `/load`.
- Converted the Caddy bootstrap configuration to native JSON.
- Reworked TLS reconciliation so unchanged configurations are not repeatedly loaded every polling interval.
- Added Caddy restart/bootstrap detection using a small `/config/apps/http/servers` state request.
- TLS status now uses cached Caddy health instead of issuing a live admin request on every System Settings render.
- Batched TLS settings reads and writes through SQLite and made multi-setting writes transactional.
- De-duplicated repeated TLS error writes and update `tls_last_applied` only after an actual configuration load.
- Moved TLS apply operations to Starlette's threadpool so slow Caddy/file operations cannot block FastAPI's async event loop.
- Avoided parsing uploaded X.509 certificates twice and lazy-load the cryptography X.509 modules only when needed.
- Reduced Caddy health-check traffic to a 30-second steady-state cadence with a fast startup interval and a smaller config endpoint.
- Added real Caddy 2.11.4 validation for generated HTTP-only, uploaded-certificate, and custom-ACME JSON.
- Added a direct-vs-Caddy policy latency benchmark and CI smoke run; the validation run measured approximately 0.16 ms mean Caddy overhead.
- Kept HTTP/3 support unchanged, including the UDP 443 publication.
- Expanded regression coverage for no-op reconciliation, restart restoration, error-write de-duplication, and batched settings access.
- Updated the application version to 1.15.3.

 1.15.2 — Tabbed System Settings

- Reorganized **System Settings** into **DNS & logs**, **HTTPS & TLS**, and **Runtime** tabs.
- Tab selection is retained in the URL fragment so saves and validation errors return to the relevant configuration area.
- Added keyboard left/right navigation between settings tabs.
- Simplified the HTTPS setup workflow around a single setup-type selector.
- TLS configuration now renders separate HTTP-only, uploaded-certificate, and ACME fieldsets.
- Only the selected TLS setup type is visible and enabled; irrelevant controls are hidden and excluded from form submission.
- Added contextual setup descriptions for each TLS mode.
- Split uploaded-certificate and ACME settings into clearer identity, certificate/issuer, EAB, and HTTP-access sections.
- Added regression checks for the tab and TLS mode-selection hooks.
- Updated the application version to 1.15.2.

## 1.15.1 — HTTPS redirect-only HTTP mode

- Added a control under **System Settings → HTTPS & certificates** to disable direct HTTP access after HTTPS is working.
- The HTTP behavior switch can only be changed from a control-panel request that arrived over HTTPS.
- Redirect-only mode keeps the HTTP listener open but redirects all application traffic to HTTPS.
- Redirects use HTTP **308 Permanent Redirect** so Blockinator's POST decision requests retain their method/body semantics.
- Redirect targets preserve the request URI and include a non-standard configured `HTTPS_PORT` when required.
- HTTP-only TLS mode always keeps direct HTTP enabled.
- Added runtime display of the current HTTP behavior.
- Added persisted `tls_http_redirect` configuration.
- Added regression coverage for standard/non-standard HTTPS ports and the HTTPS-only control guard.
- Updated the application version to 1.15.1.

## 1.15.0 — Managed HTTPS and ACME

- Added a Caddy 2.11.4 sidecar as Blockinator's host-facing HTTP/HTTPS reverse proxy.
- Preserved HTTP access on `POLICY_PORT` and added configurable `HTTPS_PORT`.
- Added **HTTP only**, **Uploaded certificate**, and **ACME** TLS modes under System Settings.
- Added PEM certificate/full-chain and private-key uploads with X.509 validity, SAN, and key-match validation.
- Added custom ACME directory URL support.
- Added optional private/internal ACME CA root PEM support.
- Added ACME External Account Binding (EAB) key ID and protected HMAC-secret storage.
- TLS private keys and EAB secrets are stored under `/data/tls`, not in SQLite.
- Disabled Caddy config persistence so EAB secrets are not written into Caddy's autosaved configuration.
- Added Caddy config adaptation/loading through its Docker-internal admin API with rollback on failure.
- Added a TLS reconciler that restores the saved configuration after independent Caddy restarts.
- Added automatic Secure cookies when administrator sessions are established over HTTPS.
- Added TLS status, certificate metadata, and last-error information to System Settings.
- Added X.509, ACME rendering, file-permission, and rollback regression tests.
- Added `docs/ACME_TLS_PLAN.md` describing architecture, work items, and non-goals.
- Updated the application version to 1.15.0.

## 1.14.1 — Dashboard allow-reason cleanup

- Dashboard recent DNS activity now leaves the **Reason** column blank for allowed queries.
- Blocked queries continue to display their blocking reason.
- Dashboard behavior now matches the full Query Log display.
- Updated the application version to 1.14.1.

## 1.14.0 — Automatic per-list URL refresh

- Added a background refresh worker for URL-backed block lists.
- Each URL list now refreshes independently using its configured refresh interval.
- Added `last_refresh_attempt` tracking so failed sources retry on their normal per-list cadence instead of being hammered continuously.
- Successful refreshes atomically replace list entries, update counts/timestamps, clear errors, and reload the policy engine.
- Failed downloads/parses preserve the last known-good list and store the refresh error.
- Empty upstream lists are rejected instead of wiping an existing working list.
- Manual **Save & refresh URL** imports now reset the automatic refresh interval clock.
- Added visible automatic-refresh cadence/status on Block List cards.
- Added `BLOCKLIST_REFRESH_POLL_SECONDS` for the scheduler's internal due-list scan frequency.
- Added regression coverage for independent intervals, successful refresh, failure preservation, and empty-list protection.
- Updated the application version to 1.14.0.

## 1.13.2 — Timezone-aware query log display

- Query-log timestamps remain stored in UTC but are now converted for display using the configured System Settings timezone.
- Updated both Dashboard recent activity and the full Query Log.
- Displayed timestamps now include the active timezone abbreviation and follow DST rules automatically.
- Legacy SQLite `CURRENT_TIMESTAMP` rows are treated as UTC before conversion.
- System Settings now describes the timezone as the display timezone for logs as well as the default for new schedules.
- Added regression coverage for ISO UTC timestamps, legacy SQLite timestamps, DST-aware conversion, and invalid-timezone fallback.
- Updated the application version to 1.13.2.

## 1.13.1 — Configurable default timezone

- Added **Default schedule timezone** to System Settings.
- The setting accepts validated IANA timezone names such as `America/New_York`.
- New block-list and policy-target schedules now use the saved system timezone as their default.
- Existing schedules retain their individually saved timezone when the system default changes.
- The `TZ` environment variable now acts as the initial/bootstrap default for new databases.
- Added persistence tests confirming UI-managed timezone settings survive reinitialization.
- Updated the application version to 1.13.1.

## 1.13.0 — Dual-stack network targets

- A single Network policy target can now hold IPv4 and IPv6 CIDRs concurrently.
- Added separate IPv4 CIDR and IPv6 CIDR controls to Network creation and editing.
- Network state, schedules, and block-list assignments apply identically to both address families.
- Added normalized `scope_network_targets` storage keyed by scope and address family.
- Existing single-stack Network targets are migrated automatically.
- Policy matching now selects the most-specific matching Network independently for IPv4 and IPv6.
- Added regression coverage for dual-stack blocking, dual-stack pause behavior, family-specific specificity, and single-stack migration.
- Updated the application version to 1.13.0.

## 1.12.0 — Reverse-DNS hostname policy targets

- Added **Reverse-DNS Hostname** as a third policy-target type alongside Network and Endpoint.
- Added exact PTR hostname matching and wildcard suffix matching such as `*.kids.home.arpa`.
- Added policy precedence of exact IP endpoint → reverse-DNS hostname → most-specific network → global policy.
- Added block-list assignment to hostname targets from both Policy Targets and Block Lists.
- Added Active/Paused state and recurring schedules to hostname targets.
- Added a persistent `client_identities` IP→PTR cache populated by the asynchronous query logger.
- Hostname matching remains off the PTR lookup path; newly learned identities update the in-memory policy cache without restarting Blockinator.
- Added automatic migration of existing SQLite scope tables to allow the new hostname target type.
- Added regression coverage for exact matching, wildcard matching, precedence, schedules, and legacy-schema migration.
- Updated the application version to 1.12.0.

## 1.10.2 — Reverse-DNS client filtering

- Added persisted reverse-DNS client names to query-log records.
- Query Log **Client** filtering now matches either client IP or PTR hostname.
- Partial hostname searches are supported.
- PTR enrichment runs asynchronously in the query-log writer and remains off the DNS decision path.
- Existing log rows are backfilled opportunistically when client identities are displayed or searched.
- Added an automatic SQLite migration and hostname index for existing databases.
- Added regression coverage for upgrading the legacy query-log schema and filtering by hostname.
- Updated the application version to 1.10.2.

## 1.11.0 — Time-based query log retention

- Added configurable query-log retention by age in days.
- Time-based retention defaults to disabled (`0` days) to preserve existing installations.
- Existing maximum-row retention remains available and both limits are enforced together.
- Saving System Settings immediately prunes existing query logs against the new limits.
- Query logging continues to enforce retention automatically as new batches are written.
- Added retention status to the System Settings runtime summary.
- Added regression coverage for age-based pruning and combined age/row limits.
- Updated the application version to 1.11.0.

## 1.10.1 — Query log Match cleanup

- Allowed DNS queries now display a blank value in the Query Log **Match** column.
- Blocked queries continue to show the matched block list or blocking reason.
- Updated the application version to 1.10.1.

## 1.10.0 — Scheduled networks and endpoints

- Added optional recurring weekly schedules to networks and exact endpoints.
- Added automatic SQLite migration for scope schedule fields.
- Networks/endpoints can now select weekdays, start/end times, and IANA timezones from the existing schedule editor.
- Out-of-schedule endpoints fall back to their containing network policy.
- Out-of-schedule networks fall back to broader matching networks or global policy.
- Scheduled paused scopes only suppress blocking during their configured window.
- Added schedule summaries and Scheduled indicators to Networks & Endpoints.
- Added regression coverage for scheduled networks, endpoint fallback, and scheduled pause behavior.
- Updated the application version to 1.10.0.

## 1.9.0 — Scheduled block-list enforcement

- Added optional recurring weekly enforcement schedules to every block list.
- Added selectable weekdays, start/end times, and per-list IANA timezone configuration.
- Scheduled lists are excluded from DNS policy decisions outside their active window.
- Added overnight-window handling, where a selected day owns the interval beginning that evening and ending the following morning.
- Equal start/end times represent a full selected day.
- Added automatic SQLite migration for schedule fields on existing databases.
- Added schedule summaries to Block Lists, manual-list management, and Networks & Endpoints assignment pickers.
- Added `tzdata` to the container runtime for reliable IANA timezone support.
- Added `TZ` environment configuration as the default timezone for newly created schedules.
- Added deterministic regression tests for normal weekly windows, overnight schedules, and `America/New_York` timezone conversion.
- Updated the application version to 1.9.0.

## 1.8.1 — Global assignment lockout

- Shaded and disabled network/endpoint assignment checkboxes whenever a block list is globally assigned.
- Block Lists editors now disable scope assignment controls dynamically while **Apply globally** is checked.
- Unchecking **Apply globally** immediately restores the network and endpoint assignment controls.
- Networks & Endpoints now renders Global block lists as read-only assignment choices.
- Added server-side validation so Global lists cannot be stored as redundant per-scope mappings.
- Updated the application version to 1.8.1.

## 1.8.0 — Manual list domain editor

- Added a dedicated **Manage domains** page for manual block lists.
- Manual lists can now add or remove one domain at a time without replacing the entire list.
- Added searchable, alphabetically sorted domain browsing with 100 entries per page.
- Added pagination and preserved search/page position after individual removals.
- Added domain normalization and duplicate-safe insertion.
- Updated manual-list entry counts and timestamps after each single-domain edit.
- Policy-engine state reloads immediately after add/remove operations.
- Added regression coverage proving single-domain add/remove changes blocking behavior without affecting unrelated entries.
- Updated the application version to 1.8.0.

## 1.7.3 — Startup syntax fix

- Fixed a Python syntax error caused by inline JavaScript being embedded inside the shared HTML f-string.
- Moved expandable-editor hash handling into `app/static/app.js`.
- The shared page shell now loads the JavaScript as a normal static asset.
- Updated the application version to 1.7.3.

## 1.7.2 — Sidebar navigation cleanup

- Fixed sidebar menu labels inheriting the icon span width.
- Every selectable navigation item now stays on a single line.
- Long labels use the available sidebar width without wrapping.
- Mobile navigation switches to a single-column menu to preserve one-line labels.
- Updated the application version to 1.7.2.

## 1.7.1 — Querying server identity in logs

- Added the querying DNS server to every current log-data view.
- Dashboard recent DNS activity now shows the originating `server_id`.
- Query Log now includes a dedicated Server column.
- Added server filtering to the Query Log for multi-resolver deployments.
- Added a clear **Unknown server** state for legacy requests without `server_id`.
- Added polished server identity styling alongside client hostname/IP information.
- Updated the application version to 1.7.1.

## 1.7.0 — Editable networks, endpoints, and list assignments

- Reworked the Networks & Endpoints page into editable scope cards.
- Networks and endpoints can now be renamed and have their address/CIDR edited in place.
- A scope can be converted between Network and Endpoint with type-specific IP/CIDR validation.
- Active/paused policy state can be edited alongside the scope identity.
- Block lists can now be assigned or unassigned directly from each network/endpoint editor.
- Added enabled, global, entry-count, and format context to the block-list assignment picker.
- Added block-list assignment during network/endpoint creation.
- Preserved reverse-DNS hostname display for exact endpoint scopes.
- Policy-engine state reloads immediately after scope or assignment changes.
- Added regression coverage for changing a network into an endpoint while changing its assigned list.
- Updated the application version to 1.7.0.

## 1.6.0 — Editable block lists and scope assignments

- Added an expandable editor to every block list on the Block Lists page.
- List name, format, source URL, refresh interval, enabled state, and global-assignment state can now be edited in place.
- Network and exact-client/endpoint assignments can now be changed directly from each block-list editor.
- Added initial scope assignments when importing a new block list.
- Added optional block-list content replacement by file upload or pasted rules.
- Added **Save & refresh URL** for immediate re-import of URL-backed lists.
- Added reverse-DNS client identities to endpoint assignment choices.
- Policy-engine cache reloads immediately after assignment changes.
- Improved fragment-aware redirects so validation errors reopen the correct editor.
- Added a policy regression test covering list reassignment from a network to an exact client.
- Updated the application version to 1.6.0.

## 1.5.1 — Client reverse DNS

- Added PTR lookups for client IP addresses displayed in the administration UI.
- Dashboard activity, Query Log rows, and exact client scopes now show both the reverse-DNS hostname and original IP address.
- Added bounded concurrent lookups so slow or missing PTR records do not stall the UI or DNS decision path.
- Added positive and negative reverse-DNS caches.
- Added optional `RDNS_NAMESERVERS` configuration for internal/local reverse DNS zones.
- Added configurable reverse-DNS timeout, page budget, and cache TTL settings.

## 1.5.0 — Control-panel polish

- Rebuilt the shared application header with breadcrumbs, page descriptions, protection status, signed-in administrator identity, contextual primary actions, and compact sign-out control.
- Grouped sidebar navigation into policy and administration sections with clearer active-state styling.
- Refined dashboard cards, panels, tables, forms, filters, buttons, status indicators, and empty states.
- Added clearer guidance to block-list imports, endpoint creation, API-key creation, administrator credentials, query history, and settings.
- Improved responsive layouts for tablet and mobile use.
- Updated the application version to 1.5.0.

## 1.4.1 — Repository layout

- Moved the Docker application contents from `policy-server/` to the repository root.
- Updated Docker Compose build context, README paths, testing instructions, and branding paths for the flattened layout.

## 1.4.0 — Blockinator branding

- Renamed the Docker policy application to **Blockinator**.
- Added Blockinator shield/logo artwork and favicon.
- Added a branded dashboard hero graphic.
- Added a branded split-screen login experience.
- Updated FastAPI service metadata and API ping service name.
- Renamed the Docker Compose service/container to `blockinator`.
- Reworked the repository README for the Docker-only application.
- Preserved all v1.3 database migrations, authentication, API-key management, block-list, scope, and query-log behavior.

## 1.3.0

- Added the multi-page administration console.
- Moved administrator credentials and API keys into SQLite.
- Added multiple API keys, sessions, CSRF protection, query filtering, and editable policy metadata.
