# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

JPKCom Hide Login moves the WordPress login page from `wp-login.php` to a custom slug and blocks addresses after failed logins. It runs on many small production sites that update themselves. Priorities in this order: never lock out the owner, never disclose the slug, keep the protection effective.

- **PHP 8.3+**, **WordPress 6.9+** — header and runtime check both driven by `JPKCOM_HIDE_LOGIN_MIN_PHP` / `_MIN_WP`. Change the constant *and* the plugin header together.
- **Multisite:** `Network: true`, so always network-active there.
- User documentation, settings, constants, hooks and recovery: `README.md`. It is also the source of the release manifest. Version history is maintained only there.

Deliberately not built: own 2FA, CAPTCHA, cloud block lists, unlock links by mail, a permanent login log with addresses (hooks and the opt-in log line instead), remembering the wp-admin URL in a cookie (would be a fingerprint).

## Architecture

| File | Responsibility |
|---|---|
| `jpkcom-hide-login.php` | Constants, requirement check, cron, wiring on `plugins_loaded` |
| `includes/class-settings.php` | **Every** option and transient goes through here: defaults, ranges, storage place, migration |
| `includes/class-slug.php` | Which slug applies, login URL, validation. The only place for these questions |
| `includes/class-ip-manager.php` | Visitor address, whitelist, blocks |
| `includes/class-login-protection.php` | Counting, blocking, escalation, reset-mail limit |
| `includes/class-mask-login.php` | Serving the login page, blocking the original addresses, URL filters |
| `includes/class-health.php` | Self-test, configuration problems, leak check, Site Health |
| `includes/class-abilities.php` | The read-only ability `get-status` |
| `includes/class-admin-settings.php` | Site page, network page, form handlers, notices |
| `includes/class-wp-cli.php` | WP-CLI commands |
| `includes/class-plugin-updater.php` | Unmodified family copy, never edit (see below) |

Settings page, network page and WP-CLI must not validate or store anything themselves; until 1.2.x each did, differently.

### Storage

- Single site: options and transients. **Multisite: network options and site transients** for everything except the slug of a site, its self-test result and its notice flag. User accounts are shared by all sites, so a counter per site could be sidestepped at the next site, and a subsite admin could whitelist an address everywhere.
- `Settings::migrate()` runs once per version (`jpkcom_hide_login_version`). Whitelists of subsites are not merged but listed on the network page.
- Every block is a transient of its own (`block_{generation}_{hash}`); `block_index` is only for display. Parallel requests used to overwrite each other's blocks. "Clear all" raises the generation, because entries of a persistent object cache cannot be listed.

### Slug

Priority: constant `JPKCOM_HIDE_LOGIN_SLUG`, network slug, site slug, `JPKCOM_HIDE_LOGIN_DEFAULT_SLUG`. `resolve()` is lenient (a slug already in use keeps working), `validate()` is strict and runs only when a slug is saved.

The login page answers at `/slug/` **and** always at `/?slug`. The latter needs no rewrite rules. `uses_query_form()` decides which one is printed: plain permalinks, `/index.php/` permalinks, or a self-test that found `/slug/` unreachable while `/?slug` answers. The result `unknown` (server cannot reach itself) never changes anything.

## Traps — read before changing the mask

Every item was a real defect. `tests/integration/run.php` covers them with a real WordPress.

- **No exceptions by query parameter or `DOING_AJAX`.** `?wc-ajax=1` used to open `wp-login.php`. Only the scripts `admin-ajax.php` and `admin-post.php` are exempt.
- **`auth_redirect()` gives the slug away** from places the path check does not see (`customize.php` on `setup_theme`, `async-upload.php`, WordPress 7.2's font-library and connectors pages via `admin-ajax.php`). `guard_auth_redirect()` on `auth_redirect_scheme` stops it. Do *not* guard `wp_redirect` instead: that breaks force-login plugins, registrations and the redirect after a front-end logout (measured twice).
- **Redirects to the login page from the REST API** (OAuth servers: AI Engine, ActivityPub, IndieAuth) disclose the slug, and that stays the default. `JPKCOM_HIDE_LOGIN_BLOCK_REST_REDIRECT` stops them. It must not become the default: connecting an app while logged out needs the redirect, and logins of other providers that return through a REST route (Nextend Social Login has such a path) would be refused. The guard needs both hooks, `wp_redirect` and `rest_post_dispatch`, because some endpoints return the `Location` header. It must check the login cookie itself: without a nonce core takes a logged-in browser for a visitor at the REST API.
- **The login page is served on `init` 1, and that stays the default**, although other plugins of this kind use `wp_loaded`. At the slug `SCRIPT_NAME` is `index.php` and `is_login()` is false; maintenance, redirect and force-login code on `init` does not recognise the login page and answers with a loop, 301 or 503 (measured, also with Redirection's "Relocate Site"). The price is that captcha and SSO plugins that attach themselves on `init` are skipped at the slug without a message. `JPKCOM_HIDE_LOGIN_SERVE_LATE` is for those sites. The self-test then answers where the page is served, and an earlier "ok" does not outlive a test without an answer.
- **postpass / confirmaction** are let through at `wp-login.php` because these addresses are public. `wp-login.php` takes its action from `$_REQUEST` (the body wins) and replaces it when `key` or `checkemail` is present, so all of them have to be checked.
- **The recovery link must stay at `wp-login.php`**: core handles it before plugins load.
- **Set `$GLOBALS['pagenow']` already on `plugins_loaded`**: core derives the page language and the recovery mail from it. Never change `$_SERVER`; the login form posts to the URL it was requested with.
- **Compare the path relative to the home path.** Subdirectory installs and subsites could not log in otherwise.
- **Never match with `str_contains()` on `REQUEST_URI` or `wp_parse_url()`'s path.** `//wp-login.php` is parsed as a host, `/wp-%6cogin.php` never matches undecoded, and `/my-wp-admin-guide/` is content. `get_request_path()` and whole segments, lower case.
- **`upgrade.php` under `wp_installing()` stays open.** Core requests it anonymously after an update and for "Upgrade Network", and ignores a 404: databases silently stay old.
- **Core's `redirect_canonical()` cleans up URLs and then redirects to the masked one**: `/wp-register.php,` and `/wp-register.php%C2%A0`. `targets_script()` therefore accepts anything after the file name that cannot continue a slug.
- **`SCRIPT_NAME` may contain path info** (nginx without `try_files`): `/wp-login.php/admin-ajax.php` runs `wp-login.php`.
- **The answer to a blocked request may itself call `auth_redirect()`** on sites that ask for a login everywhere. `deny()` must not go round in circles; the plain home page leads to the login there, since it is the only way in. Home pages of multilingual plugins (`/de/`, `/?lang=de`) count as such.
- **A form opened as `/?slug` posts to `/?slug`** (`Slug::$query_request`), even if the self-test has not noticed the missing rewrite rules.
- **Build the login URL with `Slug::home_url()`**, not core's: multilingual plugins put a language directory in front.
- **Append the original query string unchanged** to masked URLs. Parsing and rebuilding decodes it once too often.
- **Mask a URL only if it still contains `wp-login.php`**, otherwise WooCommerce's own pages are overwritten.
- **`wp_redirect` is masked only for logged-in users and on the login page itself.** An anonymous probe must not get the slug.
- **`wp-signup.php`** through the slug needs: themes off, `request` filter emptied (status 404 otherwise), form action rewritten, nonce checked by us (core checks only if the URL contains `wp-signup.php`).
- **Hook callbacks take `mixed`/optional parameters.** MainWP Child fires `wp_login` with one argument; a strict signature is a fatal error in someone else's login. Do not tighten them.

## Traps — client address and counting

- **Only `REMOTE_ADDR` is authoritative.** A header is believed only from a declared trusted proxy, and then exactly one: `X-Forwarded-For`, walked right to left, unless `JPKCOM_HIDE_LOGIN_CLIENT_IP_HEADER` names another. A proxy passes foreign headers on unchanged, so "try several headers" is forgeable.
- **Compare normalised addresses only** (`normalize_ip()`); blocks and counters use `get_client_key()`, for IPv6 the /64.
- **Loopback is exempt only for direct requests.** Behind an undeclared proxy on the same machine every visitor arrives from `127.0.0.1`: not exempt, but not counted either, since a block would hit everybody. The settings page says so.
- **Read counters and blocks with `Settings::get_temp()` only.** It bypasses core's per-request cache of missing options; with it, parallel guesses did not see the block another one had just caused, and one burst escalated to a day.
- **A trusted proxy that sends only an undeclared header makes the address `unknown`**, so nothing is counted. Falling back to the proxy's address locked everybody out with the automatic update.
- **Some addresses stand for many visitors** (`is_shared_address()`: non-public ones and Cloudflare's): 60 seconds window unless the owner chose one, no escalation, no stricter account limit. `hides_other_visitor()` goes by forgeable headers, so it only suppresses the escalation and the limits on application passwords at the REST API (142 bits, not guessable), never the block at the login page.
- **Never run forwarding headers through `sanitize_text_field()`.** A stray `<!--` or an invalid byte sent by the visitor empties the text, the address appended by the proxy with it, and counting is off.
- **Windows start with the first failure and are never extended**, for addresses and accounts. Background noise otherwise adds up for ever.
- **No `mb_*` without a fallback**; WordPress runs without mbstring.
- **The limit is approximate for simultaneous requests.** The counters are read and written back without a lock, so failures that end at the same instant overwrite each other (measured with artificially aligned requests: 10 at once often stay below 5; the hashing of the passwords spreads real ones enough). A lock would add a way to fail to every login. A test must therefore never expect the block after a parallel burst alone.
- **A block must not renew itself.** Refused attempts fire `wp_login_failed` as well; they are not counted.
- **Successful logins clear only the failures of that account.** Clearing the counter lets anyone with an account guess without limit.
- **Never lock an account**, that would let strangers lock out the owner. An attacked account only lowers the limit per address.
- **Application passwords at the REST API never reach `authenticate` or `wp_login_failed`.** `check_rest_authentication()` counts them on `rest_authentication_errors` at 95, into `tried_…`, and refuses only application passwords. **Never let that close the login page:** any website can make a visitor's browser send such requests (core allows the `Authorization` header cross-origin), and colleagues with a directory password each would lock each other out.
- **XML-RPC logins sent by another website are refused at `authenticate` 1 and not counted** (`is_foreign_xmlrpc()`): five cross-site `fetch()` calls used to close the login page for the visitor. *Not counting is only safe because nobody checks the password*, hence `remove_all_filters( 'authenticate' )`: a script can send the same headers, and a directory service or a callback after 30 would otherwise answer guesses without limit. Never turn this into "check, but do not count".
- **Both headers are needed.** Browsers send `Sec-Fetch-Site` only to HTTPS and localhost; on plain HTTP there is only `Origin`. `Origin: null` is foreign, since a page can bring it about. Requests without either header are counted as ever.
- **Failed logins that another website sends through a form have a counter of their own** (`is_foreign_login()`, `foreign_attempts_…`, `foreign_strikes_…`, `foreign_block_…`). A website that knows the slug, or a front-end form such as WooCommerce's, could otherwise close the login page for its visitors. The other ways do not work: not counting them switches the protection off for everybody who sends the header, refusing them at once breaks login forms on another domain of the owner. So the password is checked, and a full counter refuses nothing but such logins.
- **Anybody can send these headers, so the second counter must be as strict as the first:** same limit, window, escalation and stricter limit for attacked accounts, and `account_…` counts both. A script gets one more budget, no more. Any relief for foreign logins is relief for scripts.
- **`foreign_block_…` is an entry of its own**, not a field of the counter as in `tried_…`: parallel guesses that have read the counter earlier would overwrite it. It contains the generation, so "Clear all" lifts it. That is why the button is there with an empty list as well, and why `blocked clear` must not say that there was nothing to clear.
- **A foreign refusal is announced nowhere by address**: no `ip_blocked`, no `failed_login`, no log line, no mail, no entry in the list. Whatever listens there bans addresses, and the visitor would be locked out after all, by the firewall. A fifth parameter for `failed_login` would not help, existing listeners do not look at it.
- **Merely opening the login page also runs `authenticate`**, and a link on another website makes that a foreign request. Hence the exception for core's `empty_username`/`empty_password` in `check_login_attempts()`, and `skip_password_check()` leaving core's checks alone without name and password. Do not widen it to "no user name": plugins check secrets from fields of their own.
- **Reset mails: the limit per address is separate for foreign requests, the one per account common**, since that one protects whoever gets the mails.
- **Count only `incorrect_password`, and the first one per account is free.** Browsers send a directory password with every request; other plugins check Basic credentials of their own later, in `permission_callback`.
- **Core mostly goes on as anonymous after a wrong application password.** Keep it that way for refused addresses too, or sites behind a directory password lose their REST answers.
- **Do not translate, or ask for the current user, inside `determine_current_user`.** With `?_locale=user` loading the translations asks for the user, and that never ends: a fatal error, and only for the right password.
- **Never tell a right password from a wrong one while an address is refused**, neither by status nor by text, whatever the error code.
- **`forwarding_hint()` is an `info`, not a problem of `client_problem()`.** It goes by a header that anybody can send.
- **Enforce the block on `authenticate` at 30**, after core's checks. Priority 1 only saves the password hashing; enforcing there would widen the window for parallel guesses.
- **Keys are salted HMACs** (`hash_hmac( 'sha256', …, wp_salt( 'auth' ) )`). Counters contain neither address nor user name; a block stores the plain address on purpose for the admin screen, so do not call it anonymised.

## WP-CLI

- Subcommand names come from method names; a name with an underscore needs `@subcommand`.
- A no-op is not a failure: clearing an empty list or adding a known address exits with 0.
- WP-CLI 3 runs `wp plugin …` / `wp theme …` in the admin context as the first administrator, so `admin_init` fires. Nothing there may redirect, exit or run the self-test under `WP_CLI`.

## Abilities API

One read-only ability, `jpkcom-hide-login/get-status` (since 1.4.0). Until then the plugin had none on purpose: an ability would have handed out slug and whitelist. This one is built around that objection.

- **Never put the slug, the login URL or an address into the answer.** It leaves the site; an MCP client passes it on to the provider of its model. Therefore no texts from `get_problems()`: they name whitelist entries and the address of the visitor. `describe()` has texts of its own. The one deliberate exception is `default_slug`, which is only reported while the slug is the published default.
- **A new problem in `class-health.php` needs a text in `describe()`**; `tests/test-abilities.php` finds the IDs in the source. Problem IDs are no enum in the output schema, because core rejects the whole answer over one unknown value.
- **No writing abilities.** WP-CLI does that; an agent that is talked into whitelisting an address or changing the slug is not worth the convenience.
- **Capability is `Settings::capability()`**, so `manage_network_options` on Multisite: settings and counts are network-wide, and a subsite admin does not see them in the dashboard either.
- **`/…/get-status/run` answers visitors with 401**, where an unknown ability gets 404: core looks for the ability before it checks the permission. So the route tells that the plugin is active, as its files do anyway. The README says so; `JPKCOM_HIDE_LOGIN_ABILITIES` removes it.
- **The problem `proxy` is judged by the address of the caller.** An agent on the server itself or in its network triggers it on a healthy site. That cannot be told from an undeclared local proxy, so the text says it instead of the code suppressing it.
- **`visitor_checked`** is false under WP-CLI and cron, where `get_problems()` skips the proxy checks. Without it "no problems" would claim too much. Both use `Health::judges_visitor()`.
- **It never runs the self-test**: that writes an option and requests the site.
- **Input schema:** no `properties` key and `additionalProperties => false`. An empty `stdClass` is a fatal error in core for anonymous requests, since the input is validated before the permission; `[]` is no valid schema.
- **`required_capabilities` only if `WP_Ability` knows it** (WordPress 7.2), otherwise core complains. A blank filter value falls back to the default, because core refuses the whole registration over a blank string.
- The category `jpkcom-site` is shared with `jpkcom-harden-trim`; whoever comes first registers it, so label and description must stay the same in both.
- Labels and descriptions stay English in all languages, as in every JPKCom plugin. Their empty `msgstr` in the `.po` files is no backlog.

## Translations

Text domain `jpkcom-hide-login`; `/languages` contains `de_DE` and `de_DE_formal` as `.po`, `.mo` **and** `.l10n.php`. After changing strings:

```bash
wp i18n make-pot . languages/jpkcom-hide-login.pot --exclude=tests,.github
wp i18n update-po languages/jpkcom-hide-login.pot languages/
# translate, then
wp i18n make-mo languages/ && wp i18n make-php languages/
```

**Never hand-write the `.l10n.php` files.** A plural entry is a *NUL-joined string*. Up to 1.2.6 both files stored PHP arrays; on a German site the second failed login then died with a fatal `TypeError`, and nothing was ever blocked.

### Plugin Updater (includes/class-plugin-updater.php)

**This file is the unmodified family copy - never patch it here.** It is identical to every other JPKCom plugin's copy modulo namespace (`JPKComHideLoginGitUpdate`) and slug; upstream is `jpkcom-post-filter`. Regenerate it from there with a namespace/slug replacement, never edit it in place. From 1.2.7 to 1.2.12 this copy did differ: its logging went through `jpkcom_hide_login_log()` instead of `error_log()` (presumably for Plugin Check), was carried into updater 1.5.0 by hand, and every family release needed an extra manual step for this plugin alone. Since 1.2.13 it is the family copy again and logs like every sibling (`error_log( 'JPKCom Plugin Updater: …' )` under `WP_DEBUG`). Plugin Check reports that `error_log()` call - accepted, as in the other family plugins; the README claim from 1.2.7 ("every Plugin Check finding except `plugin_updater_detected`") no longer covers the updater. Guarded by `tests/test-updater-pin.php`, which pins the family's normalised SHA256 (the same value `jpkcom-harden-trim` pins) and compares with a `jpkcom-allow-blocks` checkout when one sits next to this repo (the same reference `jpkcom-harden-trim` uses; every family copy is identical by definition, and edits still start upstream in `jpkcom-post-filter`). `jpkcom_hide_login_log()` remains the logging path for the plugin's own code.

**Family updates (updater 1.5.0).** WordPress only runs the code of active plugins, so the updater copy inside an inactive JPKCom plugin never runs and that plugin was never offered an update. Since 1.5.0 every copy registers in a shared registry (`$GLOBALS['jpkcom_git_updater_registry']`); the copy with the highest `UPDATER_VERSION` is elected leader (ties: the first registered) and serves every installed JPKCom plugin, active or inactive. A plugin counts as JPKCom when its Plugin URI is `https://github.com/JPKCom/<slug>` and it sits in the canonical `<slug>/<slug>.php` layout. The leader provides the update rows with icons, "View details" and the SHA-256 gate (`upgrader_pre_download` at priority `PHP_INT_MAX - 100`, which also hashes a package an earlier filter supplied instead of trusting it). All other 1.5+ copies stay passive; a plugin whose pre-1.5 copy is loaded keeps serving itself and the leader leaves it alone.
- Package URLs are removed before the update transient is stored (`pre_set_site_transient_update_plugins`) and re-injected on read. A request in which no 1.5+ copy is loaded therefore finds an empty package and core refuses the update ("Update package not available") instead of installing an unverified ZIP.
- Version-control checkouts (`.git`, `.svn`, `.hg`, `.bzr` as a directory **or a file** - in a Git worktree or submodule `.git` is a file; since updater 1.5.1, like WordPress 7.2's automatic updater; only the plugin's own directory, not its parents; core's `automatic_updates_is_vcs_checkout` filter applies) and renamed folders (e.g. `<slug>-main`) are told about a new release but never get a package (core shows "Automatic update is unavailable for this plugin", and the gate refuses an update through a stale row with core's `no_package` error): an update would wipe the working tree, or unpack into `<slug>/` and orphan the active plugin.
- Installs without a plugin name (`wp plugin install <url>`, the details modal) are claimed by the asset's file name `<slug>.zip`, as in 1.4, so every URL GitHub serves for a release asset (`releases/latest/download/`, any case, `www.`, `http`, a query string) must match the manifest checksum.
- Manifests are fetched while rendering update data only for users with `update_plugins`, in cron and in WP-CLI; an interactive request fetches at most 5 uncached manifests, and a host breaker (`jpk_git_update_host_fail`, 15 min) stops further reads after a transport error, a 429/5xx or a fetch slower than 3 s. Installs, updates and the details modal always may fetch: since 1.5.2 also within the hour after a failed fetch (`…_fail` holds back reads only), and an unreachable manifest is reported neutrally, not as a security problem. Core deletes the stored update data after a failed update, too, so a second click would find no row and answer "The plugin is at the latest version", and `wp plugin update <plugin>` "already updated"; for the plugin an update request or that command names (`is_update_requested()`; not `--all`, `--dry-run`, `--version`) the read may therefore ask like an action, and without an answer it adds a row without package for this request only. After an action got no answer from the host, the rest of that request does not ask again. The manifest cache (`jpk_git_update_<md5(slug)>`, shared with older copies) lives 24–30 h, spread per plugin.
- Multisite: at least one JPKCom plugin with updater 1.5+ must be network-active or active on the main site. A plugin that is active only on a subsite cannot serve updates (nothing is offered; nothing unverified is installed).
- **No DNS lookup outside a real request (1.5.2).** `wp_http_validate_url()` calls `gethostbyname()`, which PHP does not cache; the constructor used it in every request, so ten plugins cost ten lookups per page view and about 10 s each with a dead resolver, and then no copy registered - no checksum gate either. The constructor compares the manifest URL with `https://jpkcom.github.io/<slug>/plugin_<slug>.json` as text; package, banner and icon URLs are checked by pattern. The resolved address is still checked by `wp_safe_remote_get()` and `download_url()` at the moment of the request. Do not bring `wp_http_validate_url()` back into the class.
- **"Check again" (1.5.2)** (`load-update-core.php` with `force-check=1`, `update_plugins`, at most once a minute because the link has no nonce) lifts the failure markers and replaces every member's cached manifest in that request, starts no fetch after 12 s and stops at the host breaker. Slugs not reached stay in the site transient `jpk_git_update_recheck` (`at`, `due`); normal reads and cron fetch them under their usual limits, and the next click starts with them. A cached manifest is replaced, never deleted: a known update stays on offer when the host is down. A plugin whose loaded copy is older than 1.5 is not covered.
- Covered by `tests/test-updater-family.php`, identical in every JPKCom plugin (272 checks, red against 1.4.0; the three Git-worktree checks are red against 1.5.0, the sections marked 1.5.2 against 1.5.1; `UPDATER_OLD_FILE=<older updater>` also runs a real older copy beside it, in both load orders). Measured live on WordPress 7.1.3, single site and multisite.

Self-hosted GitHub-based update system:
- Fetches JSON manifest from GitHub Pages
- Integrates with WordPress plugin update API
- Provides "View Details" modal with plugin information
- Uses transient caching (24-hour TTL); failed manifest fetches are negatively cached for 1 h
- **SHA256 checksum verification is mandatory (fail closed):** a manifest without `checksum_sha256`, or one that cannot be fetched, aborts the update instead of installing unverified code
- The verified temp file is returned from `upgrader_pre_download`, so WordPress installs exactly the bytes that were hashed (no second download)
- Manifest URL: `https://jpkcom.github.io/jpkcom-hide-login/plugin_jpkcom-hide-login.json`

## Development Commands

### Tests

```bash
for t in tests/test-*.php; do php "$t"; done   # no WordPress needed

tests/integration/lab up [wp-version]          # needs docker; PHP_VERSION=8.6 selects PHP
php tests/integration/run.php [single|switches|foreign|subdir|coredir|ms ...]
tests/integration/lab new demo single          # a site to play with: http://demo.lab.test:18099
tests/integration/lab curl demo /wp-login.php -i
tests/integration/lab down                     # removes everything
```

The unit tests stub WordPress. Leaks and lock-outs that core causes only show up in the integration tests: before 1.3.0 that hid half a dozen of each. A change to the mask needs a case there. The client address is chosen with `X-Forwarded-For` (Apache's mod_remoteip turns it into `REMOTE_ADDR`). `tests/` is excluded from the release ZIP.

### Build & Release

Bump the version everywhere (header `Version:` and `Stable tag:`, `JPKCOM_HIDE_LOGIN_VERSION`, and `README.md` incl. a new changelog block — this plugin has no `phpdoc.xml`; `.github/check-versions.sh`, identical in every JPKCom plugin, verifies all six places, in CI and against the tag; for a tag the changelog must have no "unreleased" heading left), commit, then push a `v*` tag. That tag push is the only trigger, and `.github/workflows/release.yml` creates the GitHub release itself:

```bash
git tag -a v1.4.0 -m "Release version 1.4.0"
git push origin v1.4.0
```

Pipeline: all of `ci.yml` (called via `workflow_call`; nothing is built if it fails) → tag/version check → README metadata via Pandoc → slug-named ZIP (excludes `.git`, `.github`, `CLAUDE.md`, `tests`, `tools`, `docs`, build artefacts) → SHA256 → `plugin_jpkcom-hide-login.json` manifest → check of the finished manifest against the tag and the ZIP → provenance attestation (`continue-on-error`, the updater does not use it) → upload ZIP + `.sha256` → deploy to `gh-pages`. The documentation page (`index.html` there) is README.md through `.github/docs-page.html` and `.github/docs-page.lua`, styled by [JPKCSS](https://jpkcom.github.io/jpkcss/); both files are identical in every JPKCom plugin. Unlike the other JPKCom plugins this repo has no phpDocumentor step. ZIP and manifest must come from the same run, since the manifest's `checksum_sha256` is what the updater verifies. **Everything is built and checked before anything is published:** `.github/release-manifest.py` reads the metadata only above the first `## ` heading of `README.md`, writes all JSON with `json.dumps()` and compares the finished manifest with the tag and the ZIP; only the upload and the deployment follow. Until December 2026 the manifest was put together as text after the release was public, and one double quote in a `**Word:** text` line anywhere in the README would have left a public version that no site is ever offered. If the upload or the deployment fails, "Re-run failed jobs" on that run completes the release, no new version needed: the same commit gives the same ZIP and checksum. Do that only for the newest tag; the run of an older one would deploy the older manifest. Covered by `tests/test-release-checks.php`, identical in every JPKCom plugin.

**Actions are pinned to commit SHAs.** Every `uses:` line in `.github/workflows/` references a 40-character commit SHA instead of a tag (`@v4`), with the version as a trailing comment. A tag is a movable pointer and can be repointed; a SHA cannot. Since the release workflow builds the plugin ZIP **and** the SHA256 checksum the auto-updater trusts, a compromised action would ship a tampered ZIP together with a matching checksum — the checksum secures the transport, the pinning secures the build. `.github/dependabot.yml` keeps the pins current weekly in one combined PR; when updating, always change the SHA *and* the version comment together.

**CI** (`.github/workflows/ci.yml`) runs on every pull request *and* on every push to `main` — a required status check only covers pull requests, so a direct push with bypass rights would otherwise skip the checks entirely. The job `Checks (PHP 8.3 … 8.6)` runs `php -l` over all PHP files; flags invalid named arguments to internal PHP functions (catches `sprintf(format:, values:)` → `ArgumentCountError`, which `php -l` does not see); checks the version numbers; validates the YAML of every `.github` file; asserts every action is pinned to a 40-character commit SHA; and executes `tests/test-*.php`. The job `WordPress 6.9/latest` runs the integration tests. The final job must keep the exact name **`Lint & Guards`** (required status check) together with `if: always()`: a matrix job reports under another name, and a *skipped* required check counts as passed.

**Dependabot auto-merge** (`.github/workflows/dependabot-auto-merge.yml`) merges only `semver-patch` and `semver-minor`, and only PRs from `dependabot[bot]` in this repo — never from forks. Major updates get a comment and stay manual. Two repo settings are prerequisites, otherwise this is useless or outright dangerous: "Allow auto-merge" must be enabled, and branch protection must list `CI / Lint & Guards` as a **required status check** — without it `gh pr merge --auto` merges *immediately*, since there is nothing left to wait for. Together with `cooldown: default-days: 7` no action release is adopted during its first week.

## Coding Standards

- `declare(strict_types=1);` and the `ABSPATH` guard in every file, type hints and PHPDoc on every method
- WordPress APIs; direct queries only where there is none, with a reason in the `phpcs:ignore`
- Escape at the point of output; nonce and capability check in every form handler (`authorize()`)
- Comments, README, changelog and CI output in English; comments explain *why*
