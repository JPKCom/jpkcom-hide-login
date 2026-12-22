# JPKCom Hide Login

**Plugin Name:** JPKCom Hide Login  
**Plugin URI:** https://github.com/JPKCom/jpkcom-hide-login  
**Description:** Rename wp-login.php to a custom slug, with brute force protection and IP whitelist management.  
**Version:** 1.5.0  
**Author:** Jean Pierre Kolb <jpk@jpkc.com>  
**Author URI:** https://www.jpkc.com/  
**Contributors:** JPKCom  
**Tags:** Login, Security, Brute Force Protection, Hide Login, Custom Login URL  
**Requires at least:** 6.9  
**Tested up to:** 7.2  
**Requires PHP:** 8.3  
**Network:** true  
**Stable tag:** 1.5.0  
**License:** GPL-2.0-or-later  
**License URI:** https://www.gnu.org/licenses/gpl-2.0.html  
**Text Domain:** jpkcom-hide-login  
**Domain Path:** /languages  
**Update URI:** https://github.com/JPKCom/jpkcom-hide-login

Rename wp-login.php to a custom slug, with brute force protection and IP whitelist management.

---

## Description

**JPKCom Hide Login** moves the WordPress login page from `wp-login.php` to an address of your choice and blocks addresses that try passwords. Automated attacks on the default login address get a 404, and whoever finds the new one has only a few attempts.

Hiding the login page is not a substitute for strong passwords or a second factor. It keeps the mass of automated attempts away and takes load off the server. See [What this plugin does not do](#what-this-plugin-does-not-do).

### Key Features

- **Custom login URL** - replaces `wp-login.php` with your own slug, e.g. `/my-entrance/`. Also works without pretty permalinks, with WordPress in a subdirectory and with core in its own directory
- **Brute force protection** - blocks an address after several failed logins, longer each time. Covers the login page, XML-RPC and login forms of other plugins. Guessing application passwords at the REST API is limited separately
- **Attacks from many addresses** - an account that is attacked from many addresses gets stricter limits, without ever being locked itself
- **Password reset limit** - at most 5 reset mails within 15 minutes per address
- **IP whitelist** - single addresses and CIDR ranges, IPv4 and IPv6, with notes
- **Self-test** - checks that the login URL works, switches to a form that does if the rewrite rules are missing, and reports problems in Site Health
- **Emergency switches** - two constants in `wp-config.php` get you back in without database access
- **WP-CLI** - everything can be managed on the command line, with JSON output
- **Abilities API** - AI agents and other clients of administrators can ask for the status of the protection, without learning the login URL or any address
- **Multisite** - network-wide protection, network-wide slug or one per site
- **WooCommerce** - its login, logout and password forms keep working
- **Privacy** - failed logins are counted with salted hashes; addresses are stored in plain text only for a block, and on the whitelist

### How It Works

1. Anonymous requests to `wp-login.php`, `wp-admin`, `wp-signup.php` and `wp-register.php` are answered with 404
2. The login page is served at your slug, and every login link WordPress creates for logged-in users and in mails to them points there
3. When a page asks an anonymous visitor to log in the way WordPress itself does (`auth_redirect()`), the answer is a 404 too, because a redirect would give the address away. Only a home page that asks for a login still leads there. Plugins that redirect to the login page on their own are not stopped; see [What this plugin does not do](#what-this-plugin-does-not-do)
4. Failed logins are counted per address; after 5 within 15 minutes the address is blocked for 10 minutes, the second time within a day for an hour, then for a day

`admin-ajax.php` and `admin-post.php` stay reachable, because plugins use them for public forms. So do the password form of protected posts and the confirmation links of privacy requests, which do not contain your slug.

### What this plugin does not do

- **No second factor.** Use a dedicated plugin such as [Two Factor](https://wordpress.org/plugins/two-factor/)
- **XML-RPC is not hidden.** `xmlrpc.php` accepts passwords without the login page. Failures there are counted and blocked as well, and you can limit it to application passwords in the settings. Logins that another website makes the browser of a visitor send are refused. If you do not need XML-RPC, switch it off, for example with [jpkcom-disable-xmlrpc](https://github.com/JPKCom/jpkcom-disable-xmlrpc)
- **The slug can still become known**, for example through a login link in your theme, a menu or a widget, or if only logged-in users may comment (WordPress then links to the login page below every post). `wp jpkcom-hide-login check` looks for such places
- **Other plugins may pass it on.** Plugins that let apps log in (OAuth, MCP, ActivityPub) redirect visitors to the login page or name its address in public data, because their users have to get there. So do plugins that ask for a login on every page, and the cart and checkout blocks of WooCommerce print the address into the page. See [Another plugin tells visitors the login URL](#another-plugin-tells-visitors-the-login-url)
- **The plugin is not invisible.** Its files are publicly accessible like those of any plugin

---

## Installation

### Automatic Installation (Recommended)

1. Download the plugin ZIP file from GitHub
2. Go to **Plugins → Add New → Upload Plugin** in your WordPress admin
3. Choose the ZIP file and click **Install Now**
4. Click **Activate Plugin**

### Manual Installation via FTP

1. Download and extract the plugin ZIP file
2. Upload the `jpkcom-hide-login` folder to `/wp-content/plugins/`
3. Activate the plugin through the **Plugins** menu in WordPress

### After Activation

1. A notice shows your new login URL (default: `https://yourdomain.com/jpkcom-login/`)
2. Go to **Settings → Hide Login** and choose a slug of your own. The default is public knowledge, so the plugin keeps reminding you until you change it
3. **Bookmark the new URL**, or have it sent to you with the button **E-mail the login URL to me**
4. If the page says that all visitors share one address, declare your proxy: see [My site is behind a proxy or CDN](#my-site-is-behind-a-proxy-or-cdn-what-do-i-have-to-do)

---

### Configuration

#### Login slug

Enter the slug under **Settings → Hide Login**. Letters, digits, hyphens and underscores are allowed; umlauts are transliterated. Not possible are:

- addresses WordPress uses itself, such as `login`, `admin`, `dashboard`, `feed`, `author`, `wp-json` and everything that starts with `wp-`
- digits only
- names of existing files and directories, post types and taxonomies
- the address of an existing page or post. Pages you create later cannot take the slug any more

Your login URL is then `https://yourdomain.com/your-slug/`. The form `https://yourdomain.com/?your-slug` always works as well. The plugin uses it on its own if the site has no pretty permalinks or the web server does not pass the short form on to WordPress.

#### Brute force protection

| Setting | Default | Range |
|---|---|---|
| Maximum login attempts | 5 | 1-100 |
| Attempt window | 900 seconds | 1-86400 |
| Block duration | 600 seconds | 1-86400 |
| Block repeat offenders longer (1 hour, then 1 day) | on | |
| Limit password reset mails | on | |
| XML-RPC only with application passwords | off | |
| Notify the administrator by e-mail, at most once an hour | off | |
| Answer for blocked requests | short message | short message, 404 page of the theme, redirect to the home page |
| Delete all data on uninstall | off | |

- The attempt window starts with the first failed login and is not extended. A successful login clears the failures of that account only
- Within 15 minutes an address can request at most 5 password reset mails, and an account gets at most 20. Requests that another website sends from the browser of a visitor do not use up the 5 of the visitor; they have 5 of their own
- Addresses that are not public, and those of Cloudflare servers, usually belong to a proxy that stands for many visitors and is not declared. For them the attempt window is 60 seconds as long as you have not changed it, and repeated blocks do not get longer
- IPv6 addresses are counted and blocked per /64 range, because every subscriber has at least that many
- If one account has 20 failed logins (4 × the maximum) within one attempt window, from whatever addresses, every address that fails twice on it is blocked. Addresses that stand for many visitors are excepted. The account itself is never locked
- Wrong application passwords at the REST API have a counter of their own. When the maximum is reached, the address cannot use application passwords there for the block duration; the login page stays open, and the address does not appear in the list of blocks. Only *different* passwords for an existing account count, and the first one per account is free, so a directory password that the browser sends with every request, or a client with a revoked password, does no harm
- An address blocked at the login page cannot use application passwords at the REST API either, unless it seems to stand for many visitors. Public content stays available. A forwarding header can make an address seem so, which avoids both limits at the REST API, but never the block at the login page; application passwords are too long to be guessed in any case
- Logins through XML-RPC that another website sends from the browser of a visitor are refused without checking the password, and they are not counted. Otherwise any website could have the address of its visitors blocked at your login page. The browser gives such requests away with the headers `Sec-Fetch-Site` and `Origin`; without HTTPS there is only the latter. Apps, scripts and services such as Jetpack do not send them and work as before. If you run a browser app of your own on another domain or subdomain that logs in through XML-RPC, let it in with the filter `jpkcom_hide_login_foreign_xmlrpc`
- Failed logins that another website sends through your login page or another login form are counted separately, with the same maximum, window and block durations. The browser gives them away in the same way. When the maximum is reached, only logins sent by other websites are refused for this address, and the visitor can still log in at your site. A login form of your own on another domain or subdomain keeps working, since the password is checked until then. Such a refusal is not in the list of blocks; it ends by itself, and "Clear All Blocked IPs" on the settings page lifts it at once, also while the list is empty. For a single address there is `wp jpkcom-hide-login blocked remove <ip>`. Scripts can pretend to be such a website; that gives them the same number of attempts once more, not an unlimited one. A block of the address refuses both kinds
- Blocked addresses are listed with their remaining time and can be unblocked one by one or all at once

#### IP whitelist

Whitelisted addresses are never blocked and can open `wp-login.php` directly. Enter an address or a CIDR range and, if you like, a note:

- Single address: `192.0.2.10` or `2001:db8::10`
- Range: `192.0.2.0/24` (192.0.2.0 - 192.0.2.255) or `2001:db8:1::/48`

Ranges that cover every address (`/0`) are refused. Requests from the server itself are exempt as long as no proxy is involved.

#### Multisite

The plugin is always active for the whole network. Brute force protection, blocked addresses and the whitelist apply network-wide, because user accounts do. They are managed under **Network Admin → Settings → Hide Login (Network)**.

The slug can be set there for all sites. If the field is empty, every site uses its own from **Settings → Hide Login**.

#### WP-CLI commands

```bash
# Status and configuration
wp jpkcom-hide-login status
wp jpkcom-hide-login status --format=json

# Test the login URL and look for places that disclose it (exit status 1 if found)
wp jpkcom-hide-login check

# Login slug
wp jpkcom-hide-login get-slug
wp jpkcom-hide-login set-slug my-entrance
wp jpkcom-hide-login set-slug my-entrance --network

# Whitelist
wp jpkcom-hide-login whitelist list
wp jpkcom-hide-login whitelist add 192.0.2.0/24 --note="Office"
wp jpkcom-hide-login whitelist remove 192.0.2.0/24

# Blocked addresses
wp jpkcom-hide-login blocked list
wp jpkcom-hide-login blocked remove 192.0.2.10
wp jpkcom-hide-login blocked clear

# Settings; without a value the current one is shown
wp jpkcom-hide-login protection max-attempts 10
wp jpkcom-hide-login protection attempt-window 1800
wp jpkcom-hide-login protection block-duration 1800
wp jpkcom-hide-login protection escalation 0
wp jpkcom-hide-login protection limit-reset-mails 0
wp jpkcom-hide-login protection xmlrpc-app-passwords-only 1
wp jpkcom-hide-login protection notify 1
wp jpkcom-hide-login protection blocked-response theme
wp jpkcom-hide-login protection delete-data 1

# Remove expired data now (also runs every hour)
wp jpkcom-hide-login cleanup
```

#### Abilities API (AI agents, MCP)

The plugin registers one read-only ability, `jpkcom-hide-login/get-status`, for the Abilities API of WordPress. It answers whether the masking is active, what the last self-test found, which settings apply, how many addresses are whitelisted and blocked, and which problems the plugin sees, for example an undeclared proxy.

- **The answer contains neither the login URL nor any address**, not even in the description of a problem. The one thing it does say is whether the default slug is still in use, since that one is public knowledge anyway
- Only administrators may run it (`manage_options`), on Multisite only network administrators (`manage_network_options`). As with every ability offered over REST, logged-in users can read its description, and anybody can find out that it exists, but not what it answers
- It changes nothing. There is no ability that does; for that there is WP-CLI
- Its texts are in English in every language, because agents read them

`define( 'JPKCOM_HIDE_LOGIN_ABILITIES', false );` in `wp-config.php` removes it. To withdraw it only from AI agents connected through MCP, or to demand another capability, use the filters below.

#### Constants in wp-config.php

Add them before the line `/* That's all, stop editing! */`. None of them is required.

```php
// Login slug; takes priority over everything in the database
define( 'JPKCOM_HIDE_LOGIN_SLUG', 'my-entrance' );

// Switch the masking off: wp-login.php works again, the brute force protection stays
define( 'JPKCOM_HIDE_LOGIN_DISABLE', true );

// Proxies whose forwarded header may be believed
define( 'JPKCOM_HIDE_LOGIN_TRUSTED_PROXIES', '10.0.0.5, 2001:db8::/48' );

// Header in which these proxies state the visitor address, default X-Forwarded-For
define( 'JPKCOM_HIDE_LOGIN_CLIENT_IP_HEADER', 'X-Real-IP' );

// Do not exempt requests from the server itself, e.g. on shared hosting.
// Not behind a proxy on the same server that you have not declared
define( 'JPKCOM_HIDE_LOGIN_TRUST_LOCALHOST', false );

// Write a line to the PHP error log for every block, e.g. for fail2ban
define( 'JPKCOM_HIDE_LOGIN_LOG_BLOCKS', true );

// Let other plugins finish loading before the login page is served. Read
// "A captcha or another login plugin does nothing at the slug" first
define( 'JPKCOM_HIDE_LOGIN_SERVE_LATE', true );

// Answer 401 instead of redirecting visitors from the REST API to the login page.
// Read "Another plugin tells visitors the login URL" first
define( 'JPKCOM_HIDE_LOGIN_BLOCK_REST_REDIRECT', true );

// Do not offer the status to AI agents and other clients of the Abilities API
define( 'JPKCOM_HIDE_LOGIN_ABILITIES', false );

// Slug as long as none has been saved
define( 'JPKCOM_HIDE_LOGIN_DEFAULT_SLUG', 'my-entrance' );
```

#### Hooks

| Hook | Type | Purpose |
|---|---|---|
| `jpkcom_hide_login_failed_login` | action | A failed login was counted: `$ip, $username, $attempts, $limit`. Not fired for logins sent by another website, so that nothing bans the visitor for them. WordPress itself fires `wp_login_failed` for these too |
| `jpkcom_hide_login_ip_blocked` | action | An address was blocked: `$ip, $duration, $level, $username`. Not fired when only logins sent by other websites are refused |
| `jpkcom_hide_login_account_under_attack` | action | An account is attacked from many addresses: `$username, $count` |
| `jpkcom_hide_login_trusted_proxies` | filter | List of trusted proxies |
| `jpkcom_hide_login_client_ip_header` | filter | Header with the visitor address |
| `jpkcom_hide_login_trust_localhost` | filter | Whether requests from the server itself are exempt |
| `jpkcom_hide_login_foreign_xmlrpc` | filter | Whether an XML-RPC login is refused because another website sent it: `$foreign, $origin`. Return `false` only for the `$origin` of an app of your own |
| `jpkcom_hide_login_block_auth_redirect` | filter | Return `false` to let `auth_redirect()` lead visitors to the login page. Default `true`, except for a home page that asks for a login |
| `jpkcom_hide_login_ability_capability` | filter | Capability needed to run the ability: `$capability, $ability` |
| `jpkcom_hide_login_ability_meta` | filter | Where the ability is offered: `$meta, $ability`. `$meta['mcp']['public'] = false` withdraws it from MCP clients, `$meta['show_in_rest'] = false` from REST |

---

## FAQ

### I can't find the login page any more!

The quickest way is a line in `wp-config.php`, by FTP or in the file manager of your host:

```php
define( 'JPKCOM_HIDE_LOGIN_SLUG', 'my-entrance' );
```

The login page is then at `https://yourdomain.com/my-entrance/`, whatever is stored in the database. If that address does not work either, try `https://yourdomain.com/?my-entrance`, which needs no rewrite rules. To get `wp-login.php` back instead:

```php
define( 'JPKCOM_HIDE_LOGIN_DISABLE', true );
```

Remove the line again when you are done.

Other ways:

- **WP-CLI:** `wp jpkcom-hide-login get-slug` shows the slug, `wp jpkcom-hide-login set-slug my-entrance` sets a new one
- **Database** (adjust the table prefix `wp_`): `SELECT option_value FROM wp_options WHERE option_name = 'jpkcom_hide_login_slug';` No row means that the default `jpkcom-login` applies. On Multisite a network-wide slug takes priority: `SELECT meta_value FROM wp_sitemeta WHERE meta_key = 'jpkcom_hide_login_network_slug';`
- **FTP:** rename the folder `/wp-content/plugins/jpkcom-hide-login/`, and `wp-login.php` works again. This also switches off the brute force protection

### I'm blocked after too many failed logins!

The login page says how long the block lasts: 10 minutes the first time, an hour the second time within a day, then a day. Other ways out:

- Use another connection, for example your phone without Wi-Fi. Blocks apply to addresses, not to accounts
- **WP-CLI:** `wp jpkcom-hide-login blocked remove YOUR.IP.ADDRESS` or `wp jpkcom-hide-login blocked clear`
- **Database** (adjust the table prefix `wp_`; no effect with a persistent object cache such as Redis):

```sql
DELETE FROM wp_options
WHERE option_name LIKE '\_transient\_jpkcom\_hide\_login\_%'
   OR option_name LIKE '\_transient\_timeout\_jpkcom\_hide\_login\_%';
```

On Multisite the data is in `wp_sitemeta`:

```sql
DELETE FROM wp_sitemeta
WHERE meta_key LIKE '\_site\_transient\_jpkcom\_hide\_login\_%'
   OR meta_key LIKE '\_site\_transient\_timeout\_jpkcom\_hide\_login\_%';
```

Do not edit the whitelist via SQL. `jpkcom_hide_login_ip_whitelist` is a serialized PHP array; any other format, such as JSON, makes every entry ineffective.

### My site is behind a proxy or CDN. What do I have to do?

Behind a reverse proxy, a load balancer, a CDN or a container router WordPress sees the address of the proxy, not that of the visitor. A few wrong passwords from anywhere then block everybody, or nobody can be blocked at all. The settings page usually tells you if that is the case. If a proxy with a public address outside Cloudflare sends only `X-Forwarded-For`, you get a hint instead of a warning, because anybody can send that header. A proxy that sends no such header at all cannot be recognised. So check under **IP Whitelist** whether **Your Current IP** really is your own address.

The best solution is to let the web server restore the visitor address (`mod_remoteip` for Apache, `ngx_http_realip_module` for nginx). Everything in WordPress then sees the right one and you need no setting here.

Otherwise declare the proxy in `wp-config.php`:

```php
define( 'JPKCOM_HIDE_LOGIN_TRUSTED_PROXIES', '10.0.0.5' );
```

- **nginx, Traefik, HAProxy, Docker:** enter the address or range from which the proxy connects, for example `172.18.0.0/16`. The proxy has to send `X-Forwarded-For`; for nginx that is `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`
- **Proxy on the same server:** `127.0.0.1, ::1`. If it connects through a Unix socket: `unix:`
- **Cloudflare:** enter [its address ranges](https://www.cloudflare.com/ips/). `X-Forwarded-For` is sufficient
- **Cloudflare in front of a proxy of your own:** enter both, the ranges of Cloudflare and the address of your proxy

Only list proxies you control or trust: they may state any visitor address. `X-Real-IP`, `CF-Connecting-IP` and similar headers are believed only if you name one with `JPKCOM_HIDE_LOGIN_CLIENT_IP_HEADER`. Do that only if every declared proxy overwrites this header; a proxy that passes it on unchanged lets visitors choose their address. If a declared proxy sends only a header you have not named, failed logins are not counted, because a block would hit everybody; the settings page says so.

### What do visitors see at wp-login.php?

By default a short "Page not found" with status 404. In the settings you can choose the 404 page of your theme or a redirect to the home page instead.

### Do REST API, AJAX and WooCommerce keep working?

Yes. The REST API, `admin-ajax.php`, `admin-post.php` and the AJAX requests of WooCommerce are not blocked. The login, registration and password forms of WooCommerce stay where they are; failed logins there are counted like all others.

### Are wp-admin/load-scripts.php and load-styles.php still reachable?

With WordPress 7.2 and later this no longer matters: both files answer every request with `410 Gone`.

Before WordPress 7.2 they are, and no plugin can change that, because both files do not load WordPress. They serve concatenated core scripts and reveal neither your slug nor any account. If you want them gone, do it in the web server. Only wp-admin uses them, so restricting them to logged-in sessions is safe.

nginx - the check has to be in the block that runs PHP, so copy the `fastcgi_*` lines from your existing one:

```nginx
location ~ ^/wp-admin/load-(scripts|styles)\.php$ {
    if ($http_cookie !~* "wordpress_logged_in_") {
        return 404;
    }
    include fastcgi_params;
    fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
    fastcgi_pass unix:/run/php/php-fpm.sock;
}
```

Apache, `.htaccess` in `wp-admin/`:

```apache
<FilesMatch "^load-(scripts|styles)\.php$">
    RewriteEngine On
    RewriteCond %{HTTP_COOKIE} !wordpress_logged_in_ [NC]
    RewriteRule .* - [R=404,L]
</FilesMatch>
```

### Do mails contain the right links?

Yes. Password reset mails and the welcome mails for new users and sites use your login URL. Two kinds of mail deliberately contain `wp-login.php`: confirmations of privacy requests, because they go to people who need not know your slug, and the recovery link WordPress sends after a fatal error, because WordPress processes it only there. Both links work.

### Can I use fail2ban?

Yes. Set `JPKCOM_HIDE_LOGIN_LOG_BLOCKS`, and the PHP error log gets a line such as `[JPKCom Hide Login] blocked ip=203.0.113.7 duration=600 level=1` for every block. A filter for it:

```ini
[Definition]
failregex = \[JPKCom Hide Login\] blocked ip=<ADDR> duration=
```

Set `maxretry = 1` in the jail. The plugin writes one line per block, not per failed login, so with the usual default of 5 fail2ban would practically never ban anyone. When only logins sent by other websites are refused, there is no line, because fail2ban would lock out a visitor who has done nothing.

### Does the plugin store personal data?

Failed logins are counted with salted hashes of address and user name, which expire with the attempt window. Blocked addresses are stored in plain text for the duration of the block, at most 24 hours with the default settings, so that administrators can see them. Expired entries are deleted by an hourly cleanup. Whitelisted addresses stay until you remove them. With `JPKCOM_HIDE_LOGIN_LOG_BLOCKS` blocked addresses are also written to the PHP error log, and the optional notification mail names addresses that were blocked repeatedly. Under **Settings → Privacy** you find a suggested text for your privacy policy.

### What happens to my settings if I delete the plugin?

They stay, so that a reinstallation uses the same slug. Enable **Delete all settings** beforehand if you want them removed.

### Can I use it together with other security plugins?

Generally yes, but only one plugin should hide the login URL, and only one should limit login attempts. The rest can be combined, for example [jpkcom-harden-trim](https://github.com/JPKCom/jpkcom-harden-trim).

---

### Troubleshooting

#### The login page shows 404

Open `https://yourdomain.com/?your-slug`. If that works, the rewrite rules are missing: go to **Settings → Permalinks** and click **Save Changes**.

#### The login page reloads without an error

Usually the login page is cached. The plugin tells caches not to store it, but some caches in front of WordPress ignore that: exclude your slug there.

#### The login URL shows up somewhere public

Run `wp jpkcom-hide-login check`, or search the source code of your pages for the slug. Usually it is a login link in a menu, a widget (**Meta**, **Login/out** block) or the theme.

#### A page of another plugin used to lead visitors to the login page and now shows 404

The plugin stops such redirects because they disclose the login URL. The only exception is a home page that asks for a login, as on a members' site. If you want all pages to lead to the login and accept that the address becomes known:

```php
add_filter( 'jpkcom_hide_login_block_auth_redirect', '__return_false' );
```

#### Another plugin tells visitors the login URL

`wp jpkcom-hide-login check` finds the usual cases, among them the MCP server of AI Engine and the cart page of WooCommerce. It usually cannot see the checkout page, because WooCommerce sends visitors with an empty cart back to the cart; with the checkout block, that page contains the login URL as well. Password, captcha and the brute force protection still apply; only the address is known then. What can be done depends on the way:

- **Redirects from the REST API**, as with the OAuth login of AI Engine, ActivityPub or IndieAuth: `define( 'JPKCOM_HIDE_LOGIN_BLOCK_REST_REDIRECT', true );` in `wp-config.php` answers visitors with "Please log in to this website first" and status 401 instead. Browsers that are logged in are redirected as before
  - A plugin that answers such an address before the REST API of WordPress has started, for example miniOrange OAuth Server, is not covered. Try the address in a private window
  - Whoever connects an app has to be logged in to WordPress in the same browser first. Existing connections do not need the redirect, until they have to be authorised anew
  - Logins with another provider (social login, single sign-on) that return through the REST API stop working. Try them before you rely on the switch
- **Redirects on the front end** are not stopped, because plugins for members' sites, registrations and the redirect after a logout need them
- **Texts in a page or in public data**, such as the cart block of WooCommerce or the client configuration of ActivityPub, cannot be stopped by this plugin

#### A captcha or another login plugin does nothing at the slug

The login page is served before most plugins have finished loading, so that no maintenance or members-only plugin can come first and lock you out. A plugin that attaches its field **and its check** to the login only on the `init` hook is skipped at the slug without a message. If your captcha or single sign-on is missing there, look for an update of that plugin (CreaCaptcha needs a version later than 1.3.2), or set:

```php
define( 'JPKCOM_HIDE_LOGIN_SERVE_LATE', true );
```

The login page is then served after all plugins have loaded, as `wp-login.php` is without this plugin. `wp-login.php` and `wp-admin` are blocked as before. Before you log out, open the login URL in a private window: a plugin for maintenance, redirects or members-only access that recognises the login page by `wp-login.php` in the address, or by `is_login()`, does not recognise your slug and may answer in its place. `wp jpkcom-hide-login check`, the dashboard and Site Health warn if the server does not get the login page at your slug. Repeat the test when you later activate a plugin for maintenance, redirects or members-only access: after a successful test the dashboard does not check again because of a new plugin, whereas `check` and Site Health test every time you run them. If you are locked out, remove the line again.

#### Something else does not work

Set `define( 'WP_DEBUG_LOG', true );` and `define( 'WP_DEBUG', true );` in `wp-config.php` and look into `/wp-content/debug.log`. Please report problems on [GitHub](https://github.com/JPKCom/jpkcom-hide-login/issues), without your login URL.

---

### Technical Details

#### Files

```
jpkcom-hide-login/
├── jpkcom-hide-login.php          # Bootstrap
├── uninstall.php                  # Removes data when the plugin is deleted
└── includes/
    ├── class-settings.php         # Options and short-lived data
    ├── class-slug.php             # Which slug applies, validation, login URL
    ├── class-ip-manager.php       # Visitor address, whitelist, blocks
    ├── class-login-protection.php # Counting and blocking
    ├── class-mask-login.php       # Serving and hiding the login page
    ├── class-health.php           # Self-test, warnings, Site Health
    ├── class-abilities.php        # Status for the Abilities API
    ├── class-admin-settings.php   # Settings pages
    ├── class-wp-cli.php           # WP-CLI commands
    └── class-plugin-updater.php   # GitHub-based updates
```

#### Database

Options start with `jpkcom_hide_login_`. On Multisite all except the slug, the activation notice and the self-test result of a site are network options.

- `slug`, `network_slug` - login slug of the site and of the network
- `max_attempts`, `attempt_window`, `block_duration`, `escalation`, `limit_reset_mails`, `xmlrpc_app_passwords_only`, `notify`, `blocked_response`, `delete_data` - settings
- `ip_whitelist`, `whitelist_notes` - whitelist
- `version`, `block_generation`, `selftest`, `notice_shown`, `network_notice_shown` - internal

Transients, also with this prefix, hold everything that expires: `block_…` and `block_index` (blocked addresses), `attempts_…`, `account_…`, `strikes_…`, `resets_…`, `tried_…` (counters with hashed names), `notified` and `message_…`. Expired ones are removed every hour.

#### Verifying a download

Every release contains a SHA-256 checksum, which the built-in updater verifies before it installs anything. Releases from 1.3.0 on also have a signed proof that the ZIP was built by the workflow of this repository:

```bash
gh attestation verify jpkcom-hide-login.zip --repo JPKCom/jpkcom-hide-login
```

#### Requirements

- PHP 8.3 or later, tested up to 8.6
- WordPress 6.9 or later, tested up to 7.2

---

## Changelog

### 1.5.1 (unreleased)

There is nothing to do when updating. Only a browser app on another domain or subdomain that logs in through XML-RPC has to be let in, see below.

* **Fixed:** any website could lock its visitors out of your login page. It only had to make their browser send five XML-RPC requests with a wrong password; the login page then was closed for their address, at first for 10 minutes. The setting "XML-RPC only with application passwords" did not help. XML-RPC logins sent by another website are now refused without checking the password, and they are not counted. Apps, scripts and services such as Jetpack work as before, and their failed logins are still counted
* **Fixed:** the same was possible through the login page if the website knew its address, and through login forms on the front end such as that of WooCommerce. Failed logins sent by another website now have a counter of their own. When it is full, only such logins are refused, and visitors can still log in at your site. Login forms of your own on another domain or subdomain keep working
* **Fixed:** another website could use up the password reset mails of its visitors, who then could not request one for 15 minutes. Its requests are now counted separately. The limit per account stays the same for all
* **Changed:** the hooks `jpkcom_hide_login_failed_login` and `jpkcom_hide_login_ip_blocked`, the line for fail2ban and the notification about repeated blocks leave out logins sent by other websites. Otherwise a firewall would lock out the visitor instead
* **Changed:** the button "Clear All Blocked IPs" is always there, not only while an address is listed, because it also lifts refusals that are not in the list: of logins sent by other websites, and of application passwords. `wp jpkcom-hide-login blocked clear` says so too
* **Added:** the filter `jpkcom_hide_login_foreign_xmlrpc`, for a browser app of your own on another domain or subdomain
* **Fixed:** every JPKCom plugin looked up the address of the update server on every page view. That normally takes milliseconds, but while the name service (DNS) of the server did not answer, each plugin delayed every page by up to ten seconds. The lookup now only happens when updates are actually requested (updater 1.5.2)
* **Fixed:** after a failed request to the update server, "View details" and a clicked update of a JPKCom plugin were refused for up to an hour with a message about a failed security verification, and `wp plugin update <plugin>` answered "already updated". All three now ask the server again, and say that the update information is not available if that is the reason; `wp plugin update <plugin>` then ends with an error (exit code 1) instead of success. The checksum check of every package is unchanged
* **Added:** "Check again" on the Updates screen now also asks for new versions of the JPKCom plugins. Until now a new release could take up to 30 hours to appear there

### 1.5.0

Nothing changes for visitors or at the login page unless you set one of the new switches. `wp jpkcom-hide-login check` requests more addresses and may therefore report a disclosure it used to miss.

* **Added:** `JPKCOM_HIDE_LOGIN_BLOCK_REST_REDIRECT`. Plugins with an OAuth or MCP server redirect visitors from the REST API to the login page, so a single request to a public address told the login URL. With the switch the REST API of WordPress answers with status 401 and asks them to log in first. Off by default, because connecting an app while logged out relies on that redirect
* **Added:** `JPKCOM_HIDE_LOGIN_SERVE_LATE` serves the login page after all other plugins have loaded. Captcha and single sign-on plugins that attach themselves to the login on `init` had no effect at the slug. Off by default, because plugins for maintenance or members-only access may then come first
* **Changed:** `wp jpkcom-hide-login check` also requests the cart and checkout pages of WooCommerce (the latter is usually redirected to the cart) and the MCP login of AI Engine
* **Documentation:** the README said that redirects to the login page are stopped. That applies to those of WordPress itself, not to those of other plugins

### 1.4.0

Nothing changes for visitors or at the login page, and there is nothing to do when updating.

* **Added:** the read-only ability `jpkcom-hide-login/get-status` for the Abilities API of WordPress. AI agents and other clients of administrators can ask whether masking and brute force protection work and which problems the plugin sees. The answer contains neither the login URL nor any address. `JPKCOM_HIDE_LOGIN_ABILITIES` removes it
* **Added:** the filters `jpkcom_hide_login_ability_capability` and `jpkcom_hide_login_ability_meta`
* **Changed:** the warning about a whitelist entry that ends in `/0` no longer claims that it covers every address; it covers those of IPv4 or of IPv6

### 1.3.1

Completes the brute force protection of 1.3.0. No settings change, and there is nothing to do when updating.

* **Added:** guessing application passwords at the REST API is limited. After too many wrong ones the address cannot use application passwords there for the block duration; the login page is not affected. Sending the same wrong credentials over and over does not count, so directory passwords and clients with a revoked password do no harm
* **Changed:** an address blocked at the login page cannot use application passwords at the REST API either. Up to 1.3.0 that applied only to XML-RPC. Addresses that stand for many visitors are excepted
* **Added:** the settings page gives a hint if a request names another public address only in `X-Forwarded-For`, which may mean an undeclared proxy
* **Changed:** expired blocks and counters are deleted from the database every hour instead of once a day, and expired addresses also leave the list of blocks
* **Documentation:** fail2ban needs `maxretry = 1`; what the settings page can and cannot recognise about proxies; where blocked addresses are stored

### 1.3.0

A large release: it closes several ways to find out the login URL, makes the plugin work in setups where it used to lock everybody out, and reworks the brute force protection. Settings and slug are kept.

#### Please note when updating

* If your proxy sends the visitor address in `CF-Connecting-IP` or `X-Real-IP` and **not** in `X-Forwarded-For`, name that header with `JPKCOM_HIDE_LOGIN_CLIENT_IP_HEADER`. Until then failed logins are not counted there, and the settings page shows a warning. Only sites that use `JPKCOM_HIDE_LOGIN_TRUSTED_PROXIES` are affected. With Cloudflare in front of a proxy of your own, declare both
* Failed logins are now counted for 15 minutes instead of 60 seconds, unless you have saved a value of your own or the address probably stands for many visitors (non-public addresses, Cloudflare). Repeated blocks last an hour, then a day; this can be switched off
* Multisite: protection settings and whitelist now apply to the whole network. Those of the main site are taken over; the network settings page lists whitelist entries of other sites for review
* Addresses that are blocked at the moment of the update are released once
* `auth_redirect()` no longer leads anonymous visitors to the login page but answers 404, except on a home page that asks for a login. See **Troubleshooting** if a page relies on it

#### Security

* The login URL was disclosed to anonymous visitors by `wp-admin/customize.php`, `wp-admin/async-upload.php`, two pages of WordPress 7.2 behind `admin-ajax.php`, `wp-register.php` (also with punctuation or spaces at the end), the password form of protected posts and confirmation mails for privacy requests
* Adding `?wc-ajax=1` to an address opened `wp-login.php` and `wp-admin` to everybody. On nginx servers without `try_files`, `/wp-login.php/admin-ajax.php` did the same
* Behind a trusted proxy that is not Cloudflare, visitors could choose their address with the header `CF-Connecting-IP` and so switch the protection off. Exactly one header is believed now
* Behind an undeclared proxy on the same server every visitor was exempt, because the address of the server itself is whitelisted. This exemption now applies only to direct requests
* A successful login reset the failure counter of the address, so anyone with an account of their own could guess passwords of others without limit. Failures are now counted per account
* IPv6 addresses are counted and blocked per /64 range instead of one by one
* Parallel requests could overwrite each other's blocks; every block is now stored separately
* Multisite: the counters applied per site, so every site of a network offered new attempts
* An account that is attacked from many addresses gets stricter limits
* Password reset mails are limited to 5 within 15 minutes per address and 20 per account
* Blocked addresses no longer cause the server to compute password hashes

#### Fixed

* Nobody could log in with plain permalinks, with WordPress in a subdirectory, on subsites of a subdirectory network, or with umlauts in the slug
* The recovery link WordPress mails after a fatal error did nothing, and fatal errors on the login page were not reported
* Links in password reset mails broke for user names with spaces, and redirect targets with special characters were mangled
* The network registration page was shown below a 404 page of the theme and did not accept entries; welcome mails for new sites contained `wp-login.php`
* The language selection of the login page had no effect
* Multisite: **Upgrade Network** reported success but left the databases of the sites at the old version
* With a language directory in the home URL, as multilingual plugins may add it, the login form was sent to an address that does not exist
* After a failed login, merely opening the form showed errors about empty fields, and the number of remaining attempts was wrong by one
* The first wrong password after a block had ended renewed it
* The redirect target after logout was overwritten even if it was not the login page
* The lost-password page of WooCommerce was replaced by the one of WordPress
* IPv6 addresses in the whitelist matched only in one spelling
* Saving a slug that collides with files, directories or WordPress addresses is refused, also on the network page and in WP-CLI

#### Added

* Constants `JPKCOM_HIDE_LOGIN_SLUG` and `JPKCOM_HIDE_LOGIN_DISABLE` to get back in without database access
* A self-test of the login URL and the address form `/?your-slug`, which needs no rewrite rules
* Site Health test and warnings for the default slug, undeclared proxies, whitelist entries that cover everything and other problems
* `wp jpkcom-hide-login check` looks for places that disclose the login URL; `blocked remove`, `--network` and `--format=json`
* Choice of the answer for blocked requests: short message, 404 page of the theme or redirect to the home page
* Option to accept only application passwords for XML-RPC
* Optional notification mail, log line for fail2ban and hooks for other software
* Unblock single addresses, notes for whitelist entries, **Add my current IP**, **E-mail the login URL to me**
* Suggested text for the privacy policy, and an uninstall routine that removes all data if you want it to

#### Changed

* Releases are built only after all tests have passed, now including tests against a real WordPress 6.9 and 7.2 in four layouts, and carry a signed proof of origin

### 1.2.14
* Fixed: `wp jpkcom-hide-login blocked clear` with nothing blocked ended with "Error: Failed to clear blocked IPs." and exit status 1, so a script or cron job that clears the list failed whenever it was empty. It now says that nothing is blocked and succeeds
* Fixed: `wp jpkcom-hide-login whitelist add` for an address already on the whitelist said it was added; it now says it is already whitelisted. `whitelist remove` for an address that is not on the whitelist said "Failed to remove"; it now says the address is not on the whitelist (exit status 1 as before)
* Fixed: a JPKCom plugin installed as a Git worktree or submodule, where `.git` is a file rather than a folder, is now recognised as a version-control checkout and is no longer offered the release package, which would have replaced the working tree. WordPress 7.2's own automatic updater checks the same way (updater 1.5.1)
* Changed: `Tested up to` raised to WordPress 7.2 (tested against 7.2-RC6), and tested with WP-CLI 3.0.1

### 1.2.13
* Changed: with `WP_DEBUG` on, updater messages in the debug log now read `JPKCom Plugin Updater: …` like those of every other JPKCom plugin, instead of `[JPKCom Hide Login] Updater: …`. Nothing else changes for a running site: update, checksum and leader logic are untouched (updater 1.5.0), and the plugin's own diagnostics keep their prefix. Background: the bundled updater is the unmodified JPKCom family copy again. Since 1.2.7 this plugin's copy logged through its own helper instead of `error_log()`; that was its only difference, and it had to be carried into every updater release by hand
* Note: WordPress Plugin Check now reports the updater's `error_log()` call, as it does for the other JPKCom plugins; the 1.2.7 statement that every finding except `plugin_updater_detected` was cleared no longer applies to the updater

### 1.2.12
* Added: updates for inactive JPKCom plugins. WordPress never runs the code of a deactivated plugin, so its own updater never ran and it was never offered an update. Every JPKCom plugin now ships updater 1.5.0; one copy answers for all installed JPKCom plugins, active or not, with the update row, the icon and "View details". The SHA-256 check applies to an inactive plugin exactly as to an active one. On multisite, at least one JPKCom plugin must be network-active or active on the main site
* Security: the stored list of plugin updates no longer contains JPKCom download URLs; they are added back only while a JPKCom updater is loaded, so a request without one cannot install an unverified package. The checksum check now also verifies a package another plugin supplied instead of accepting it, and recognises every GitHub address of a release file
* Changed: plugins installed as a Git (or other version-control) checkout or in a renamed folder are told about a new release but never updated automatically, because an update would delete the checkout or the renamed folder. Update information is fetched only for users who can update plugins, in WordPress's update cron and in WP-CLI, never for anonymous visitors

### 1.2.11
* Added: a plugin icon. The update manifest now points WordPress to the JPKCom logo, so the Updates screen (Dashboard → Updates) shows it next to this plugin instead of the generic pattern wordpress.org generates from the slug

### 1.2.10
* Security: the plugin header now carries `Update URI: https://github.com/JPKCom/jpkcom-hide-login`. Without it, WordPress also asks wordpress.org for updates under this plugin's slug, so a same-named plugin published there with a higher version would be offered as an update of this one. With the header, wordpress.org answers nothing for this plugin and updates come only from this repository
* Changed: the updater keeps its manifest cache, its failure marker and its fetch lock in site transients. On multisite the network now fetches the manifest once instead of once per site; on a single site nothing changes. The old per-site entries expire on their own within a day

### 1.2.9
* Changed: the update manifest generator now defaults a missing `Network:` header to false instead of true, matching WordPress' own default. No change for this plugin, which declares `Network: true` explicitly
* CI: the lint and guard workflow now also runs on pushes to `main`. It only covered pull requests, so a direct push with bypass rights skipped every check
* Changed: comments, workflow step names and CI output across the repository are now English throughout, and the developer notes in `CLAUDE.md` were translated and trimmed. No effect on the shipped plugin

### 1.2.8
* Changed: `Tested up to` raised to WordPress 7.1
* Changed: the bundled updater's runtime floor now matches the plugin's own minimum. It bailed out below WordPress 6.8 while the plugin header has required 6.9 for several releases, so the check could never fire on a supported installation
* Docs: the remaining "WordPress 6.8" requirement statements now say 6.9, matching the plugin header
* CI: the release manifest's fallback values for `requires` and `tested` now say 6.9 and 7.1. They only apply when the README metadata cannot be read, but a stale fallback would have published a minimum the plugin no longer supports

### 1.2.7
* **Fixed:** a block renewed itself for as long as anyone kept trying. A rejected attempt still fired `wp_login_failed`, so the counter grew and `block_ip()` was called again with a fresh full duration — the "try again in N minutes" message was untrue and a locked-out administrator hitting reload never got back in. Attempts from an already blocked IP are no longer counted
* **Added:** the settings screen now warns when the detected client address is a loopback, private or link-local address and no trusted proxy is configured — the case where every visitor shares one address (five wrong passwords lock out everybody) or, if that address is whitelisted, where the protection is silently off altogether. The notice names the `JPKCOM_HIDE_LOGIN_TRUSTED_PROXIES` line to add
* **Changed:** the runtime check now requires WordPress 6.9, matching the `Requires at least` header, which demanded 6.9 while the check still let 6.8 through. Both are driven by `JPKCOM_HIDE_LOGIN_MIN_WP` / `JPKCOM_HIDE_LOGIN_MIN_PHP` so they cannot drift apart again
* **Changed:** cleared every WordPress Plugin Check finding except `plugin_updater_detected`, which is inherent to a self-hosted updater — escaping at the point of output, prepared statements inline, `wp_delete_file()` instead of `unlink()`, documented nonce and sanitisation exemptions on the request-path parsing that must stay byte-exact
* **Removed:** the manual `load_plugin_textdomain()` call. Since WordPress 6.7 the textdomain registry loads the plugin's own `/languages` just in time from the `Domain Path` header
* **Fixed:** the shipped German `.l10n.php` translations stored plural entries as PHP arrays instead of a NUL-joined string. WordPress' translation controller passes that value straight to `explode()`, so on a German site the *second* failed login attempt died with a fatal `TypeError` — the login page returned HTTP 500 and no IP was ever blocked. Both files are regenerated with `wp i18n make-php`
* **Security:** `/wp-signup.php` is now blocked on single sites too. Core answers it with a redirect to `wp_registration_url()`, which this plugin rewrites to the custom slug — so one anonymous request returned the secret login slug in the `Location` header
* **Fixed:** the `wp_login`, `wp_login_failed`, `authenticate`, `login_url`, `logout_url`, `lostpassword_url`, `logout_redirect` and `site_url` callbacks required strictly typed arguments. Third-party code that fires these with fewer arguments or a `null` — MainWP Child calls `do_action( 'wp_login', $user_login )` with one argument — caused a fatal `ArgumentCountError` / `TypeError`. All callbacks now accept the foreign shapes and normalise internally
* **Fixed:** `wp jpkcom-hide-login get-slug` / `set-slug` did not exist; WP-CLI had registered them as `get_slug` / `set_slug`. Both are now declared with `@subcommand`, matching the documentation
* **Changed:** verbose request tracing moved from `WP_DEBUG` to its own `JPKCOM_HIDE_LOGIN_DEBUG` constant (default off). It used to write ~10 lines per request on any `WP_DEBUG` site, including the request URI and the full `$_GET` of every login attempt — password-reset keys included

### 1.2.6
* Changed: the plugin banners (`assets/banner-1544x500.avif`, `assets/banner-772x250.avif`) are now a plain `#3c4955` surface with no lettering

### 1.2.5
* **Security:** the client IP is now taken from `REMOTE_ADDR`; `X-Forwarded-For`, `CF-Connecting-IP` and `X-Real-IP` are only believed when the request arrives from a proxy declared via `JPKCOM_HIDE_LOGIN_TRUSTED_PROXIES` or the `jpkcom_hide_login_trusted_proxies` filter. Previously a single spoofed header made the plugin see a whitelisted address, which disabled both the wp-login.php block and the brute-force protection, and allowed an attacker to get someone else's address blocked
* **Security:** the wp-login.php / wp-signup.php block no longer relies on a substring test against the raw request URI. `//wp-login.php` and `/wp-%6cogin.php` bypassed it; matching is now done against the script the server actually resolved, plus a normalised (decoded, slash-collapsed) path
* **Security:** redirects only reveal the custom slug while the masked login page is being served or for an authenticated request — an anonymous probe no longer receives it in the `Location` header
* **Fixed:** the wp-admin block matched any path containing "wp-admin", so a post with a slug such as `/my-wp-admin-guide/` returned 404 for every visitor. It now matches the first path segment
* **Fixed:** CIDR whitelist entries never matched IPv6 addresses because `ip2long()` returns false for them, while the admin UI happily accepted IPv6 ranges. Matching now works for both families via `inet_pton()`, and the prefix ceiling depends on the family (/128 vs /32)
* **Changed:** IP keys are derived with a salted `hash_hmac( 'sha256', … , wp_salt( 'auth' ) )` instead of a bare `md5()`, which was reversible for IPv4 in seconds. Existing attempt counters and blocks are invalidated once on upgrade
* **Added:** `tests/test-security.php` — regression tests for every issue above, each written to fail against the previous implementation. Run in CI on every pull request

### 1.2.4
* Security: update packages are now verified *before* installation — the verified file is handed to WordPress instead of being downloaded a second time, so the bytes that were checked are the bytes that get installed
* Security: a missing or unfetchable SHA-256 checksum now aborts the update instead of installing unverified code (previously it silently skipped verification)
* Security: pinned every GitHub Action to a full commit SHA and added Dependabot with a 7-day cooldown, so a moved tag can no longer change the release build
* Security: tightened which download the updater claims, so sibling plugins cannot match each other's package
* Fixed: `sprintf()` calls in the updater bound named arguments to a variadic parameter, which raises `ArgumentCountError` on PHP 8.3
* Fixed: the "View Details" modal could fail with a `TypeError` when the manifest omitted `requires_plugins`
* Performance: a failed manifest fetch is now cached for an hour instead of being retried on every admin request
* Added: CI workflow on every pull request (PHP lint, named-argument check, YAML validation, action-pinning guard)

### 1.2.3 (2026-06-16)
* Raised the minimum WordPress version to 6.9 and "Tested up to" to WordPress 7.0
* Switched license metadata to the SPDX identifier `GPL-2.0-or-later` with the HTTPS license URI

### 1.2.2 (2026-06-16)
* Security: updater prefers an exact match against the manifest `download_url` over the slug heuristic, so a tampered manifest can no longer bypass the checksum gate
* Security: timing-safe checksum comparison (`hash_equals()`) with an `is_string()` guard against `hash_file()` failures
* Security: manifest fetch via `wp_safe_remote_get()` (SSRF defense-in-depth)
* Fixed PHP warning and missing contributor names in the plugin detail popup (`display_name` now provided)
* Fixed PHP warning/deprecation on `wp plugin list` by completing the `no_update` transient entry (`new_version`, `package`, `tested`, `requires_php`)

### 1.2.1 (2026-03-13)

#### Fixed
- **ZIP-Upload Fix** - Manual ZIP uploads via WP-Admin no longer fail with "invalid URL" error during checksum verification
- **Release ZIP Structure** - GitHub Actions release now creates ZIP with top-level plugin folder, ensuring WordPress correctly recognizes updates

### 1.2.0 (2025-11-12)

#### Added
- **IP Whitelist Management** - Add trusted IPs that will never be blocked
- **CIDR Range Support** - Whitelist entire IP ranges (e.g., `192.168.1.0/24`)
- **Enhanced Admin Interface** - Professional settings page with all features
- **Blocked IP Viewer** - See currently blocked IPs with expiration times
- **Brute Force Protection** - Automatic IP blocking after failed login attempts
- **Customizable Protection Thresholds** - Configure max attempts, attempt window, and block duration
- **Login Attempt Counter** - Shows remaining attempts on failed logins
- **Current IP Display** - See your current IP in admin settings
- **One-Click Block Clearing** - Clear all blocked IPs with a button
- **Automatic Database Cleanup** - Daily WordPress Cron job removes expired login attempt data
- **WP-CLI Cleanup Command** - Manual database cleanup via `wp jpkcom-hide-login cleanup`
- **Full WP-CLI Support** - Complete command-line management for all plugin features

…

### 1.0.0 (2024-11-30)

- Initial Release
- Basic login URL masking
- Simple IP blocking
- Multisite support
- Basic admin settings

---
