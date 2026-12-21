<?php
/**
 * Mask Login Class
 *
 * Handles custom login URL and hides wp-login.php from unauthorized access.
 *
 * @package JPKCom_Hide_Login
 * @since 1.0.0
 */

declare(strict_types=1);

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class JPKCom_Hide_Login_Mask_Login
 *
 * Serves wp-login.php under the slug, blocks the original addresses, and makes
 * core print the masked URL wherever it would print wp-login.php.
 *
 * Filter callbacks are loosely typed on purpose: they are public hooks, and
 * callers pass null often enough that a strict signature would be a fatal error
 * waiting to happen.
 */
class JPKCom_Hide_Login_Mask_Login {

	/**
	 * IP Manager instance.
	 *
	 * @var JPKCom_Hide_Login_IP_Manager
	 */
	private JPKCom_Hide_Login_IP_Manager $ip_manager;

	/**
	 * Whether the current request is the masked login page itself.
	 *
	 * Gates whether redirects may reveal the custom slug.
	 *
	 * @since 1.2.5
	 *
	 * @var bool
	 */
	private bool $is_custom_login_request = false;

	/**
	 * Whether the theme is already showing its 404 page for a blocked request.
	 *
	 * @since 1.3.0
	 *
	 * @var bool
	 */
	private bool $showing_404 = false;

	/**
	 * Constructor.
	 *
	 * @param JPKCom_Hide_Login_IP_Manager $ip_manager IP Manager instance.
	 */
	public function __construct( JPKCom_Hide_Login_IP_Manager $ip_manager ) {
		$this->ip_manager = $ip_manager;
	}

	/**
	 * Initialize hooks for mask login functionality. Runs on `plugins_loaded`.
	 *
	 * @return void
	 */
	public function init_hooks(): void {
		$this->is_custom_login_request = $this->matches_login_url();

		if ( $this->is_custom_login_request ) {
			// As early as possible: core derives the language of the page and
			// whether a fatal error deserves a recovery mail from this variable.
			$GLOBALS['pagenow'] = $this->is_signup_request() ? 'wp-signup.php' : 'wp-login.php';

			// Page caches know wp-login.php by name, not the slug.
			if ( ! defined( 'DONOTCACHEPAGE' ) ) {
				define( 'DONOTCACHEPAGE', true );
			}
		}

		add_action( 'setup_theme', [ $this, 'release_customizer' ], 1 );
		add_action( 'init', [ $this, 'handle_login_request' ], 1 );
		add_filter( 'auth_redirect_scheme', [ $this, 'guard_auth_redirect' ], PHP_INT_MAX );
		add_action( 'template_redirect', [ $this, 'guard_admin_locations' ], 999 );

		// Print the masked URL instead of wp-login.php.
		add_filter( 'site_url', [ $this, 'filter_site_url' ], 100, 4 );
		add_filter( 'network_site_url', [ $this, 'filter_network_site_url' ], 100, 3 );
		add_filter( 'login_url', [ $this, 'filter_login_url' ], 10, 2 );
		add_filter( 'logout_url', [ $this, 'filter_login_url' ], 10, 2 );
		add_filter( 'lostpassword_url', [ $this, 'filter_lostpassword_url' ], 10, 2 );
		add_filter( 'register_url', [ $this, 'filter_login_url' ], 10 );
		add_filter( 'logout_redirect', [ $this, 'filter_logout_redirect' ], 10 );
		add_filter( 'wp_redirect', [ $this, 'filter_wp_redirect' ], 10 );

		if ( JPKCom_Hide_Login_Settings::is_switched_on( 'JPKCOM_HIDE_LOGIN_BLOCK_REST_REDIRECT' ) ) {
			add_filter( 'wp_redirect', [ $this, 'guard_rest_redirect' ], PHP_INT_MAX );
			add_filter( 'rest_post_dispatch', [ $this, 'guard_rest_response' ], PHP_INT_MAX );
		}

		add_filter( 'woocommerce_logout_default_redirect_url', [ $this, 'filter_login_url' ], 10 );
		add_filter( 'login_language_dropdown_args', [ $this, 'keep_slug_in_language_form' ] );

		// Links that core handles only, or better, at wp-login.php.
		add_filter( 'recovery_mode_begin_url', [ $this, 'filter_recovery_url' ], 10, 3 );
		add_filter( 'user_request_action_email_content', [ $this, 'filter_request_mail' ], 10, 2 );

		// Multisite signup and new-site mail.
		if ( is_multisite() ) {
			add_filter( 'wp_signup_location', [ $this, 'filter_signup_url' ], 10 );
			add_filter( 'update_welcome_email', [ $this, 'filter_welcome_email' ], 10, 2 );
		}

		// No page or post may take the slug later on.
		add_filter( 'wp_unique_post_slug_is_bad_hierarchical_slug', [ $this, 'reserve_hierarchical_slug' ], 10, 4 );
		add_filter( 'wp_unique_post_slug_is_bad_flat_slug', [ $this, 'reserve_flat_slug' ], 10, 2 );
		add_filter( 'wp_unique_post_slug_is_bad_attachment_slug', [ $this, 'reserve_flat_slug' ], 10, 2 );
	}

	/**
	 * Handle login requests and block unauthorized access.
	 *
	 * @return void
	 */
	public function handle_login_request(): void {
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return;
		}

		if ( $this->is_custom_login_request ) {
			// Off by default: at the slug SCRIPT_NAME is index.php and is_login() is
			// false, so maintenance and force-login code on `init` does not recognise
			// the login page and would shut the owner out.
			if ( JPKCom_Hide_Login_Settings::is_switched_on( 'JPKCOM_HIDE_LOGIN_SERVE_LATE' ) ) {
				add_action( 'wp_loaded', [ $this, 'serve_login_page' ], PHP_INT_MAX );
				return;
			}

			$this->serve_login_page();
		}

		$segments    = explode( '/', strtolower( $this->get_request_path() ) );
		$script_path = strtolower( $this->get_script_path() );
		$script      = basename( $script_path );

		// Reachable for everybody by design: plugins hang public forms and AJAX
		// calls on them. guard_auth_redirect() covers the pages of WordPress 7.2
		// that ask for a login even there.
		//
		// There is no exception for `?wc-ajax=` or DOING_AJAX, as there was until
		// 1.2.14: WooCommerce's calls go to index.php, which is never blocked,
		// and one query parameter opened wp-login.php to everybody.
		if ( in_array( $script, [ 'admin-ajax.php', 'admin-post.php' ], true ) ) {
			return;
		}

		// Core itself requests this one without a login, after an update and for
		// every site of a network, and ignores an error: the database would stay
		// at the old version unnoticed. It contains no link to the login page.
		if ( 'upgrade.php' === $script && wp_installing() ) {
			return;
		}

		// Compare whole path segments: a search in the string also caught content
		// such as /my-wp-admin-guide/. The script path covers WordPress in a
		// subdirectory or in its own directory.
		$in_wp_admin = 'wp-admin' === explode( '/', strtolower( $this->get_relative_path() ) )[0] || in_array( 'wp-admin', explode( '/', $script_path ), true );

		if ( $in_wp_admin && ! is_user_logged_in() ) {
			$this->deny();
			return;
		}

		foreach ( [ 'wp-login.php', 'wp-signup.php', 'wp-register.php' ] as $file ) {
			if ( ! $this->targets_script( $file, $script, $segments ) ) {
				continue;
			}

			if ( 'wp-login.php' === $file && 'wp-login.php' === $script && $this->is_allowed_login_action() ) {
				return;
			}

			// wp-signup.php and wp-register.php redirect to the registration URL
			// and so to the slug, on a single site as well. Signup of a network is
			// reached through the slug with ?action=signup.
			if ( $this->ip_manager->is_ip_whitelisted( $this->ip_manager->get_current_ip() ) && ! JPKCom_Hide_Login_Health::is_leak_check() ) {
				return;
			}

			$this->deny();
			return;
		}
	}

	/**
	 * Keep the Customizer from answering an anonymous request before we do.
	 *
	 * It asks for a login on `setup_theme`, when no theme is loaded yet. The
	 * answer to customize.php would then differ from that to the rest of wp-admin.
	 *
	 * @since 1.3.0
	 *
	 * @return void
	 */
	public function release_customizer(): void {
		global $pagenow, $wp_customize;

		if ( 'customize.php' === $pagenow && $wp_customize instanceof \WP_Customize_Manager && ! is_user_logged_in() ) {
			remove_action( 'setup_theme', [ $wp_customize, 'setup_theme' ] );
		}
	}

	/**
	 * Requests to wp-login.php that visitors need and that show no login form.
	 *
	 * wp-login.php reads its action from $_REQUEST, where the POST body wins, and
	 * replaces it when `key` or `checkemail` is in the query. Checking $_GET alone
	 * would let `?action=postpass` plus `action=login` in the body through.
	 *
	 * @since 1.3.0
	 *
	 * @return bool
	 */
	private function is_allowed_login_action(): bool {
		// phpcs:disable WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput -- Compared only; core validates each of these requests.
		$action = $_REQUEST['action'] ?? '';
		$method = $_SERVER['REQUEST_METHOD'] ?? '';

		if ( ! is_string( $action ) || $action !== ( $_GET['action'] ?? '' ) || isset( $_GET['key'] ) || isset( $_GET['checkemail'] ) ) {
			return false;
		}

		switch ( $action ) {
			case 'postpass':
				// Password of a protected post. The form is public, so it must not
				// contain the slug.
				return 'POST' === $method && is_string( $_POST['post_password'] ?? null );

			case 'confirmaction':
				// Link of a privacy request, mailed to people outside the site.
				$id  = $_GET['request_id'] ?? '';
				$key = $_GET['confirm_key'] ?? '';

				return 'GET' === $method && is_string( $id ) && is_string( $key ) && '' !== $key
					&& true === wp_validate_user_request_key( (int) $id, sanitize_text_field( wp_unslash( $key ) ) );

			case 'entered_recovery_mode':
				// Core sends the holder of a valid recovery link here.
				if ( 'GET' === $method && wp_is_recovery_mode() ) {
					wp_safe_redirect( JPKCom_Hide_Login_Slug::login_url( null, null, 'action=entered_recovery_mode' ) );
					exit;
				}
		}
		// phpcs:enable

		return false;
	}

	/**
	 * Keep core from redirecting an anonymous visitor to the login page.
	 *
	 * Several files in wp-admin get past the check by path or call
	 * auth_redirect() under circumstances of their own: customize.php,
	 * async-upload.php, the font-library and connectors pages of WordPress 7.2
	 * through admin-ajax.php. Each handed out the slug in the Location header.
	 * Core passes every such redirect through this filter first.
	 *
	 * @since 1.3.0
	 *
	 * @param mixed $scheme Scheme, passed through.
	 *
	 * @return mixed
	 */
	public function guard_auth_redirect( mixed $scheme = '' ): mixed {
		if ( $this->is_custom_login_request || is_user_logged_in() ) {
			return $scheme;
		}

		/**
		 * Filters whether auth_redirect() is answered like a blocked request for
		 * anonymous visitors. Return false for pages that shall lead visitors to
		 * the login page; this tells them its address.
		 *
		 * A home page that asks for a login is the front door of a members' site,
		 * so this one leads there by default.
		 *
		 * @since 1.3.0
		 *
		 * @param bool $block Default true, except for the plain home page.
		 */
		if ( apply_filters( 'jpkcom_hide_login_block_auth_redirect', ! $this->is_plain_home_request() ) ) {
			$this->deny( true );
		}

		return $scheme;
	}

	/**
	 * Switch off core's /login, /admin and /dashboard shortcuts for visitors.
	 *
	 * They lead to the login page. Logged-in users keep them, and with them
	 * /.well-known/change-password. For visitors the latter is followed only if
	 * the site points it to a public page.
	 *
	 * @since 1.3.0
	 *
	 * @return void
	 */
	public function guard_admin_locations(): void {
		if ( is_user_logged_in() ) {
			return;
		}

		remove_action( 'template_redirect', 'wp_redirect_admin_locations', 1000 );

		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Compared only.
		if ( ! is_404() || '/.well-known/change-password' !== untrailingslashit( (string) ( $_SERVER['REQUEST_URI'] ?? '' ) ) ) {
			return;
		}

		/** This filter is documented in wp-includes/canonical.php */
		$url = apply_filters( 'wp_change_password_url', admin_url( 'profile.php' ) );

		if ( is_string( $url ) && '' !== $url && ! str_contains( $url, '/wp-admin' ) && ! str_contains( $url, 'wp-login.php' ) && ! str_starts_with( $url, JPKCom_Hide_Login_Slug::login_url() ) ) {
			wp_safe_redirect( $url );
			exit;
		}
	}

	/**
	 * Whether the request asks for the masked login page.
	 *
	 * Besides `/slug/` also `/?slug`: it needs no rewrite rules and so still works
	 * when the pretty URL does not.
	 *
	 * @since 1.3.0
	 *
	 * @return bool
	 */
	private function matches_login_url(): bool {
		// A slug stored before 1.3.0 may be percent-encoded, the path is decoded.
		$slug = rawurldecode( JPKCom_Hide_Login_Slug::current() );
		$path = $this->get_relative_path();

		if ( $path === $slug || 'index.php/' . $slug === $path ) {
			return true;
		}

		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Compared only.
		$query = explode( '&', (string) wp_unslash( $_SERVER['QUERY_STRING'] ?? '' ) )[0];

		JPKCom_Hide_Login_Slug::$query_request = in_array( $path, [ '', 'index.php' ], true ) && rawurldecode( rtrim( $query, '=' ) ) === $slug;

		return JPKCom_Hide_Login_Slug::$query_request;
	}

	/**
	 * Whether the request asks for the home page and nothing else.
	 *
	 * With a query or a form it could be a probe for a plugin that asks for a
	 * login under circumstances of its own. Multilingual plugins have home pages
	 * such as /de/ or /?lang=de.
	 *
	 * @since 1.3.0
	 *
	 * @return bool
	 */
	private function is_plain_home_request(): bool {
		// phpcs:ignore WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput -- Compared only.
		$query = [] === $_POST ? (string) ( $_SERVER['QUERY_STRING'] ?? '' ) : null;

		if ( null === $query || is_admin() ) {
			return false;
		}

		if ( '' === $query && in_array( $this->get_relative_path(), [ '', 'index.php' ], true ) ) {
			return true;
		}

		// Polylang filters home_url() only for some callers.
		foreach ( [ home_url( '/' ), function_exists( 'pll_home_url' ) ? pll_home_url() : '' ] as $home ) {
			if ( is_string( $home ) && '' !== $home && $query === (string) wp_parse_url( $home, PHP_URL_QUERY )
				&& $this->get_request_path() === trim( rawurldecode( (string) wp_parse_url( $home, PHP_URL_PATH ) ), '/' ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Whether the masked page is asked for the signup form of a network.
	 *
	 * @since 1.3.0
	 *
	 * @return bool
	 */
	private function is_signup_request(): bool {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Public page routing; wp-signup.php has its own nonce.
		return is_multisite() && isset( $_GET['action'] ) && 'signup' === $_GET['action'];
	}

	/**
	 * Path of the request below the home URL of the site.
	 *
	 * Until 1.2.14 the slug was compared with the whole path, so nobody could log
	 * in where the home URL has a path itself: WordPress in a subdirectory and the
	 * subsites of a subdirectory network.
	 *
	 * @since 1.3.0
	 *
	 * @return string Normalised path without leading/trailing slashes.
	 */
	private function get_relative_path(): string {
		$path = $this->get_request_path();
		$home = trim( rawurldecode( (string) wp_parse_url( (string) get_option( 'home' ), PHP_URL_PATH ) ), '/' );

		if ( '' === $home || $path === $home ) {
			return '' === $home ? $path : '';
		}

		return str_starts_with( $path, $home . '/' ) ? substr( $path, strlen( $home ) + 1 ) : $path;
	}

	/**
	 * Normalised path of the current request, without query string.
	 *
	 * Deliberately avoids `wp_parse_url()`: for an input like `//wp-login.php`
	 * that function reads `wp-login.php` as the *host* and returns an empty
	 * path, which is precisely how the previous block was bypassed. The path is
	 * also percent-decoded and collapsed, so `/wp-%6cogin.php` and
	 * `//wp-login.php` resolve to the same string the web server resolved.
	 *
	 * @since 1.2.5
	 *
	 * @return string Normalised path without leading/trailing slashes.
	 */
	private function get_request_path(): string {
		// Deliberately not sanitize_text_field(): this value is compared against
		// core script names, and stripping characters before that comparison is
		// exactly how the `//wp-login.php` and `/wp-%6cogin.php` bypasses worked.
		// It is normalised below and never echoed.
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$uri = isset( $_SERVER['REQUEST_URI'] ) ? (string) wp_unslash( $_SERVER['REQUEST_URI'] ) : '';

		foreach ( [ '?', '#' ] as $cut ) {
			$pos = strpos( $uri, $cut );

			if ( false !== $pos ) {
				$uri = substr( $uri, 0, $pos );
			}
		}

		$uri = rawurldecode( $uri );
		$uri = (string) preg_replace( '#/+#', '/', $uri );

		return trim( $uri, '/' );
	}

	/**
	 * Path of the script the web server actually resolved and is executing.
	 *
	 * This is the authoritative signal: whatever encoding or slash trickery the
	 * request URI contains, `SCRIPT_NAME` reflects the file PHP is running. For
	 * a pretty permalink it is `index.php`, so ordinary pages never match.
	 *
	 * With nginx it may have path info at the end. `/wp-login.php/admin-ajax.php`
	 * runs wp-login.php and must not pass for admin-ajax.php.
	 *
	 * @since 1.2.5
	 *
	 * @return string Script path without a leading slash.
	 */
	private function get_script_path(): string {
		// See get_request_path(): compared, normalised, never output.
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$script = isset( $_SERVER['SCRIPT_NAME'] ) ? (string) wp_unslash( $_SERVER['SCRIPT_NAME'] ) : '';
		$script = (string) preg_replace( [ '#/+#', '#(\.php)/.*$#is' ], [ '/', '$1' ], $script );

		return ltrim( $script, '/' );
	}

	/**
	 * Whether the request targets a given core script.
	 *
	 * Checks the executing script first, then falls back to an exact path
	 * segment match so setups that route the file through a rewrite are still
	 * caught. A segment comparison avoids matching a page whose slug merely
	 * contains the file name. Both are lower case: on a case-insensitive file
	 * system WP-LOGIN.PHP is the same file.
	 *
	 * Characters after the name do not help: core's canonical redirect removes
	 * spaces and punctuation from the end of `/wp-register.php,` and then answers
	 * with the registration URL, that is with the slug.
	 *
	 * @since 1.2.5
	 *
	 * @param string $file     Script file name, e.g. 'wp-login.php'.
	 * @param string $script   Base name of the executing script.
	 * @param array  $segments Segments of the normalised request path.
	 *
	 * @return bool True if the request targets the script.
	 */
	private function targets_script( string $file, string $script, array $segments ): bool {
		return $file === $script || [] !== preg_grep( '#^' . preg_quote( $file, '#' ) . '(?![a-z0-9_-])#', $segments );
	}

	/**
	 * Serve the WordPress login page via custom slug.
	 *
	 * Runs on `init` 1, or on `wp_loaded` with JPKCOM_HIDE_LOGIN_SERVE_LATE.
	 *
	 * @return never
	 */
	public function serve_login_page(): never {
		// Here and not earlier: the self-test shall notice if somebody else answers.
		JPKCom_Hide_Login_Health::maybe_answer_self_test();

		if ( $this->is_signup_request() ) {
			$this->serve_signup_page();
		}

		// Declare globals that wp-login.php expects.
		global $error, $interim_login, $action, $user_login, $user, $redirect_to;

		// Do NOT modify $_SERVER: the form has to POST to the URL it was requested
		// with. $GLOBALS['pagenow'], set in init_hooks(), is all core needs.
		require_once ABSPATH . 'wp-login.php';
		exit;
	}

	/**
	 * Serve the signup page of a network via custom slug.
	 *
	 * @since 1.3.0
	 *
	 * @return never
	 */
	private function serve_signup_page(): never {
		if ( ! is_main_site() ) {
			wp_redirect( JPKCom_Hide_Login_Slug::login_url( get_main_site_id(), null, 'action=signup' ) ); // phpcs:ignore WordPress.Security.SafeRedirect -- Main site of this network.
			exit;
		}

		// wp-signup.php loads wp-blog-header.php. index.php has already asked for
		// themes, so that would print the theme's 404 page in front of the form.
		add_filter( 'wp_using_themes', '__return_false' );

		// At wp-signup.php core queries nothing; here it would look for a page with
		// the slug and answer with status 404.
		add_filter( 'request', static fn(): array => [], PHP_INT_MAX );

		// The form posts to wp-signup.php, relative to the URL of the page.
		ob_start(
			static fn( string $html ): string => str_replace(
				'action="wp-signup.php"',
				'action="' . esc_url( JPKCom_Hide_Login_Slug::login_url( null, null, 'action=signup' ) ) . '"',
				$html
			)
		);

		// Core checks the nonce of the form only if the URL contains wp-signup.php.
		$check = static function ( $result ) {
			// phpcs:disable WordPress.Security.ValidatedSanitizedInput -- Handed to wp_verify_nonce() as core does.
			$nonce = $_POST['_signup_form'] ?? '';
			$id    = $_POST['signup_form_id'] ?? '';
			// phpcs:enable
			if ( is_array( $result ) && is_wp_error( $result['errors'] ?? null ) && ( ! is_string( $nonce ) || ! is_string( $id ) || ! wp_verify_nonce( $nonce, 'signup_form_' . $id ) ) ) {
				$result['errors']->add( 'invalid_nonce', __( 'Unable to submit this form, please try again.' ) ); // phpcs:ignore WordPress.WP.I18n.MissingArgDomain -- Core string.
				// Core's form shows only errors it knows; this one it knows as well.
				$result['errors']->add( 'generic', __( 'Unable to submit this form, please try again.' ) ); // phpcs:ignore WordPress.WP.I18n.MissingArgDomain -- Core string.
			}
			return $result;
		};
		add_filter( 'wpmu_validate_user_signup', $check );
		add_filter( 'wpmu_validate_blog_signup', $check );

		// Globals that wp-signup.php expects.
		global $wp_query, $active_signup, $blogname, $blog_title, $errors, $domain, $path;

		require_once ABSPATH . 'wp-signup.php';
		exit;
	}

	/**
	 * Answer a blocked request.
	 *
	 * @param bool $now Answer immediately instead of waiting for `wp_loaded`,
	 *                  which the theme's 404 page needs.
	 *
	 * @return void
	 */
	private function deny( bool $now = false ): void {
		nocache_headers();

		$mode = JPKCom_Hide_Login_Settings::get( 'blocked_response' );

		// On a site that asks for a login everywhere, the theme's 404 page and the
		// home page do so as well, and we would be back here without end.
		if ( $this->showing_404 || ( 'home' === $mode && ( $this->is_plain_home_request() || ( $now && did_action( 'wp' ) && is_front_page() ) ) ) ) {
			$mode = 'message';
		}

		if ( 'home' === $mode ) {
			wp_safe_redirect( home_url( '/' ) );
			exit;
		}

		if ( 'theme' === $mode && ( ! $now || did_action( 'wp_loaded' ) ) ) {
			if ( $now ) {
				$this->show_theme_404();
			}
			add_action( 'wp_loaded', [ $this, 'show_theme_404' ], PHP_INT_MAX );
			return;
		}

		// A translation requested before after_setup_theme would log a notice.
		$ready = (bool) did_action( 'after_setup_theme' );

		status_header( 404 );
		wp_die(
			$ready ? esc_html__( 'Page not found.', 'jpkcom-hide-login' ) : 'Page not found.',
			$ready ? esc_html__( '404 Not Found', 'jpkcom-hide-login' ) : '404 Not Found',
			[ 'response' => 404 ]
		);
	}

	/**
	 * Show the 404 page of the theme, as for any other unknown address.
	 *
	 * @since 1.3.0
	 *
	 * @return never
	 */
	public function show_theme_404(): never {
		global $wp, $wp_query, $wp_the_query, $wp_rewrite, $wpdb, $post, $posts, $wp_version, $id, $comment, $user_ID;

		$this->showing_404  = true;
		$GLOBALS['pagenow'] = 'index.php';

		// Below wp-admin the theme would believe to be in the admin area.
		if ( is_admin() ) {
			require_once ABSPATH . 'wp-admin/includes/class-wp-screen.php';
			require_once ABSPATH . 'wp-admin/includes/screen.php';
			$GLOBALS['current_screen'] = WP_Screen::get( 'front' ); // phpcs:ignore WordPress.WP.GlobalVariablesOverride -- 'front' is core's name for "not in the admin area".
		}

		$wp->init();
		$wp_query->init();
		$wp_query->posts = [];
		$wp_query->set_404();
		$wp->register_globals();
		status_header( 404 );
		header( 'Content-Type: ' . get_option( 'html_type' ) . '; charset=' . get_option( 'blog_charset' ) );

		// Both might redirect, and one of them to the login page.
		remove_action( 'template_redirect', 'redirect_canonical' );
		remove_action( 'template_redirect', 'wp_redirect_admin_locations', 1000 );

		add_filter( 'wp_using_themes', '__return_true' );
		require ABSPATH . WPINC . '/template-loader.php';
		exit;
	}

	/**
	 * Replace wp-login.php or wp-signup.php in a URL by the masked URL.
	 *
	 * The query is carried over as it is. Taking it apart and building it anew,
	 * as before 1.3.0, decoded it once too often: `John%20Doe` in a reset link
	 * became `John Doe`, and mail programs cut the link at the space.
	 *
	 * @param string      $url     URL or path.
	 * @param int|null    $blog_id Site the URL is for, default the current one.
	 * @param string|null $scheme  Scheme as in home_url().
	 *
	 * @return string The URL unchanged if it is none of both.
	 */
	private function mask_url( string $url, ?int $blog_id = null, ?string $scheme = null ): string {
		if ( 1 !== preg_match( '#^[^?]*(?<![^/])(wp-login|wp-signup)\.php(?:\?([^\#]*))?(?:\#.*)?$#s', $url, $m ) ) {
			return $url;
		}

		// Somebody else's wp-login.php is none of our business.
		$host = wp_parse_url( $url, PHP_URL_HOST );

		if ( is_string( $host ) && ! in_array( $host, [ wp_parse_url( home_url(), PHP_URL_HOST ), wp_parse_url( (string) get_option( 'siteurl' ), PHP_URL_HOST ), wp_parse_url( network_home_url(), PHP_URL_HOST ) ], true ) ) {
			return $url;
		}

		$query = $m[2] ?? '';

		if ( 'wp-signup' === $m[1] ) {
			return is_multisite() ? JPKCom_Hide_Login_Slug::login_url( $blog_id, $scheme, rtrim( 'action=signup&' . $query, '&' ) ) : $url;
		}

		// The password form of a protected post is public; is_allowed_login_action()
		// lets it through at wp-login.php.
		if ( str_starts_with( $query, 'action=postpass' ) ) {
			return $url;
		}

		return JPKCom_Hide_Login_Slug::login_url( $blog_id, $scheme, $query );
	}

	/**
	 * Filter site_url for wp-login.php references.
	 *
	 * @param mixed $url     Complete site URL.
	 * @param mixed $path    Path relative to site URL.
	 * @param mixed $scheme  URL scheme.
	 * @param mixed $blog_id Site, or null for the current one.
	 *
	 * @return mixed Modified URL.
	 */
	public function filter_site_url( mixed $url = '', mixed $path = '', mixed $scheme = null, mixed $blog_id = null ): mixed {
		if ( ! is_string( $url ) || ! is_string( $path ) ) {
			return $url;
		}

		$scheme = is_string( $scheme ) ? $scheme : null;
		$masked = $this->mask_url( $path, is_numeric( $blog_id ) ? (int) $blog_id : null, $scheme );

		if ( $masked === $path ) {
			return $url;
		}

		// Signup exists on the main site only.
		return str_contains( $path, 'wp-signup.php' ) ? $this->mask_url( $path, get_main_site_id(), $scheme ) : $masked;
	}

	/**
	 * Filter network_site_url for Multisite.
	 *
	 * Lost password and signup go to the main site, so this needs the slug of the
	 * main site, not of the current one. wp_lostpassword_url() is the exception:
	 * it puts the path of the current site in front.
	 *
	 * @param mixed $url    Complete network site URL.
	 * @param mixed $path   Path relative to network site URL.
	 * @param mixed $scheme URL scheme.
	 *
	 * @return mixed Modified URL.
	 */
	public function filter_network_site_url( mixed $url = '', mixed $path = '', mixed $scheme = null ): mixed {
		if ( ! is_multisite() || ! is_string( $url ) || ! is_string( $path ) ) {
			return $url;
		}

		$prefix  = trim( (string) strstr( $path, 'wp-login.php', true ), '/' );
		$current = trim( (string) get_site()?->path, '/' );
		$masked  = $this->mask_url( $path, '' !== $prefix && $prefix === $current ? null : get_main_site_id(), is_string( $scheme ) ? $scheme : null );

		return $masked === $path ? $url : $masked;
	}

	/**
	 * Filter login, logout and registration URLs that still contain wp-login.php.
	 *
	 * Normally site_url() has replaced it already; this catches URLs that other
	 * code put together itself.
	 *
	 * @param mixed $url      Original URL.
	 * @param mixed $redirect Redirect target, if the hook passes one.
	 *
	 * @return mixed Modified URL.
	 */
	public function filter_login_url( mixed $url = '', mixed $redirect = '' ): mixed {
		if ( ! is_string( $url ) ) {
			return $url;
		}

		$masked = $this->mask_url( $url );

		if ( $masked !== $url && is_string( $redirect ) && '' !== $redirect && ! str_contains( $masked, 'redirect_to=' ) ) {
			$masked = add_query_arg( 'redirect_to', rawurlencode( $redirect ), $masked );
		}

		return $masked;
	}

	/**
	 * Filter lostpassword_url to use custom slug.
	 *
	 * Leaves the URL alone if something else, such as WooCommerce, has a page of
	 * its own for it.
	 *
	 * @param mixed $url      Original lost password URL.
	 * @param mixed $redirect Redirect URL after password reset.
	 *
	 * @return mixed Modified lost password URL.
	 */
	public function filter_lostpassword_url( mixed $url = '', mixed $redirect = '' ): mixed {
		return $this->filter_login_url( $url, $redirect );
	}

	/**
	 * Filter the redirect after logout.
	 *
	 * @param mixed $redirect_to Redirect URL.
	 *
	 * @return mixed Modified redirect URL.
	 */
	public function filter_logout_redirect( mixed $redirect_to = '' ): mixed {
		return is_string( $redirect_to ) ? $this->mask_url( $redirect_to ) : $redirect_to;
	}

	/**
	 * Filter wp_redirect to replace wp-login.php URLs.
	 *
	 * Only where the visitor knows the slug anyway: on the masked login page, or
	 * when logged in. An anonymous probe that provokes a redirect to wp-login.php
	 * must not get the slug in the Location header. This covers locations that
	 * still contain wp-login.php; guard_auth_redirect() covers those that core has
	 * built with the masked URL already.
	 *
	 * @param mixed $location Redirect location URL.
	 *
	 * @return mixed Modified redirect URL.
	 */
	public function filter_wp_redirect( mixed $location = '' ): mixed {
		if ( ! is_string( $location ) || ( ! $this->is_custom_login_request && ! is_user_logged_in() ) ) {
			return $location;
		}

		return $this->mask_url( $location );
	}

	/**
	 * Keep plugins from redirecting a visitor from the REST API to the login page.
	 *
	 * Endpoints for OAuth and MCP do that, and one request to a public address then
	 * tells the slug. Only with JPKCOM_HIDE_LOGIN_BLOCK_REST_REDIRECT, because
	 * connecting an app while logged out, and logins of other providers that come
	 * back through the REST API, rely on that redirect.
	 *
	 * @since 1.5.0
	 *
	 * @param mixed $location Redirect location URL.
	 *
	 * @return mixed
	 */
	public function guard_rest_redirect( mixed $location = '' ): mixed {
		if ( ! is_string( $location ) || ! wp_is_serving_rest_request() || is_user_logged_in() || ! JPKCom_Hide_Login_Slug::is_named_in( $location ) ) {
			return $location;
		}

		// Without a nonce core takes a logged-in browser for a visitor here.
		if ( false !== wp_validate_auth_cookie( '', 'logged_in' ) ) {
			return $location;
		}

		// Not deny(): somebody who is connecting an app has to know what to do.
		nocache_headers();
		wp_die(
			esc_html__( 'Please log in to this website first, then reload this page.', 'jpkcom-hide-login' ),
			esc_html__( 'Login required', 'jpkcom-hide-login' ),
			[ 'response' => 401 ]
		);
	}

	/**
	 * The same for endpoints that return the redirect instead of sending it.
	 *
	 * @since 1.5.0
	 *
	 * @param mixed $response Response, passed through.
	 *
	 * @return mixed
	 */
	public function guard_rest_response( mixed $response = null ): mixed {
		if ( $response instanceof \WP_HTTP_Response && 3 === intdiv( $response->get_status(), 100 ) ) {
			$this->guard_rest_redirect( array_change_key_case( $response->get_headers() )['location'] ?? null );
		}

		return $response;
	}

	/**
	 * Keep `/?slug` when the language form of the login page is submitted.
	 *
	 * It is a GET form without an action, so the browser drops the query. The
	 * filter runs inside the form, in front of its first field.
	 *
	 * @since 1.3.0
	 *
	 * @param mixed $args Arguments of wp_dropdown_languages(), passed through.
	 *
	 * @return mixed
	 */
	public function keep_slug_in_language_form( mixed $args = [] ): mixed {
		if ( $this->is_custom_login_request && rawurldecode( JPKCom_Hide_Login_Slug::current() ) !== $this->get_relative_path() ) {
			printf( '<input type="hidden" name="%s" value="">', esc_attr( rawurldecode( JPKCom_Hide_Login_Slug::current() ) ) );
		}

		return $args;
	}

	/**
	 * Keep the recovery link of the fatal-error mail at wp-login.php.
	 *
	 * Core handles it before any plugin is loaded and only there. At the slug it
	 * showed a normal login form and nothing else happened.
	 *
	 * @since 1.3.0
	 *
	 * @param mixed $url   Original URL.
	 * @param mixed $token Recovery token.
	 * @param mixed $key   Recovery key.
	 *
	 * @return mixed
	 */
	public function filter_recovery_url( mixed $url = '', mixed $token = '', mixed $key = '' ): mixed {
		if ( ! is_string( $token ) || ! is_string( $key ) ) {
			return $url;
		}

		return $this->unmasked_url(
			[
				'action'   => 'enter_recovery_mode',
				'rm_token' => $token,
				'rm_key'   => $key,
			]
		);
	}

	/**
	 * Keep the slug out of mails that confirm a privacy request.
	 *
	 * They go to people outside the site. is_allowed_login_action() lets the link
	 * through as long as its key is valid.
	 *
	 * @since 1.3.0
	 *
	 * @param mixed $content Mail text with placeholders.
	 * @param mixed $data    Data of the request.
	 *
	 * @return mixed
	 */
	public function filter_request_mail( mixed $content = '', mixed $data = [] ): mixed {
		if ( ! is_string( $content ) || ! is_array( $data ) || ! is_string( $data['confirm_url'] ?? null ) ) {
			return $content;
		}

		parse_str( (string) wp_parse_url( $data['confirm_url'], PHP_URL_QUERY ), $args );

		if ( ! isset( $args['request_id'], $args['confirm_key'] ) ) {
			return $content;
		}

		$url = $this->unmasked_url(
			[
				'action'      => 'confirmaction',
				'request_id'  => (string) $args['request_id'],
				'confirm_key' => (string) $args['confirm_key'],
			]
		);

		return str_replace( '###CONFIRM_URL###', sanitize_url( $url ), $content );
	}

	/**
	 * The real URL of wp-login.php; site_url() would return the masked one.
	 *
	 * @param array<string, string> $args Query arguments, not encoded.
	 *
	 * @return string
	 */
	private function unmasked_url( array $args ): string {
		return add_query_arg( rawurlencode_deep( $args ), untrailingslashit( (string) get_option( 'siteurl' ) ) . '/wp-login.php' );
	}

	/**
	 * Filter signup URL for Multisite.
	 *
	 * @param mixed $url Signup URL.
	 *
	 * @return mixed Modified signup URL.
	 */
	public function filter_signup_url( mixed $url = '' ): mixed {
		return is_string( $url ) ? $this->mask_url( $url, get_main_site_id() ) : $url;
	}

	/**
	 * Put the masked login URL of a new site into its welcome mail.
	 *
	 * Core builds that address as text, so no URL filter sees it.
	 *
	 * @since 1.3.0
	 *
	 * @param mixed $mail    Mail text.
	 * @param mixed $blog_id ID of the new site.
	 *
	 * @return mixed
	 */
	public function filter_welcome_email( mixed $mail = '', mixed $blog_id = 0 ): mixed {
		if ( ! is_string( $mail ) || ! is_numeric( $blog_id ) ) {
			return $mail;
		}

		$url = trailingslashit( get_home_url( (int) $blog_id ) ) . 'wp-login.php';

		return str_replace( [ $url, 'BLOG_URLwp-login.php' ], JPKCom_Hide_Login_Slug::login_url( (int) $blog_id ), $mail );
	}

	/**
	 * Keep pages from taking the slug.
	 *
	 * @since 1.3.0
	 *
	 * @param mixed $bad       Whether the slug is refused already.
	 * @param mixed $slug      Slug of the page.
	 * @param mixed $post_type Post type.
	 * @param mixed $parent    ID of the parent page.
	 *
	 * @return mixed
	 */
	public function reserve_hierarchical_slug( mixed $bad = false, mixed $slug = '', mixed $post_type = '', mixed $parent = 0 ): mixed {
		return 0 === (int) $parent ? $this->reserve_flat_slug( $bad, $slug ) : $bad;
	}

	/**
	 * Keep posts and attachments from taking the slug.
	 *
	 * @since 1.3.0
	 *
	 * @param mixed $bad  Whether the slug is refused already.
	 * @param mixed $slug Slug of the post.
	 *
	 * @return mixed
	 */
	public function reserve_flat_slug( mixed $bad = false, mixed $slug = '' ): mixed {
		return JPKCom_Hide_Login_Slug::current() === $slug ? true : $bad;
	}
}
