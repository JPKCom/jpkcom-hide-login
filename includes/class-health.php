<?php
/**
 * Health Class
 *
 * Finds out whether the masking and the protection really work on this server:
 * a self-test of the login URL, a list of configuration problems, a search for
 * places that disclose the slug, and the Site Health integration.
 *
 * @package JPKCom_Hide_Login
 * @since 1.3.0
 */

declare(strict_types=1);

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class JPKCom_Hide_Login_Health
 */
class JPKCom_Hide_Login_Health {

	/**
	 * Request header of the self-test.
	 *
	 * @var string
	 */
	private const HEADER = 'X-JPKCom-Hide-Login-Check';

	/**
	 * Option that holds the result of the last self-test of the site.
	 *
	 * @var string
	 */
	private const OPTION = 'jpkcom_hide_login_selftest';

	/**
	 * IP Manager instance.
	 *
	 * @var JPKCom_Hide_Login_IP_Manager
	 */
	private JPKCom_Hide_Login_IP_Manager $ip_manager;

	/**
	 * Constructor.
	 *
	 * @param JPKCom_Hide_Login_IP_Manager $ip_manager IP Manager instance.
	 */
	public function __construct( JPKCom_Hide_Login_IP_Manager $ip_manager ) {
		$this->ip_manager = $ip_manager;
	}

	/**
	 * Initialize hooks.
	 *
	 * @return void
	 */
	public function init_hooks(): void {
		// Not tested right away: the permalink screen writes the rewrite rules
		// only after it has saved the option. The next admin page does it.
		add_action( 'update_option_permalink_structure', [ self::class, 'forget_self_test' ] );
		add_action( 'admin_init', [ $this, 'maybe_run_self_test' ] );
		add_filter( 'site_status_tests', [ $this, 'add_site_health_tests' ] );
	}

	/**
	 * Whether the masking is switched off in wp-config.php.
	 *
	 * @return bool
	 */
	public static function is_mask_disabled(): bool {
		return defined( 'JPKCOM_HIDE_LOGIN_DISABLE' ) && (bool) constant( 'JPKCOM_HIDE_LOGIN_DISABLE' );
	}

	/**
	 * Secret of the self-test; nobody outside can request or fake an answer.
	 *
	 * @param string $kind 'ask', 'login' or 'anonymous'.
	 *
	 * @return string
	 */
	private static function token( string $kind ): string {
		return hash_hmac( 'sha256', 'hide-login-check|' . $kind . '|' . JPKCom_Hide_Login_Slug::current(), wp_salt( 'nonce' ) );
	}

	/**
	 * Whether the request carries one of our secrets.
	 *
	 * @param string $kind See token().
	 *
	 * @return bool
	 */
	private static function has_token( string $kind ): bool {
		$key = 'HTTP_' . strtoupper( str_replace( '-', '_', self::HEADER ) );

		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Compared only.
		return isset( $_SERVER[ $key ] ) && hash_equals( self::token( $kind ), (string) $_SERVER[ $key ] );
	}

	/**
	 * Whether the request comes from check_leaks().
	 *
	 * It must see what strangers see, although the address of the server itself is
	 * whitelisted. So this only ever takes an exemption away.
	 *
	 * @return bool
	 */
	public static function is_leak_check(): bool {
		return self::has_token( 'anonymous' );
	}

	/**
	 * Answer a request of the self-test that has reached the masked page.
	 *
	 * @return void
	 */
	public static function maybe_answer_self_test(): void {
		if ( ! self::has_token( 'ask' ) ) {
			return;
		}

		nocache_headers();
		echo esc_html( self::token( 'login' ) );
		exit;
	}

	/**
	 * Forget the result, so that the next admin page tests again.
	 *
	 * @return void
	 */
	public static function forget_self_test(): void {
		delete_option( self::OPTION );
	}

	/**
	 * Result of the last self-test for the slug in effect.
	 *
	 * @return string 'ok', 'failed', 'unknown' or '' if there is none.
	 */
	public static function self_test_result(): string {
		$test = get_option( self::OPTION );

		return is_array( $test ) && JPKCom_Hide_Login_Slug::current() === ( $test['slug'] ?? '' ) ? (string) ( $test['result'] ?? '' ) : '';
	}

	/**
	 * Run the self-test if there is no current result.
	 *
	 * @return void
	 */
	public function maybe_run_self_test(): void {
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Compared only.
		if ( self::is_mask_disabled() || wp_doing_ajax() || ( defined( 'WP_CLI' ) && WP_CLI ) || 'GET' !== ( $_SERVER['REQUEST_METHOD'] ?? '' ) || ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$test   = get_option( self::OPTION );
		$age    = time() - (int) ( is_array( $test ) ? ( $test['time'] ?? 0 ) : 0 );
		$late   = is_array( $test ) && ! empty( $test['late'] );
		$result = self::self_test_result();

		if ( '' === $result || self::serves_late() !== $late || ( 'failed' === $result && $age > HOUR_IN_SECONDS ) || ( 'unknown' === $result && $age > DAY_IN_SECONDS ) ) {
			self::run_self_test();
		}
	}

	/**
	 * Whether other plugins run before the login page is served.
	 *
	 * @since 1.5.0
	 *
	 * @return bool
	 */
	public static function serves_late(): bool {
		return JPKCom_Hide_Login_Settings::is_switched_on( 'JPKCOM_HIDE_LOGIN_SERVE_LATE' );
	}

	/**
	 * Request the login URL from the server itself.
	 *
	 * If `/slug/` does not reach WordPress although `/?slug` does, the result is
	 * 'failed' and every login link uses `/?slug` from then on. If the server
	 * cannot reach itself at all, which is common, nothing can be said.
	 *
	 * @return string 'ok', 'failed' or 'unknown'.
	 */
	public static function run_self_test(): string {
		$slug   = JPKCom_Hide_Login_Slug::current();
		$result = 'unknown';

		if ( self::reaches_login_page( JPKCom_Hide_Login_Slug::home_url( '/?' . $slug ) ) ) {
			$plain  = in_array( (string) get_option( 'permalink_structure', '' ), [ '' ], true ) || str_starts_with( (string) get_option( 'permalink_structure' ), '/index.php' );
			$pretty = $plain ? true : self::reaches_login_page( JPKCom_Hide_Login_Slug::home_url( '/' . $slug . '/' ) );
			$result = match ( $pretty ) {
				true  => 'ok',
				false => 'failed',
				null  => 'unknown',
			};
		}

		// A test without an answer says nothing against what an earlier one found.
		// With JPKCOM_HIDE_LOGIN_SERVE_LATE it does: another plugin may have come
		// first, and "ok" would hide that. 'failed' stays, or the login links would
		// go back to the address that does not work.
		$known = self::self_test_result();
		$known = 'ok' === $known && self::serves_late() ? '' : $known;

		update_option(
			self::OPTION,
			[
				'slug'   => $slug,
				'result' => 'unknown' === $result && '' !== $known ? $known : $result,
				'time'   => time(),
				'late'   => self::serves_late(),
			]
		);

		return $result;
	}

	/**
	 * Whether a URL is answered by the masked login page.
	 *
	 * @param string $url URL of this site.
	 *
	 * @return bool|null Null if there was no answer, or only one that says nothing.
	 */
	private static function reaches_login_page( string $url ): ?bool {
		$response = self::request( $url, [ self::HEADER => self::token( 'ask' ) ] );

		if ( is_wp_error( $response ) ) {
			return null;
		}

		if ( hash_equals( self::token( 'login' ), trim( (string) wp_remote_retrieve_body( $response ) ) ) ) {
			return true;
		}

		// Password protection of a staging site, a firewall, an overloaded server.
		$status = (int) wp_remote_retrieve_response_code( $response );

		return in_array( $status, [ 401, 403, 407, 429 ], true ) || $status >= 500 ? null : false;
	}

	/**
	 * Anonymous request to this site.
	 *
	 * @param string                $url     URL.
	 * @param array<string, string> $headers Request headers.
	 * @param string                $method  Request method.
	 *
	 * @return array|\WP_Error
	 */
	private static function request( string $url, array $headers = [], string $method = 'GET' ): array|\WP_Error {
		// phpcs:disable WordPress.Security.ValidatedSanitizedInput -- Passed on to this very site, as core's loopback test does.
		if ( isset( $_SERVER['PHP_AUTH_USER'], $_SERVER['PHP_AUTH_PW'] ) ) {
			$headers['Authorization'] = 'Basic ' . base64_encode( wp_unslash( $_SERVER['PHP_AUTH_USER'] ) . ':' . wp_unslash( $_SERVER['PHP_AUTH_PW'] ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions -- HTTP Basic Auth.
		}
		// phpcs:enable

		return wp_remote_request(
			$url,
			[
				'method'      => $method,
				'timeout'     => 5,
				'redirection' => 0,
				'headers'     => $headers + [ 'Cache-Control' => 'no-cache' ],
				/** This filter is documented in wp-includes/class-wp-http-streams.php */
				'sslverify'   => apply_filters( 'https_local_ssl_verify', false ), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals -- Core filter.
			]
		);
	}

	/**
	 * Request addresses that anybody can try and look for the slug in the answers.
	 *
	 * @return array<int, array{url: string, status: int|string, leak: bool}>
	 */
	public static function check_leaks(): array {
		$urls = [ home_url( '/' ), get_feed_link(), home_url( '/?gf_page=x' ) ];

		foreach ( [
			'wp-login.php',
			'wp-login.php?wc-ajax=1',
			'wp-register.php',
			'wp-register.php,?robots=1',
			'wp-signup.php',
			'wp-admin/',
			'wp-admin/customize.php',
			'wp-admin/async-upload.php?action=upload-attachment',
			'wp-admin/admin-ajax.php?page=font-library&action=x',
			'wp-admin/admin-ajax.php?page=options-connectors&action=x',
		] as $path ) {
			$urls[] = untrailingslashit( (string) get_option( 'siteurl' ) ) . '/' . $path;
		}

		foreach ( [ 'login', 'admin', 'dashboard' ] as $path ) {
			$urls[] = home_url( '/' . $path );
		}

		$args = [
			'post_type'   => 'any',
			'post_status' => 'publish',
			'numberposts' => 1,
		];

		foreach ( [ get_posts( $args ), get_posts( $args + [ 'has_password' => true ] ) ] as $posts ) {
			foreach ( $posts as $post ) {
				$urls[] = (string) get_permalink( $post );
			}
		}

		// The cart and checkout blocks print the login URL into the page. The checkout
		// shows it only if WooCommerce does not send an empty cart back to the cart.
		if ( function_exists( 'wc_get_page_permalink' ) ) {
			array_push( $urls, (string) wc_get_page_permalink( 'cart' ), (string) wc_get_page_permalink( 'checkout' ) );
		}

		$requests = array_map( static fn( string $url ): array => [ 'GET', $url ], array_values( array_unique( $urls ) ) );

		// The MCP server of AI Engine answers every POST of a visitor with a redirect
		// to the login page. Without MCP the address does not exist.
		if ( defined( 'MWAI_VERSION' ) ) {
			$requests[] = [ 'POST', rest_url( 'mcp/v1/oauth/authorize' ) ];
		}

		$slug = preg_quote( JPKCom_Hide_Login_Slug::current(), '#' );
		$rows = [];

		foreach ( $requests as [ $method, $url ] ) {
			$response = self::request( $url, [ self::HEADER => self::token( 'anonymous' ) ], $method );
			$failed   = is_wp_error( $response );
			$text     = $failed ? '' : implode( "\n", (array) wp_remote_retrieve_header( $response, 'location' ) ) . "\n" . wp_remote_retrieve_body( $response );

			// URLs in JSON and in query strings.
			$text = str_ireplace( [ '\\/', '%2F', '%3F', '%26' ], [ '/', '/', '?', '&' ], $text );

			$rows[] = [
				'url'    => ( 'GET' === $method ? '' : $method . ' ' ) . $url,
				'status' => $failed ? $response->get_error_message() : (int) wp_remote_retrieve_response_code( $response ),
				'leak'   => 1 === preg_match( '#/(?:\?' . $slug . '(?![\w-])|' . $slug . '/?["\'?&<%\\\\\s]|' . $slug . '/?$)#m', $text ),
			];
		}

		return $rows;
	}

	/**
	 * Whether there is a visitor whose address get_problems() can judge.
	 *
	 * @since 1.4.0
	 *
	 * @return bool False under WP-CLI and cron.
	 */
	public static function judges_visitor(): bool {
		return ! ( defined( 'WP_CLI' ) && WP_CLI ) && ! wp_doing_cron();
	}

	/**
	 * Why the protection does not work for the current visitor, if so.
	 *
	 * Judges by the effect: whether the address can be told apart from others,
	 * whatever the configuration looks like.
	 *
	 * @return array{id: string, off: bool, text: string}|null
	 */
	public function client_problem(): ?array {
		$ip         = $this->ip_manager->get_current_ip();
		$off        = ! $this->ip_manager->is_attributable( $ip );
		$headers    = $this->ip_manager->get_forwarding_headers();
		$cloudflare = $this->ip_manager->get_stated_addresses( 'CF-Connecting-IP' );
		$chain      = $this->ip_manager->get_stated_addresses( 'X-Forwarded-For' );
		$effect     = $off
			? __( 'Failed logins cannot be assigned to anyone and are not counted: brute force protection is off.', 'jpkcom-hide-login' )
			: __( 'Failed logins from anywhere count against this one address, so a few wrong passwords lock out every visitor at once.', 'jpkcom-hide-login' );

		if ( $this->ip_manager->is_from_trusted_proxy() ) {
			$header = $this->ip_manager->get_client_ip_header();
			$nobody = 'unknown' === $ip || $ip === $this->ip_manager->get_remote_address();

			// A private address is fine in an intranet, but not next to a public one:
			// then it is a second proxy that nobody has declared.
			$public = array_filter( $chain, fn( string $entry ): bool => ! $this->ip_manager->looks_like_proxy_address( $entry ) );
			$second = ( [] !== $cloudflare && $cloudflare[0] !== $ip ) || ( [] !== $public && $this->ip_manager->looks_like_proxy_address( $ip ) );

			if ( ! $nobody && ! $second ) {
				return null;
			}

			if ( 'unknown' === $ip && [] !== $headers ) {
				$text = sprintf(
					/* translators: 1: Expected header, 2: Headers found, 3: Constant name */
					__( 'Your trusted proxy does not send the header %1$s, but %2$s. If it always overwrites that header, name it in wp-config.php with the constant %3$s.', 'jpkcom-hide-login' ),
					$header,
					implode( ', ', $headers ),
					'JPKCOM_HIDE_LOGIN_CLIENT_IP_HEADER'
				);
			} elseif ( $nobody ) {
				/* translators: %s: Expected header */
				$text = sprintf( __( 'Your trusted proxy does not pass on the address of the visitor in the header %s, so all visitors share one address.', 'jpkcom-hide-login' ), $header );
			} else {
				/* translators: %s: Constant name */
				$text = sprintf( __( 'There is a second proxy in front of your trusted one, so all visitors share its address. Please add it to the constant %s in wp-config.php.', 'jpkcom-hide-login' ), 'JPKCOM_HIDE_LOGIN_TRUSTED_PROXIES' );
			}

			return [
				'id'   => 'header',
				'off'  => $off,
				'text' => $text . ' ' . $effect,
			];
		}

		// With proxies declared, a request that came past them but carries their
		// headers is suspicious, unless the web server has already put the address
		// of the visitor in place.
		$stated = [] !== $cloudflare || in_array( $ip, [ ...$chain, ...$this->ip_manager->get_stated_addresses( 'X-Real-IP' ) ], true );

		if ( 'unknown' === $ip || $this->ip_manager->looks_like_proxy_address( $ip ) || $this->ip_manager->hides_other_visitor( $ip )
			|| ( [] !== $headers && ( $off || ( ! $stated && [] !== $this->ip_manager->get_trusted_proxies() ) ) ) ) {
			return [
				'id'   => 'proxy',
				'off'  => $off,
				'text' => __( 'The site seems to be reached through a reverse proxy, a CDN or a container router that is not declared as trusted, so all visitors share one address.', 'jpkcom-hide-login' ) . ' ' . $effect,
			];
		}

		return null;
	}

	/**
	 * Hint at a proxy that gives itself away only by X-Forwarded-For.
	 *
	 * Anybody can send that header, and the proxy of a company or a mobile
	 * network does. So this is a question to the owner, not a warning.
	 *
	 * @since 1.3.1
	 *
	 * @return string Empty if there is nothing to ask.
	 */
	public function forwarding_hint(): string {
		$ip     = $this->ip_manager->get_current_ip();
		$chain  = $this->ip_manager->get_stated_addresses( 'X-Forwarded-For' );
		$others = array_filter( $chain, fn( string $entry ): bool => ! $this->ip_manager->looks_like_proxy_address( $entry ) );
		$stated = [ ...$chain, ...$this->ip_manager->get_stated_addresses( 'X-Real-IP' ), ...$this->ip_manager->get_stated_addresses( 'CF-Connecting-IP' ) ];

		if ( [] === $others || in_array( $ip, $stated, true ) || $this->ip_manager->is_from_trusted_proxy() || null !== $this->client_problem() ) {
			return '';
		}

		return sprintf(
			/* translators: 1: IP address, 2: Constant name */
			__( 'Your request names another address than %1$s in the header X-Forwarded-For. If %1$s is not your own address but that of a proxy or CDN in front of this site, all visitors share it: please declare it with the constant %2$s in wp-config.php. If it is your own, everything is fine.', 'jpkcom-hide-login' ),
			$ip,
			'JPKCOM_HIDE_LOGIN_TRUSTED_PROXIES'
		);
	}

	/**
	 * Everything about the configuration the owner should know.
	 *
	 * @return array<int, array{id: string, level: string, text: string}> Level: 'error', 'warning' or 'info'.
	 */
	public function get_problems(): array {
		$found = [];
		$add   = static function ( string $id, string $level, string $text ) use ( &$found ): void {
			$found[] = compact( 'id', 'level', 'text' );
		};

		[ $slug, $source ] = JPKCom_Hide_Login_Slug::resolve();

		if ( self::is_mask_disabled() ) {
			$add( 'disabled', 'warning', __( 'The masking is switched off by JPKCOM_HIDE_LOGIN_DISABLE in wp-config.php: wp-login.php is open to everybody.', 'jpkcom-hide-login' ) );
		} else {
			match ( self::self_test_result() ) {
				'failed'  => $add( 'selftest', 'warning', __( 'The web server does not pass the short login URL on to WordPress, probably because the rewrite rules are missing. All login links use the form with a question mark instead. Saving the permalink settings usually repairs the rules.', 'jpkcom-hide-login' ) ),
				'unknown' => self::serves_late()
					? $add( 'selftest', 'warning', __( 'The server did not get the login page when it requested the login URL. Because of JPKCOM_HIDE_LOGIN_SERVE_LATE another plugin may be answering in its place, for example one for maintenance. Please open the login URL in a private window before you log out. If it does not work, remove the constant from wp-config.php.', 'jpkcom-hide-login' ) )
					: $add( 'selftest', 'info', __( 'The server could not check the login URL itself. Please open it in a private window before you log out.', 'jpkcom-hide-login' ) ),
				default   => null,
			};

			if ( JPKCOM_HIDE_LOGIN_DEFAULT_SLUG === $slug && 'jpkcom-login' === $slug ) {
				$add( 'default_slug', 'warning', __( 'You are using the default login slug, which is public knowledge. Please choose one of your own.', 'jpkcom-hide-login' ) );
			}

			if ( null !== JPKCom_Hide_Login_Slug::colliding_post( $slug ) ) {
				$add( 'collision', 'warning', __( 'A page or post has the same URL as the login page and cannot be opened. Please change one of them.', 'jpkcom-hide-login' ) );
			}

			if ( get_option( 'comment_registration' ) ) {
				$add( 'comments', 'info', __( 'Only logged-in users may comment on this site. WordPress therefore links to the login page below every post, which tells every visitor its address.', 'jpkcom-hide-login' ) );
			}
		}

		foreach ( $this->ip_manager->get_whitelist() as $entry ) {
			if ( $this->ip_manager->covers_everything( $entry ) ) {
				/* translators: %s: Whitelist entry */
				$add( 'whitelist_all', 'error', sprintf( __( 'The whitelist entry %s covers all IPv4 or all IPv6 addresses: from visitors with such an address the plugin protects nothing.', 'jpkcom-hide-login' ), $entry ) );
			} elseif ( $this->ip_manager->is_broad_range( $entry ) ) {
				/* translators: %s: Whitelist entry */
				$add( 'whitelist_broad', 'warning', sprintf( __( 'The whitelist entry %s covers a very large range. Is that intended?', 'jpkcom-hide-login' ), $entry ) );
			}
		}

		if ( self::judges_visitor() ) {
			$client = $this->client_problem();

			if ( null !== $client ) {
				$add( $client['id'], $client['off'] ? 'error' : 'warning', $client['text'] );
			}

			$hint = $this->forwarding_hint();

			if ( '' !== $hint ) {
				$add( 'forwarded', 'info', $hint );
			}
		}

		return $found;
	}

	/**
	 * Register the Site Health tests.
	 *
	 * @param mixed $tests Tests by type.
	 *
	 * @return mixed
	 */
	public function add_site_health_tests( mixed $tests ): mixed {
		if ( is_array( $tests ) ) {
			$tests['direct']['jpkcom_hide_login'] = [
				'label' => __( 'JPKCom Hide Login', 'jpkcom-hide-login' ),
				'test'  => [ $this, 'site_health_test' ],
			];
		}

		return $tests;
	}

	/**
	 * Site Health test: login URL and configuration.
	 *
	 * @return array
	 */
	public function site_health_test(): array {
		if ( ! self::is_mask_disabled() ) {
			self::run_self_test();
		}

		$problems = $this->get_problems();
		$levels   = array_column( $problems, 'level' );
		$status   = in_array( 'error', $levels, true ) ? 'critical' : ( in_array( 'warning', $levels, true ) ? 'recommended' : 'good' );
		$text     = [] === $problems
			? '<p>' . esc_html__( 'The login URL answers, wp-login.php is hidden, and failed logins can be assigned to their addresses.', 'jpkcom-hide-login' ) . '</p>'
			: '<ul><li>' . implode( '</li><li>', array_map( 'esc_html', array_column( $problems, 'text' ) ) ) . '</li></ul>';

		return [
			'label'       => 'good' === $status ? __( 'The login page is hidden and protected', 'jpkcom-hide-login' ) : __( 'The protection of the login page needs attention', 'jpkcom-hide-login' ),
			'status'      => $status,
			'badge'       => [
				'label' => __( 'Security', 'jpkcom-hide-login' ),
				'color' => 'blue',
			],
			'description' => $text,
			'actions'     => sprintf( '<p><a href="%s">%s</a></p>', esc_url( admin_url( 'options-general.php?page=jpkcom-hide-login' ) ), esc_html__( 'Open the settings of JPKCom Hide Login', 'jpkcom-hide-login' ) ),
			'test'        => 'jpkcom_hide_login',
		];
	}
}
