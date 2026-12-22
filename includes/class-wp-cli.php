<?php
/**
 * WP-CLI Commands for JPKCom Hide Login
 *
 * Provides command-line management for the plugin.
 *
 * @package JPKCom_Hide_Login
 * @since 1.2.0
 */

declare(strict_types=1);

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Manage JPKCom Hide Login plugin settings and security features.
 *
 * ## OVERVIEW
 *
 * Provides command-line management for custom login URLs, IP whitelist,
 * blocked IPs, and brute force protection settings.
 *
 * ## AVAILABLE COMMANDS
 *
 * * status       - Display plugin status and configuration
 * * check        - Test the login URL and look for places that disclose it
 * * get-slug     - Get current login slug
 * * set-slug     - Set login slug
 * * whitelist    - Manage IP whitelist (list, add, remove)
 * * blocked      - Manage blocked IPs (list, remove, clear)
 * * protection   - Configure brute force protection settings
 * * cleanup      - Clean up expired login attempt data
 *
 * ## EXAMPLES
 *
 *     # Display plugin status
 *     wp jpkcom-hide-login status
 *
 *     # Change login URL
 *     wp jpkcom-hide-login set-slug my-secure-login
 *
 *     # Add IP to whitelist
 *     wp jpkcom-hide-login whitelist add 192.168.1.100
 *
 *     # Configure brute force protection
 *     wp jpkcom-hide-login protection max-attempts 10
 *
 * @package JPKCom_Hide_Login
 */
class JPKCom_Hide_Login_WP_CLI {

	/**
	 * IP Manager instance.
	 *
	 * @var JPKCom_Hide_Login_IP_Manager
	 */
	private JPKCom_Hide_Login_IP_Manager $ip_manager;

	/**
	 * Login Protection instance.
	 *
	 * @var JPKCom_Hide_Login_Login_Protection
	 */
	private JPKCom_Hide_Login_Login_Protection $login_protection;

	/**
	 * Health instance.
	 *
	 * @var JPKCom_Hide_Login_Health
	 */
	private JPKCom_Hide_Login_Health $health;

	/**
	 * Constructor.
	 *
	 * @param JPKCom_Hide_Login_IP_Manager       $ip_manager       IP Manager instance.
	 * @param JPKCom_Hide_Login_Login_Protection $login_protection Login Protection instance.
	 * @param JPKCom_Hide_Login_Health           $health           Health instance.
	 */
	public function __construct(
		JPKCom_Hide_Login_IP_Manager $ip_manager,
		JPKCom_Hide_Login_Login_Protection $login_protection,
		JPKCom_Hide_Login_Health $health
	) {
		$this->ip_manager       = $ip_manager;
		$this->login_protection = $login_protection;
		$this->health           = $health;
	}

	/**
	 * Display plugin status and configuration.
	 *
	 * ## OPTIONS
	 *
	 * [--format=<format>]
	 * : Output format.
	 * ---
	 * default: text
	 * options:
	 *   - text
	 *   - json
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp jpkcom-hide-login status
	 *     wp jpkcom-hide-login status --format=json
	 *
	 * @when after_wp_load
	 *
	 * @param array<int, string>    $args       Command arguments.
	 * @param array<string, string> $assoc_args Command options.
	 */
	public function status( array $args = [], array $assoc_args = [] ): void {
		[ $slug, $source ] = JPKCom_Hide_Login_Slug::resolve();

		$data = [
			'slug'            => $slug,
			'slug_source'     => $source,
			'login_url'       => JPKCom_Hide_Login_Slug::login_url(),
			'mask_active'     => ! JPKCom_Hide_Login_Health::is_mask_disabled(),
			'self_test'       => JPKCom_Hide_Login_Health::self_test_result(),
			'settings'        => array_combine( array_keys( JPKCom_Hide_Login_Settings::DEFAULTS ), array_map( [ JPKCom_Hide_Login_Settings::class, 'get' ], array_keys( JPKCom_Hide_Login_Settings::DEFAULTS ) ) ),
			'trusted_proxies' => $this->ip_manager->get_trusted_proxies(),
			'client_header'   => $this->ip_manager->get_client_ip_header(),
			'whitelisted'     => count( $this->ip_manager->get_whitelist() ),
			'blocked'         => count( $this->ip_manager->get_blocked_ips() ),
			'problems'        => $this->health->get_problems(),
		];

		if ( 'json' === ( $assoc_args['format'] ?? '' ) ) {
			\WP_CLI::line( (string) wp_json_encode( $data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) );
			return;
		}

		\WP_CLI::line( '' );
		\WP_CLI::line( \WP_CLI::colorize( '%G=== JPKCom Hide Login Status ===%n' ) );
		\WP_CLI::line( '' );
		\WP_CLI::line( \WP_CLI::colorize( '%YLogin Configuration:%n' ) );
		\WP_CLI::line( '  Current Slug: ' . $slug . ' (' . $source . ')' );
		\WP_CLI::line( '  Login URL: ' . $data['login_url'] );
		\WP_CLI::line( '' );
		\WP_CLI::line( \WP_CLI::colorize( '%YBrute Force Protection:%n' ) );
		\WP_CLI::line( '  Max Attempts: ' . $data['settings']['max_attempts'] );
		\WP_CLI::line( '  Attempt Window: ' . $data['settings']['attempt_window'] . ' seconds' );
		\WP_CLI::line( '  Block Duration: ' . $data['settings']['block_duration'] . ' seconds (' . (int) ceil( $data['settings']['block_duration'] / 60 ) . ' minutes)' );
		\WP_CLI::line( '' );
		\WP_CLI::line( \WP_CLI::colorize( '%YIP Management:%n' ) );
		\WP_CLI::line( '  Whitelisted IPs: ' . $data['whitelisted'] );
		\WP_CLI::line( '  Blocked IPs: ' . $data['blocked'] );
		\WP_CLI::line( '  Trusted Proxies: ' . ( [] === $data['trusted_proxies'] ? 'none' : implode( ', ', $data['trusted_proxies'] ) . ' (' . $data['client_header'] . ')' ) );
		\WP_CLI::line( '' );

		foreach ( $data['problems'] as $problem ) {
			\WP_CLI::warning( $problem['text'] );
		}
	}

	/**
	 * Test the login URL and look for places that disclose it.
	 *
	 * Requests the login URL and a number of addresses that anybody can try, from
	 * the server itself, and searches the answers for the slug. Ends with exit
	 * status 1 if the slug was found.
	 *
	 * ## EXAMPLES
	 *
	 *     wp jpkcom-hide-login check
	 *
	 * @when after_wp_load
	 */
	public function check(): void {
		if ( JPKCom_Hide_Login_Health::is_mask_disabled() ) {
			\WP_CLI::error( 'The masking is switched off by JPKCOM_HIDE_LOGIN_DISABLE.' );
			return;
		}

		$result = JPKCom_Hide_Login_Health::run_self_test();
		$url    = JPKCom_Hide_Login_Slug::login_url();

		match ( $result ) {
			'ok'     => \WP_CLI::log( 'Login URL answers: ' . $url ),
			'failed' => \WP_CLI::warning( 'The web server does not pass the short login URL on to WordPress (rewrite rules?). Login links now use: ' . $url ),
			default  => \WP_CLI::warning( 'The server could not request the login URL itself. Please check it in a browser: ' . $url . ( JPKCom_Hide_Login_Health::serves_late() ? "\nWith JPKCOM_HIDE_LOGIN_SERVE_LATE another plugin may answer in place of the login page, for example one for maintenance." : '' ) ),
		};

		$rows  = JPKCom_Hide_Login_Health::check_leaks();
		$leaks = array_filter( $rows, static fn( array $row ): bool => $row['leak'] );

		\WP_CLI\Utils\format_items(
			'table',
			array_map( static fn( array $row ): array => [ 'leak' => $row['leak'] ? 'YES' : 'no' ] + $row, $rows ),
			[ 'url', 'status', 'leak' ]
		);

		if ( [] !== $leaks ) {
			\WP_CLI::error( count( $leaks ) . ' address(es) disclose the login URL. The usual reasons are a login link in the theme or a widget, the cart and checkout blocks of WooCommerce, and plugins that ask for a login at the REST API, for example for OAuth or MCP. The README says what can be done.' );
			return;
		}

		if ( [] === array_filter( $rows, static fn( array $row ): bool => is_int( $row['status'] ) ) ) {
			\WP_CLI::error( 'The server could not request any address of the site.' );
			return;
		}

		\WP_CLI::success( 'None of the addresses discloses the login URL.' );
	}

	/**
	 * Get the current login slug.
	 *
	 * ## OPTIONS
	 *
	 * [--porcelain]
	 * : Print only the slug.
	 *
	 * [--network]
	 * : Get the network-wide slug.
	 *
	 * ## EXAMPLES
	 *
	 *     wp jpkcom-hide-login get-slug
	 *
	 * @subcommand get-slug
	 * @when after_wp_load
	 *
	 * @param array<int, string>    $args       Command arguments.
	 * @param array<string, string> $assoc_args Command options.
	 */
	public function get_slug( array $args = [], array $assoc_args = [] ): void {
		[ $slug, $source ] = JPKCom_Hide_Login_Slug::resolve();

		if ( isset( $assoc_args['network'] ) ) {
			$slug   = is_multisite() ? (string) get_site_option( JPKCOM_HIDE_LOGIN_NETWORK_OPTION, '' ) : '';
			$source = 'network';

			if ( '' === $slug ) {
				\WP_CLI::error( 'No network-wide slug is set.' );
				return;
			}
		}

		if ( isset( $assoc_args['porcelain'] ) ) {
			\WP_CLI::line( $slug );
			return;
		}

		\WP_CLI::success( 'Current login slug: ' . $slug . ( 'site' === $source ? '' : ' (' . $source . ')' ) );
	}

	/**
	 * Set the login slug.
	 *
	 * ## OPTIONS
	 *
	 * <slug>
	 * : The new login slug.
	 *
	 * [--network]
	 * : Set the slug for the whole network.
	 *
	 * ## EXAMPLES
	 *
	 *     wp jpkcom-hide-login set-slug my-secure-login
	 *
	 * @subcommand set-slug
	 * @when after_wp_load
	 *
	 * @param array<int, string>    $args       Command arguments.
	 * @param array<string, string> $assoc_args Command options.
	 */
	public function set_slug( array $args, array $assoc_args = [] ): void {
		$network = isset( $assoc_args['network'] );

		if ( $network && ! is_multisite() ) {
			\WP_CLI::error( 'This is not a multisite installation.' );
			return;
		}

		$slug = JPKCom_Hide_Login_Slug::validate( (string) ( $args[0] ?? '' ), $network );

		if ( is_wp_error( $slug ) ) {
			\WP_CLI::error( $slug->get_error_message() );
			return;
		}

		$network ? update_site_option( JPKCOM_HIDE_LOGIN_NETWORK_OPTION, $slug ) : update_option( JPKCOM_HIDE_LOGIN_OPTION, $slug );

		\WP_CLI::success( 'Login slug updated to: ' . $slug );

		[ $current, $source ] = JPKCom_Hide_Login_Slug::resolve();

		if ( $current !== $slug ) {
			\WP_CLI::warning( 'The slug has no effect as long as another one takes priority: ' . $current . ' (' . $source . ')' );
		} elseif ( ! JPKCom_Hide_Login_Health::is_mask_disabled() ) {
			JPKCom_Hide_Login_Health::run_self_test();
		}

		\WP_CLI::line( 'Login URL: ' . JPKCom_Hide_Login_Slug::login_url() );
	}

	/**
	 * Manage IP whitelist.
	 *
	 * ## OPTIONS
	 *
	 * <action>
	 * : Action to perform: list, add, remove
	 *
	 * [<ip>]
	 * : IP address or CIDR range (required for add/remove)
	 *
	 * [--note=<note>]
	 * : Reminder what the entry is for (add).
	 *
	 * [--format=<format>]
	 * : Output format of list.
	 * ---
	 * default: text
	 * options:
	 *   - text
	 *   - json
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp jpkcom-hide-login whitelist list
	 *     wp jpkcom-hide-login whitelist add 192.168.1.100 --note="Office"
	 *     wp jpkcom-hide-login whitelist add 192.168.1.0/24
	 *     wp jpkcom-hide-login whitelist remove 192.168.1.100
	 *
	 * @when after_wp_load
	 *
	 * @param array<int, string>    $args       Command arguments.
	 * @param array<string, string> $assoc_args Command options.
	 */
	public function whitelist( array $args, array $assoc_args = [] ): void {
		$action = $args[0] ?? '';
		$ip     = trim( $args[1] ?? '' );

		if ( in_array( $action, [ 'add', 'remove' ], true ) && '' === $ip ) {
			\WP_CLI::error( 'Please provide an IP address or CIDR range.' );
			return;
		}

		switch ( $action ) {
			case 'list':
				$this->whitelist_list( 'json' === ( $assoc_args['format'] ?? '' ) );
				break;

			case 'add':
				$this->whitelist_add( $ip, (string) ( $assoc_args['note'] ?? '' ) );
				break;

			case 'remove':
				$this->whitelist_remove( $ip );
				break;

			default:
				\WP_CLI::error( 'Invalid action. Use: list, add, remove' );
		}
	}

	/**
	 * List whitelisted IPs.
	 *
	 * @param bool $json Print JSON.
	 *
	 * @return void
	 */
	private function whitelist_list( bool $json ): void {
		$whitelist = $this->ip_manager->get_whitelist();
		$notes     = $this->ip_manager->get_whitelist_notes();

		if ( $json ) {
			\WP_CLI::line( (string) wp_json_encode( array_map( static fn( string $ip ): array => [ 'ip' => $ip, 'note' => $notes[ $ip ] ?? '' ], $whitelist ), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) );
			return;
		}

		if ( empty( $whitelist ) ) {
			\WP_CLI::warning( 'No IPs are currently whitelisted.' );
			return;
		}

		\WP_CLI::line( '' );
		\WP_CLI::line( \WP_CLI::colorize( '%G=== Whitelisted IPs ===%n' ) );
		\WP_CLI::line( '' );

		foreach ( $whitelist as $ip ) {
			\WP_CLI::line( '  • ' . $ip . ( isset( $notes[ $ip ] ) ? ' - ' . $notes[ $ip ] : '' ) );
		}

		\WP_CLI::line( '' );
		\WP_CLI::success( 'Total: ' . count( $whitelist ) . ' IP(s)' );
	}

	/**
	 * Add IP to whitelist.
	 *
	 * @param string $ip   IP address or CIDR range.
	 * @param string $note Note.
	 *
	 * @return void
	 */
	private function whitelist_add( string $ip, string $note ): void {
		if ( $this->ip_manager->covers_everything( $ip ) ) {
			\WP_CLI::error( 'This range covers every address and would switch the protection off.' );
			return;
		}

		$known = null !== $this->ip_manager->find_whitelist_entry( $ip );

		if ( ! $this->ip_manager->add_to_whitelist( $ip, $note ) ) {
			\WP_CLI::error( 'Failed to add IP address. Please check the format.' );
			return;
		}

		if ( $this->ip_manager->is_broad_range( $ip ) ) {
			\WP_CLI::warning( 'This is a very large range. Is that intended?' );
		}

		\WP_CLI::success( ( $known ? 'IP address is already whitelisted: ' : 'IP address added to whitelist: ' ) . $ip );
	}

	/**
	 * Remove IP from whitelist.
	 *
	 * @param string $ip IP address.
	 *
	 * @return void
	 */
	private function whitelist_remove( string $ip ): void {
		if ( null === $this->ip_manager->find_whitelist_entry( $ip ) ) {
			\WP_CLI::error( 'IP address is not on the whitelist: ' . $ip );
			return;
		}

		if ( $this->ip_manager->remove_from_whitelist( $ip ) ) {
			\WP_CLI::success( 'IP address removed from whitelist: ' . $ip );
		} else {
			\WP_CLI::error( 'Failed to remove IP address.' );
		}
	}

	/**
	 * Manage blocked IPs.
	 *
	 * ## OPTIONS
	 *
	 * <action>
	 * : Action to perform: list, remove, clear
	 *
	 * [<ip>]
	 * : IP address, or IPv6 range as listed (required for remove)
	 *
	 * [--format=<format>]
	 * : Output format of list.
	 * ---
	 * default: text
	 * options:
	 *   - text
	 *   - json
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp jpkcom-hide-login blocked list
	 *     wp jpkcom-hide-login blocked remove 203.0.113.7
	 *     wp jpkcom-hide-login blocked clear
	 *
	 * @when after_wp_load
	 *
	 * @param array<int, string>    $args       Command arguments.
	 * @param array<string, string> $assoc_args Command options.
	 */
	public function blocked( array $args, array $assoc_args = [] ): void {
		switch ( $args[0] ?? '' ) {
			case 'list':
				$this->blocked_list( 'json' === ( $assoc_args['format'] ?? '' ) );
				break;

			case 'remove':
				$this->blocked_remove( trim( $args[1] ?? '' ) );
				break;

			case 'clear':
				$this->blocked_clear();
				break;

			default:
				\WP_CLI::error( 'Invalid action. Use: list, remove, clear' );
		}
	}

	/**
	 * List blocked IPs.
	 *
	 * @param bool $json Print JSON.
	 *
	 * @return void
	 */
	private function blocked_list( bool $json ): void {
		$blocked_ips = $this->ip_manager->get_blocked_ips();

		if ( $json ) {
			\WP_CLI::line( (string) wp_json_encode( array_values( $blocked_ips ), JSON_UNESCAPED_SLASHES ) );
			return;
		}

		if ( empty( $blocked_ips ) ) {
			\WP_CLI::warning( 'No IPs are currently blocked.' );
			return;
		}

		$items = [];

		foreach ( $blocked_ips as $data ) {
			$items[] = [
				'IP'         => $data['ip'],
				'Blocked At' => wp_date( 'Y-m-d H:i:s T', (int) $data['blocked_at'] ),
				'Expires At' => wp_date( 'Y-m-d H:i:s T', (int) $data['expiry'] ),
				'Remaining'  => human_time_diff( time(), (int) $data['expiry'] ),
			];
		}

		\WP_CLI\Utils\format_items( 'table', $items, [ 'IP', 'Blocked At', 'Expires At', 'Remaining' ] );
		\WP_CLI::success( 'Total: ' . count( $blocked_ips ) . ' IP(s)' );
	}

	/**
	 * Unblock one IP.
	 *
	 * @param string $ip IP address or IPv6 range.
	 *
	 * @return void
	 */
	private function blocked_remove( string $ip ): void {
		if ( '' === $this->ip_manager->get_client_key( $ip ) ) {
			\WP_CLI::error( 'Please provide an IP address.' );
			return;
		}

		\WP_CLI::success( ( $this->login_protection->unblock( $ip ) ? 'IP address is no longer blocked: ' : 'IP address was not blocked: ' ) . $ip );
	}

	/**
	 * Clear all blocked IPs.
	 *
	 * @return void
	 */
	private function blocked_clear(): void {
		$count = count( $this->ip_manager->get_blocked_ips() );

		if ( ! $this->ip_manager->clear_all_blocks() ) {
			\WP_CLI::error( 'Failed to clear blocked IPs.' );
			return;
		}

		// Logins sent by other websites and application passwords are refused
		// without an entry in the list, so an empty one does not mean "nothing".
		\WP_CLI::success( 0 === $count ? 'No IPs were blocked. Refusals that are not listed (logins sent by other websites, application passwords) are lifted as well.' : 'All blocked IPs have been cleared.' );
	}

	/**
	 * Manage brute force protection settings.
	 *
	 * ## OPTIONS
	 *
	 * <setting>
	 * : One of: max-attempts, attempt-window, block-duration, escalation,
	 * limit-reset-mails, xmlrpc-app-passwords-only, notify, blocked-response,
	 * delete-data
	 *
	 * [<value>]
	 * : New value. Switches take 0 or 1, blocked-response takes message, theme or
	 * home. Without a value the current one is shown.
	 *
	 * ## EXAMPLES
	 *
	 *     wp jpkcom-hide-login protection max-attempts 10
	 *     wp jpkcom-hide-login protection attempt-window 1800
	 *     wp jpkcom-hide-login protection block-duration 1800
	 *     wp jpkcom-hide-login protection blocked-response theme
	 *
	 * @when after_wp_load
	 *
	 * @param array<int, string> $args Command arguments.
	 */
	public function protection( array $args ): void {
		$name = $args[0] ?? '';
		$key  = str_replace( '-', '_', $name );

		if ( ! isset( JPKCom_Hide_Login_Settings::DEFAULTS[ $key ] ) ) {
			\WP_CLI::error( 'Invalid setting. Use: ' . str_replace( '_', '-', implode( ', ', array_keys( JPKCom_Hide_Login_Settings::DEFAULTS ) ) ) );
			return;
		}

		if ( ! isset( $args[1] ) ) {
			\WP_CLI::line( 'Current ' . $name . ': ' . JPKCom_Hide_Login_Settings::get( $key ) );
			return;
		}

		$value = is_int( JPKCom_Hide_Login_Settings::DEFAULTS[ $key ] ) && ctype_digit( $args[1] ) ? (int) $args[1] : $args[1];

		if ( ! JPKCom_Hide_Login_Settings::is_valid( $key, $value ) || ( is_int( JPKCom_Hide_Login_Settings::DEFAULTS[ $key ] ) && ! is_int( $value ) ) ) {
			$range = 'blocked_response' === $key ? implode( ', ', JPKCom_Hide_Login_Settings::RESPONSES ) : implode( ' to ', JPKCom_Hide_Login_Settings::RANGES[ $key ] ?? [ 0, 1 ] );
			\WP_CLI::error( 'Invalid value. Allowed: ' . $range );
			return;
		}

		if ( ! JPKCom_Hide_Login_Settings::write( $key, $value ) ) {
			\WP_CLI::error( 'The setting could not be saved.' );
			return;
		}

		\WP_CLI::success( 'Updated ' . $name . ' to: ' . $value );
	}

	/**
	 * Cleanup expired login attempt transients.
	 *
	 * Manually trigger the cleanup of expired login attempt data from the database.
	 *
	 * ## EXAMPLES
	 *
	 *     wp jpkcom-hide-login cleanup
	 *
	 * @when after_wp_load
	 */
	public function cleanup(): void {
		$count = $this->login_protection->cleanup_expired_attempts();

		\WP_CLI::success( $count > 0 ? sprintf( 'Cleaned up %d expired login attempt transient(s).', $count ) : 'No expired login attempt transients found.' );
	}
}
