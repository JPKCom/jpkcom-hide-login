<?php
/**
 * Login Protection Class
 *
 * Handles brute force protection by tracking failed login attempts
 * and temporarily blocking IPs after threshold is reached.
 *
 * @package JPKCom_Hide_Login
 * @since 1.0.0
 */

declare(strict_types=1);

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class JPKCom_Hide_Login_Login_Protection
 *
 * Every hook callback takes `mixed`/optional parameters and normalises inside:
 * `wp_login`, `wp_login_failed` and `authenticate` are public, and third-party
 * code fires them with whatever it has. MainWP Child calls `wp_login` with a
 * single argument; a stricter signature turns that into a fatal error in the
 * middle of someone else's login.
 */
class JPKCom_Hide_Login_Login_Protection {

	/**
	 * Failures of one account, as a multiple of the limit per address, from
	 * which on it counts as under attack from many addresses.
	 *
	 * @var int
	 */
	private const ACCOUNT_FACTOR = 4;

	/**
	 * Failures an address gets for an account that is under attack.
	 *
	 * @var int
	 */
	private const ATTACKED_ACCOUNT_LIMIT = 2;

	/**
	 * Password-reset mails per address within RESET_WINDOW. An account gets
	 * ACCOUNT_FACTOR times as many, so one stranger cannot use up the owner's.
	 *
	 * @var int
	 */
	private const RESET_LIMIT = 5;

	/**
	 * Window for counting password-reset mails, in seconds.
	 *
	 * @var int
	 */
	private const RESET_WINDOW = 900;

	/**
	 * Longest window for an address that may stand for many visitors, unless the
	 * owner has chosen one. It was the default before 1.3.0. With the longer one
	 * the usual background noise of bots would lock out everybody behind it.
	 *
	 * @var int
	 */
	private const SHARED_WINDOW = 60;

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
	 * Initialize hooks for login protection.
	 *
	 * @return void
	 */
	public function init_hooks(): void {
		add_filter( 'authenticate', [ $this, 'skip_password_check' ], 1 );
		add_filter( 'authenticate', [ $this, 'check_login_attempts' ], 30, 2 );
		add_action( 'wp_login_failed', [ $this, 'handle_failed_login' ], 10, 2 );
		add_action( 'wp_login', [ $this, 'clear_login_attempts' ], 10, 2 );
		add_action( 'lostpassword_post', [ $this, 'limit_reset_mails' ], 10, 2 );
		add_action( 'jpkcom_hide_login_cleanup_attempts', [ $this, 'cleanup_expired_attempts' ] );
	}

	/**
	 * Whether the plugin keeps its hands off an address.
	 *
	 * @param string $ip IP address.
	 *
	 * @return bool
	 */
	private function is_exempt( string $ip ): bool {
		return ! $this->ip_manager->is_attributable( $ip ) || $this->ip_manager->is_ip_whitelisted( $ip );
	}

	/**
	 * Keep core from checking a password whose result will not matter.
	 *
	 * Hashing is expensive on purpose, so a blocked address that keeps trying
	 * still cost a quarter of a second of CPU time per request. The block itself
	 * is enforced by check_login_attempts(), after core's checks; moving it here
	 * would widen the window in which parallel guesses slip through.
	 *
	 * Also limits XML-RPC to application passwords if the owner wants that.
	 *
	 * @since 1.3.0
	 *
	 * @param mixed $user User object, error or null; passed through.
	 *
	 * @return mixed
	 */
	public function skip_password_check( mixed $user = null ): mixed {
		$ip      = $this->ip_manager->get_current_ip();
		$blocked = ! $this->is_exempt( $ip ) && $this->ip_manager->is_ip_blocked( $ip );
		$xmlrpc  = defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST && 1 === JPKCom_Hide_Login_Settings::get( 'xmlrpc_app_passwords_only' );

		if ( $blocked || $xmlrpc ) {
			remove_filter( 'authenticate', 'wp_authenticate_username_password', 20 );
			remove_filter( 'authenticate', 'wp_authenticate_email_password', 20 );
		}

		if ( $blocked ) {
			remove_filter( 'authenticate', 'wp_authenticate_application_password', 20 );
		}

		return $user;
	}

	/**
	 * Refuse a blocked address, whatever the credentials.
	 *
	 * @since 1.2.7 Tolerates a non-string user name.
	 *
	 * @param mixed $user     User object, WP_Error or null.
	 * @param mixed $username Username used in login attempt.
	 *
	 * @return mixed The unchanged value or a WP_Error.
	 */
	public function check_login_attempts( mixed $user = null, mixed $username = '' ): mixed {
		$ip = $this->ip_manager->get_current_ip();

		if ( $this->is_exempt( $ip ) ) {
			return $user;
		}

		$block = $this->ip_manager->get_block( $ip );

		if ( null === $block ) {
			return $user;
		}

		jpkcom_hide_login_log( sprintf( 'Refused login attempt from blocked IP %s', $ip ) );

		return new \WP_Error( 'jpkcom_hide_login_blocked', $this->blocked_message( $block['expiry'] ) );
	}

	/**
	 * Handle failed login attempt.
	 *
	 * @since 1.2.7 Tolerates foreign argument shapes.
	 *
	 * @param mixed $username Username used in login attempt.
	 * @param mixed $error    WP_Error object with error details, if provided.
	 *
	 * @return void
	 */
	public function handle_failed_login( mixed $username = '', mixed $error = null ): void {
		$username = is_string( $username ) ? $username : '';
		$ip       = $this->ip_manager->get_current_ip();

		// An attempt that was refused *because* the address is blocked fires this
		// hook too. Counting it would renew the block for as long as somebody
		// keeps trying, and "try again in N minutes" would never come true.
		if ( $this->is_exempt( $ip ) || $this->ip_manager->is_ip_blocked( $ip ) ) {
			return;
		}

		$limit   = $this->count_for_account( $username );
		$counter = $this->get_counter( $ip );
		$account = $this->account_hash( $username );
		$shared  = $this->ip_manager->is_shared_address( $ip );

		if ( $shared ) {
			$limit = $this->get_max_attempts();
		}

		if ( 0 === $counter['end'] ) {
			$window         = $this->get_attempt_window();
			$counter['end'] = time() + ( $shared && null === JPKCom_Hide_Login_Settings::read( 'attempt_window', null ) ? min( self::SHARED_WINDOW, $window ) : $window );
		}

		$counter['failures'][ $account ] = ( $counter['failures'][ $account ] ?? 0 ) + 1;
		$attempts                        = array_sum( $counter['failures'] );

		/**
		 * Fires after a failed login was counted.
		 *
		 * @since 1.3.0
		 *
		 * @param string $ip       Address of the visitor.
		 * @param string $username User name as entered.
		 * @param int    $attempts Failures of this address within the window.
		 * @param int    $limit    Failures that lead to a block.
		 */
		do_action( 'jpkcom_hide_login_failed_login', $ip, $username, $attempts, $limit );

		if ( $attempts < $limit ) {
			$this->save_counter( $ip, $counter );

			if ( is_wp_error( $error ) ) {
				$remaining = $limit - $attempts;
				$error->add(
					'jpkcom_hide_login_attempts',
					sprintf(
						/* translators: %d: Number of login attempts remaining */
						_n( '%d login attempt remaining.', '%d login attempts remaining.', $remaining, 'jpkcom-hide-login' ),
						$remaining
					)
				);
			}

			return;
		}

		$level    = $this->next_level( $ip );
		$duration = $this->duration_for_level( $level );

		if ( ! $this->ip_manager->block_ip( $ip, $duration, $level ) ) {
			return;
		}

		// Otherwise the first typo after the block would renew it at once.
		JPKCom_Hide_Login_Settings::delete_temp( $this->counter_name( $ip ) );

		if ( is_wp_error( $error ) ) {
			$error->add( 'jpkcom_hide_login_blocked', $this->blocked_message( time() + $duration ) );
		}

		$this->report_block( $ip, $duration, $level, $username );
	}

	/**
	 * Forget the failures of an account after it logged in successfully.
	 *
	 * Only those of this account: clearing the whole counter let anyone with an
	 * account of their own guess other passwords without ever being blocked.
	 *
	 * @since 1.2.7 Tolerates foreign argument shapes.
	 * @since 1.3.0 Keeps the failures of other accounts.
	 *
	 * @param mixed $username Username used in login.
	 * @param mixed $user     User object, if provided.
	 *
	 * @return void
	 */
	public function clear_login_attempts( mixed $username = '', mixed $user = null ): void {
		$ip      = $this->ip_manager->get_current_ip();
		$counter = $this->get_counter( $ip );

		if ( [] === $counter['failures'] ) {
			return;
		}

		$names = [ is_string( $username ) ? $username : '' ];

		// People log in with either name or address, so both may have failed.
		if ( $user instanceof \WP_User ) {
			$names[] = $user->user_login;
			$names[] = $user->user_email;

			// With open registration somebody may have taken the e-mail address of
			// the administrator as user name. Failures under a name that also
			// belongs to another account are not theirs to clear.
			$names = array_filter(
				$names,
				static function ( string $name ) use ( $user ): bool {
					foreach ( [ 'login', 'email' ] as $field ) {
						$owner = '' !== $name ? get_user_by( $field, $name ) : false;

						if ( $owner instanceof \WP_User && $owner->ID !== $user->ID ) {
							return false;
						}
					}
					return true;
				}
			);
		}

		$counter['failures'] = array_diff_key( $counter['failures'], array_flip( array_map( [ $this, 'account_hash' ], $names ) ) );

		$this->save_counter( $ip, $counter );
	}

	/**
	 * Limit password-reset mails per address and per account.
	 *
	 * The address comes first, and a refused one no longer counts for the
	 * account: otherwise a single stranger could keep the owner from resetting
	 * the password. A blocked address may still ask for a mail, since that is
	 * what people do who have forgotten theirs.
	 *
	 * @since 1.3.0
	 *
	 * @param mixed $errors    WP_Error object the caller checks afterwards.
	 * @param mixed $user_data User object, or false if there is no such account.
	 *
	 * @return void
	 */
	public function limit_reset_mails( mixed $errors = null, mixed $user_data = null ): void {
		$ip = $this->ip_manager->get_current_ip();

		// Core runs the same function for "Send password reset" in the user list.
		if ( ! is_wp_error( $errors ) || 1 !== JPKCom_Hide_Login_Settings::get( 'limit_reset_mails' ) || current_user_can( 'edit_users' ) || $this->is_exempt( $ip ) ) {
			return;
		}

		// Front-end forms hand the name over in a field of their own, so the account
		// that was found counts. Its ID also covers all spellings of the name.
		if ( $user_data instanceof \WP_User ) {
			$name = 'id|' . $user_data->ID;
		} else {
			// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Only counted; core's form has no nonce.
			$name = isset( $_POST['user_login'] ) && is_string( $_POST['user_login'] ) ? sanitize_text_field( wp_unslash( $_POST['user_login'] ) ) : '';
		}

		$limits = [ $this->ip_manager->hash_ip( $this->ip_manager->get_client_key( $ip ) ) => self::RESET_LIMIT ];

		if ( '' !== $name ) {
			$limits[ $this->account_hash( $name ) ] = self::RESET_LIMIT * self::ACCOUNT_FACTOR;
		}

		foreach ( $limits as $hash => $limit ) {
			$count = (int) JPKCom_Hide_Login_Settings::get_temp( 'resets_' . $hash );

			// Not extended once the limit is reached, so waiting always helps.
			if ( $count >= $limit ) {
				$errors->add( 'jpkcom_hide_login_resets', __( 'Too many password reset requests. Please try again later.', 'jpkcom-hide-login' ) );
				return;
			}

			JPKCom_Hide_Login_Settings::set_temp( 'resets_' . $hash, $count + 1, self::RESET_WINDOW );
		}
	}

	/**
	 * Lift the block of an address and forget its history.
	 *
	 * @since 1.3.0
	 *
	 * @param string $ip IP address, or IPv6 /64 range as listed.
	 *
	 * @return bool True if it was blocked.
	 */
	public function unblock( string $ip ): bool {
		$key = $this->ip_manager->get_client_key( $ip );

		if ( '' === $key ) {
			return false;
		}

		JPKCom_Hide_Login_Settings::delete_temp( $this->counter_name( $key ) );
		JPKCom_Hide_Login_Settings::delete_temp( 'strikes_' . $this->ip_manager->hash_ip( $key ) );

		return $this->ip_manager->unblock_ip( $key );
	}

	/**
	 * Count a failure for the account, across all addresses.
	 *
	 * A botnet tries a few passwords per address, which no limit per address
	 * notices. Locking the account instead would let any stranger lock the
	 * administrator out, so an account under attack only lowers the limit for
	 * the addresses that fail on it.
	 *
	 * @param string $username User name as entered.
	 *
	 * @return int Failures the current address may have before it is blocked.
	 */
	private function count_for_account( string $username ): int {
		$limit = $this->get_max_attempts();

		if ( '' === trim( $username ) ) {
			return $limit;
		}

		$name      = 'account_' . $this->account_hash( $username );
		$counter   = JPKCom_Hide_Login_Settings::get_temp( $name );
		$threshold = $limit * self::ACCOUNT_FACTOR;

		// As for addresses the window is not extended, or the few bots that try
		// "admin" all day long would make the stricter limit permanent.
		if ( ! is_array( $counter ) || (int) ( $counter['end'] ?? 0 ) <= time() ) {
			$counter = [
				'end'   => time() + $this->get_attempt_window(),
				'count' => 0,
			];
		}

		$count            = (int) ( $counter['count'] ?? 0 ) + 1;
		$counter['count'] = $count;

		JPKCom_Hide_Login_Settings::set_temp( $name, $counter, max( 1, (int) $counter['end'] - time() ) );

		if ( $count < $threshold ) {
			return $limit;
		}

		if ( $count === $threshold ) {
			/**
			 * Fires when an account starts to be attacked from many addresses.
			 *
			 * @since 1.3.0
			 *
			 * @param string $username User name as entered; need not exist.
			 * @param int    $count    Failures within the attempt window.
			 */
			do_action( 'jpkcom_hide_login_account_under_attack', $username, $count );

			$this->notify(
				sprintf(
					/* translators: 1: Number of failed logins, 2: User name */
					__( '%1$d failed logins for the account "%2$s" within a short time. Addresses that fail on this account are now blocked earlier.', 'jpkcom-hide-login' ),
					$count,
					$username
				)
			);
		}

		return min( $limit, self::ATTACKED_ACCOUNT_LIMIT );
	}

	/**
	 * How many blocks an address had within a day, the coming one included.
	 *
	 * @param string $ip IP address.
	 *
	 * @return int
	 */
	private function next_level( string $ip ): int {
		// An undeclared proxy may stand for many visitors; blocking them all for a
		// day would do more harm than good. An attacker can pretend to be one and
		// then gets the configured duration every time, as before 1.3.0.
		if ( 1 !== JPKCom_Hide_Login_Settings::get( 'escalation' ) || $this->ip_manager->is_shared_address( $ip ) || $this->ip_manager->hides_other_visitor( $ip ) ) {
			return 1;
		}

		$name  = 'strikes_' . $this->ip_manager->hash_ip( $this->ip_manager->get_client_key( $ip ) );
		$last  = JPKCom_Hide_Login_Settings::get_temp( $name );
		$level = is_array( $last ) ? (int) ( $last['level'] ?? 0 ) : 0;

		// Nobody earns a second block while the first one lasts: this is another
		// request of the same burst.
		if ( $level > 0 && time() < (int) ( $last['at'] ?? 0 ) + $this->duration_for_level( $level ) ) {
			return $level;
		}

		++$level;

		// Has to outlive the block, or a block of a day would reset the count.
		JPKCom_Hide_Login_Settings::set_temp(
			$name,
			[
				'level' => $level,
				'at'    => time(),
			],
			DAY_IN_SECONDS + $this->duration_for_level( $level )
		);

		return $level;
	}

	/**
	 * Block duration: as configured, then an hour, then a day.
	 *
	 * @param int $level Number of the block within a day.
	 *
	 * @return int Seconds.
	 */
	private function duration_for_level( int $level ): int {
		return max( $this->get_block_duration(), match ( true ) {
			$level >= 3  => DAY_IN_SECONDS,
			2 === $level => HOUR_IN_SECONDS,
			default      => 0,
		} );
	}

	/**
	 * Tell other software, and the owner if wanted, about a block.
	 *
	 * @param string $ip       Blocked address.
	 * @param int    $duration Duration in seconds.
	 * @param int    $level    Number of the block within a day.
	 * @param string $username User name of the last attempt.
	 *
	 * @return void
	 */
	private function report_block( string $ip, int $duration, int $level, string $username ): void {
		/**
		 * Fires after an address was blocked.
		 *
		 * @since 1.3.0
		 *
		 * @param string $ip       Blocked address.
		 * @param int    $duration Duration in seconds.
		 * @param int    $level    Number of the block within a day.
		 * @param string $username User name of the last attempt.
		 */
		do_action( 'jpkcom_hide_login_ip_blocked', $ip, $duration, $level, $username );

		if ( defined( 'JPKCOM_HIDE_LOGIN_LOG_BLOCKS' ) && JPKCOM_HIDE_LOGIN_LOG_BLOCKS ) {
			// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Opt-in line for fail2ban, see README.
			error_log( sprintf( '[JPKCom Hide Login] blocked ip=%s duration=%d level=%d', $ip, $duration, $level ) );
		}

		if ( $level >= 3 ) {
			$this->notify(
				sprintf(
					/* translators: 1: IP address, 2: Number of blocks */
					__( 'The address %1$s has been blocked %2$d times within a day.', 'jpkcom-hide-login' ),
					$ip,
					$level
				)
			);
		}
	}

	/**
	 * Mail the administrator, at most once an hour and only if enabled.
	 *
	 * @param string $message What happened. Must not contain the login URL.
	 *
	 * @return void
	 */
	private function notify( string $message ): void {
		if ( 1 !== JPKCom_Hide_Login_Settings::get( 'notify' ) || false !== JPKCom_Hide_Login_Settings::get_temp( 'notified' ) ) {
			return;
		}

		JPKCom_Hide_Login_Settings::set_temp( 'notified', 1, HOUR_IN_SECONDS );

		$to = is_multisite() ? get_site_option( 'admin_email' ) : get_option( 'admin_email' );

		wp_mail(
			$to,
			sprintf(
				/* translators: %s: Site name */
				__( '[%s] Login protection', 'jpkcom-hide-login' ),
				wp_specialchars_decode( (string) get_option( 'blogname' ), ENT_QUOTES )
			),
			$message . "\n\n" . __( 'You receive at most one such message per hour. You can switch them off in the settings of JPKCom Hide Login.', 'jpkcom-hide-login' ) . "\n"
		);
	}

	/**
	 * Text for a blocked address.
	 *
	 * @param int $expiry Timestamp at which the block ends.
	 *
	 * @return string
	 */
	private function blocked_message( int $expiry ): string {
		$minutes = max( 1, (int) ceil( ( $expiry - time() ) / MINUTE_IN_SECONDS ) );

		return sprintf(
			/* translators: %d: Number of minutes until unblock */
			_n( 'Too many failed login attempts. Please try again in %d minute.', 'Too many failed login attempts. Please try again in %d minutes.', $minutes, 'jpkcom-hide-login' ),
			$minutes
		);
	}

	/**
	 * Failures of an address, by account, and when they are forgotten.
	 *
	 * The window starts with the first failure and is not extended. Otherwise the
	 * typing errors of an office behind one address would add up over hours.
	 *
	 * @param string $ip IP address.
	 *
	 * @return array{end: int, failures: array<string, int>} `end` is 0 if there are none.
	 */
	private function get_counter( string $ip ): array {
		$counter = JPKCom_Hide_Login_Settings::get_temp( $this->counter_name( $ip ) );

		// Versions before 1.3.0 stored a number under the same name.
		if ( ! is_array( $counter ) || ! is_array( $counter['failures'] ?? null ) || (int) ( $counter['end'] ?? 0 ) <= time() ) {
			return [
				'end'      => 0,
				'failures' => [],
			];
		}

		return [
			'end'      => (int) $counter['end'],
			'failures' => array_map( 'intval', $counter['failures'] ),
		];
	}

	/**
	 * Store the failures of an address until their window ends.
	 *
	 * @param string $ip      IP address.
	 * @param array  $counter As returned by get_counter().
	 *
	 * @return void
	 */
	private function save_counter( string $ip, array $counter ): void {
		if ( [] === $counter['failures'] ) {
			JPKCom_Hide_Login_Settings::delete_temp( $this->counter_name( $ip ) );
			return;
		}

		JPKCom_Hide_Login_Settings::set_temp( $this->counter_name( $ip ), $counter, max( 1, $counter['end'] - time() ) );
	}

	/**
	 * Transient name of the counter of an address.
	 *
	 * The counter stores neither address nor user name; both appear only as
	 * salted hashes.
	 *
	 * @param string $ip IP address or client key.
	 *
	 * @return string
	 */
	private function counter_name( string $ip ): string {
		return 'attempts_' . $this->ip_manager->hash_ip( $this->ip_manager->get_client_key( $ip ) );
	}

	/**
	 * Salted hash of a user name as entered.
	 *
	 * @param string $username User name or e-mail address.
	 *
	 * @return string
	 */
	private function account_hash( string $username ): string {
		$username = trim( $username );

		// WordPress runs without mbstring, so this must not need it either.
		$username = function_exists( 'mb_strtolower' ) ? mb_strtolower( $username, 'UTF-8' ) : strtolower( $username );

		return hash_hmac( 'sha256', 'user|' . $username, wp_salt( 'auth' ) );
	}

	/**
	 * Get maximum login attempts.
	 *
	 * @return int Number of attempts.
	 */
	public function get_max_attempts(): int {
		return (int) JPKCom_Hide_Login_Settings::get( 'max_attempts' );
	}

	/**
	 * Get the window in which attempts are counted.
	 *
	 * @return int Duration in seconds.
	 */
	public function get_attempt_window(): int {
		return (int) JPKCom_Hide_Login_Settings::get( 'attempt_window' );
	}

	/**
	 * Get block duration.
	 *
	 * @return int Duration in seconds.
	 */
	public function get_block_duration(): int {
		return (int) JPKCom_Hide_Login_Settings::get( 'block_duration' );
	}

	/**
	 * Remove expired data of this plugin from the database.
	 *
	 * @since 1.3.0 Covers every transient of the plugin, network-wide on Multisite.
	 *
	 * @return int Number of expired transients cleaned up.
	 */
	public function cleanup_expired_attempts(): int {
		global $wpdb;

		$prefix = ( is_multisite() ? '_site_transient_timeout_' : '_transient_timeout_' );
		$like   = $wpdb->esc_like( $prefix . JPKCom_Hide_Login_Settings::PREFIX ) . '%';

		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$expired = is_multisite()
			? $wpdb->get_col( $wpdb->prepare( "SELECT meta_key FROM {$wpdb->sitemeta} WHERE meta_key LIKE %s AND meta_value < %d", $like, time() ) )
			: $wpdb->get_col( $wpdb->prepare( "SELECT option_name FROM {$wpdb->options} WHERE option_name LIKE %s AND option_value < %d", $like, time() ) );
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching

		foreach ( $expired as $name ) {
			JPKCom_Hide_Login_Settings::delete_temp( substr( $name, strlen( $prefix . JPKCom_Hide_Login_Settings::PREFIX ) ) );
		}

		return count( $expired );
	}
}
