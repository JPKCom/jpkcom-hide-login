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
	 * User names remembered per address for wrong application passwords.
	 *
	 * @var int
	 */
	private const TRIED_NAMES = 50;

	/**
	 * Cron event that deletes expired data.
	 *
	 * @var string
	 */
	private const CLEANUP_HOOK = 'jpkcom_hide_login_cleanup_attempts';

	/**
	 * IP Manager instance.
	 *
	 * @var JPKCom_Hide_Login_IP_Manager
	 */
	private JPKCom_Hide_Login_IP_Manager $ip_manager;

	/**
	 * Error code with which an application password was refused while core
	 * determined the current user. Empty if none was, or once it is judged.
	 *
	 * @var string
	 */
	private string $app_password_error = '';

	/**
	 * Whether refuse_app_password() is at work.
	 *
	 * @var bool
	 */
	private bool $judging_app_password = false;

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
		add_filter( 'authenticate', [ $this, 'skip_password_check' ], 1, 3 );
		add_filter( 'authenticate', [ $this, 'check_login_attempts' ], 30, 2 );
		add_action( 'wp_login_failed', [ $this, 'handle_failed_login' ], 10, 2 );
		add_action( 'wp_login', [ $this, 'clear_login_attempts' ], 10, 2 );
		add_action( 'lostpassword_post', [ $this, 'limit_reset_mails' ], 10, 2 );
		add_action( self::CLEANUP_HOOK, [ $this, 'cleanup_expired_attempts' ] );

		add_action( 'wp_authenticate_application_password_errors', [ $this, 'refuse_app_password' ] );
		add_action( 'application_password_failed_authentication', [ $this, 'remember_app_password_failure' ] );
		// Between core's checks for application passwords (90) and cookies (100).
		add_filter( 'rest_authentication_errors', [ $this, 'check_rest_authentication' ], 95 );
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
	 * Also limits XML-RPC to application passwords if the owner wants that, and
	 * refuses it altogether to other websites, see is_foreign_xmlrpc().
	 *
	 * @since 1.3.0
	 * @since 1.5.1 Refuses XML-RPC requests of other websites, and knows the
	 *              refusal of foreign logins.
	 *
	 * @param mixed $user     User object, error or null.
	 * @param mixed $username User name as entered.
	 * @param mixed $password Password as entered.
	 *
	 * @return mixed The unchanged value, or a WP_Error for XML-RPC from another website.
	 */
	public function skip_password_check( mixed $user = null, mixed $username = '', mixed $password = '' ): mixed {
		if ( $this->is_foreign_xmlrpc() ) {
			// This request is not counted, so nobody may check the password: not
			// core, and no directory service or other plugin either. Otherwise the
			// headers would be a way to guess without limit.
			remove_all_filters( 'authenticate' );

			// Not translated, as core answers XML-RPC clients with a text of its own.
			return new \WP_Error( 'jpkcom_hide_login_foreign_request', 'Logins through XML-RPC are not accepted from other websites.' );
		}

		$ip      = $this->ip_manager->get_current_ip();
		$blocked = ! $this->is_exempt( $ip ) && $this->ip_manager->is_ip_blocked( $ip );
		$xmlrpc  = defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST && 1 === JPKCom_Hide_Login_Settings::get( 'xmlrpc_app_passwords_only' );

		// Without name and password there is nothing to save, and core has to find
		// that out itself, or a mere link to the login page would show an error.
		if ( ! $blocked && ! ( in_array( $username, [ '', null ], true ) && in_array( $password, [ '', null ], true ) ) ) {
			$blocked = 0 !== $this->foreign_login_refused_until( $ip );
		}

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
	 * Whether another website makes the browser of a visitor send this XML-RPC
	 * request.
	 *
	 * Any page can do that without the visitor noticing. Five such requests with a
	 * wrong password used to close the login page for the address of the visitor.
	 * Not counting them is only safe because the password is not checked either:
	 * scripts can send the same headers.
	 *
	 * @since 1.5.1
	 *
	 * @return bool
	 */
	private function is_foreign_xmlrpc(): bool {
		if ( ! defined( 'XMLRPC_REQUEST' ) || ! XMLRPC_REQUEST ) {
			return false;
		}

		$origin  = $this->get_header( 'HTTP_ORIGIN' );
		$foreign = $this->is_sent_by_other_website();

		/**
		 * Filters whether an XML-RPC request is refused because another website sent it.
		 *
		 * Return false for a browser app of your own on another domain or subdomain. Its failed
		 * logins are then counted, and any website that this applies to can close the
		 * login page for a visitor.
		 *
		 * @since 1.5.1
		 *
		 * @param bool   $foreign Whether the request comes from another website.
		 * @param string $origin  Origin header in lower case, may be empty.
		 */
		return (bool) apply_filters( 'jpkcom_hide_login_foreign_xmlrpc', $foreign, $origin );
	}

	/**
	 * Whether another website makes the browser of a visitor send this login, or
	 * this request for a reset mail, through a form.
	 *
	 * Unlike with XML-RPC the password is checked: the owner may have a login form
	 * on another domain. Such logins only have a counter of their own, so that five
	 * wrong ones do not close the login page for the visitor.
	 *
	 * @since 1.5.1
	 *
	 * @return bool
	 */
	private function is_foreign_login(): bool {
		// Where the filter lets an app in through XML-RPC, it is counted as ever.
		return ! ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) && $this->is_sent_by_other_website();
	}

	/**
	 * Whether the browser says that the request comes from another website.
	 *
	 * Browsers say so in Sec-Fetch-Site, but only to addresses with HTTPS. For the
	 * others, and for old browsers, there is Origin, which they send with every
	 * POST. Neither can be changed by the page, but scripts can send both.
	 *
	 * Apps and servers send neither header and are treated as ever. So are apps and
	 * browser extensions that name themselves in Origin ("capacitor://localhost"),
	 * which no website can do.
	 *
	 * @since 1.5.1
	 *
	 * @return bool
	 */
	private function is_sent_by_other_website(): bool {
		$site   = $this->get_header( 'HTTP_SEC_FETCH_SITE' );
		$origin = $this->get_header( 'HTTP_ORIGIN' );

		return match ( true ) {
			1 === preg_match( '#^(?!https?://)[a-z][a-z0-9+.-]*://#', $origin ) => false,
			in_array( $site, [ 'cross-site', 'same-site' ], true )              => true,
			in_array( $site, [ 'same-origin', 'none' ], true ), '' === $origin  => false,
			// Also "null", which a page can bring about.
			default => ! in_array( wp_parse_url( $origin, PHP_URL_HOST ), [ wp_parse_url( strtolower( home_url() ), PHP_URL_HOST ), wp_parse_url( strtolower( site_url() ), PHP_URL_HOST ) ], true ),
		};
	}

	/**
	 * A request header in lower case, for comparisons only.
	 *
	 * @param string $name Key in $_SERVER.
	 *
	 * @return string Empty if it was not sent.
	 */
	private function get_header( string $name ): string {
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Only compared.
		return strtolower( trim( (string) wp_unslash( $_SERVER[ $name ] ?? '' ) ) );
	}

	/**
	 * Refuse a blocked address, whatever the credentials.
	 *
	 * After too many failed logins sent by other websites only such logins are
	 * refused, in the same words.
	 *
	 * @since 1.2.7 Tolerates a non-string user name.
	 * @since 1.5.1 Refuses foreign logins on their own.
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

		if ( null !== $block ) {
			jpkcom_hide_login_log( sprintf( 'Refused login attempt from blocked IP %s', $ip ) );

			return new \WP_Error( 'jpkcom_hide_login_blocked', $this->blocked_message( $block['expiry'] ) );
		}

		$until = $this->foreign_login_refused_until( $ip );

		// Core also asks when somebody merely opens the login page, for which a link
		// on another website suffices. With these codes it does not take that for a
		// failed login either. Anything else is an attempt, even without a name.
		if ( 0 === $until || ( is_wp_error( $user ) && in_array( $user->get_error_code(), [ 'empty_username', 'empty_password' ], true ) ) ) {
			return $user;
		}

		jpkcom_hide_login_log( sprintf( 'Refused login attempt that another website sent from IP %s', $ip ) );

		return new \WP_Error( 'jpkcom_hide_login_blocked', $this->blocked_message( $until ) );
	}

	/**
	 * Until when this login is refused because it comes from another website.
	 *
	 * @since 1.5.1
	 *
	 * @param string $ip IP address.
	 *
	 * @return int Timestamp, 0 if it is not.
	 */
	private function foreign_login_refused_until( string $ip ): int {
		if ( ! $this->is_foreign_login() || $this->is_exempt( $ip ) ) {
			return 0;
		}

		return $this->get_foreign_refusal( $ip );
	}

	/**
	 * Until when an address may not send logins from other websites.
	 *
	 * An entry of its own, not part of the counter: of many parallel guesses one
	 * that has read the counter earlier would otherwise overwrite it.
	 *
	 * @since 1.5.1
	 *
	 * @param string $ip IP address or client key.
	 *
	 * @return int Timestamp, 0 if it may.
	 */
	private function get_foreign_refusal( string $ip ): int {
		$until = (int) JPKCom_Hide_Login_Settings::get_temp( $this->clearable_name( 'foreign_block', $ip ) );

		return $until > time() ? $until : 0;
	}

	/**
	 * Handle failed login attempt.
	 *
	 * @since 1.2.7 Tolerates foreign argument shapes.
	 * @since 1.5.1 Does not count XML-RPC requests of other websites, and counts
	 *              other logins sent by them separately.
	 *
	 * @param mixed $username Username used in login attempt.
	 * @param mixed $error    WP_Error object with error details, if provided.
	 *
	 * @return void
	 */
	public function handle_failed_login( mixed $username = '', mixed $error = null ): void {
		// Refused without looking at the password, so this was no guess.
		if ( $this->is_foreign_xmlrpc() ) {
			return;
		}

		$username = is_string( $username ) ? $username : '';
		$ip       = $this->ip_manager->get_current_ip();
		$foreign  = $this->is_foreign_login();

		// An attempt that was refused *because* the address is blocked fires this
		// hook too. Counting it would renew the block for as long as somebody
		// keeps trying, and "try again in N minutes" would never come true.
		if ( $this->is_exempt( $ip ) || $this->ip_manager->is_ip_blocked( $ip ) || ( $foreign && 0 !== $this->get_foreign_refusal( $ip ) ) ) {
			return;
		}

		$limit   = $this->count_for_account( $username );
		$counter = $this->get_counter( $ip, $foreign );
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

		if ( ! $foreign ) {
			/**
			 * Fires after a failed login was counted.
			 *
			 * Not for logins that another website made the browser of a visitor
			 * send: software that bans addresses would lock the visitor out.
			 *
			 * @since 1.3.0
			 *
			 * @param string $ip       Address of the visitor.
			 * @param string $username User name as entered.
			 * @param int    $attempts Failures of this address within the window.
			 * @param int    $limit    Failures that lead to a block.
			 */
			do_action( 'jpkcom_hide_login_failed_login', $ip, $username, $attempts, $limit );
		}

		if ( $attempts < $limit ) {
			$this->save_counter( $ip, $counter, $foreign );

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

		$level    = $this->next_level( $ip, $foreign );
		$duration = $this->duration_for_level( $level );
		$blocked  = $foreign
			? JPKCom_Hide_Login_Settings::set_temp( $this->clearable_name( 'foreign_block', $ip ), time() + $duration, $duration )
			: $this->ip_manager->block_ip( $ip, $duration, $level );

		if ( ! $blocked ) {
			return;
		}

		// Otherwise the first typo after the block would renew it at once.
		JPKCom_Hide_Login_Settings::delete_temp( $this->counter_name( $ip, $foreign ) );

		if ( is_wp_error( $error ) ) {
			$error->add( 'jpkcom_hide_login_blocked', $this->blocked_message( time() + $duration ) );
		}

		// The address is not blocked, and a firewall must not lock the visitor out.
		if ( ! $foreign ) {
			$this->report_block( $ip, $duration, $level, $username );
		}
	}

	/**
	 * Refuse a right application password from an address that may not use one.
	 *
	 * Core fires this before it accepts one. At the REST API there is no
	 * `authenticate` filter that could enforce the block; for XML-RPC there is.
	 *
	 * The text is not translated on purpose: loading the translations may ask for
	 * the language of the current user, who is being determined right now, and
	 * that never ends. check_rest_authentication() replaces it.
	 *
	 * @since 1.3.1
	 *
	 * @param mixed $error WP_Error object core checks afterwards.
	 *
	 * @return void
	 */
	public function refuse_app_password( mixed $error = null ): void {
		if ( ! is_wp_error( $error ) || doing_filter( 'authenticate' ) ) {
			return;
		}

		// Reading an expired transient deletes it, and a plugin that then asks for
		// the current user leads back here. Refuse that inner round; the outer one
		// decides.
		$refused = $this->judging_app_password;

		if ( ! $refused ) {
			$this->judging_app_password = true;
			$refused                    = 0 !== $this->app_passwords_refused_until( $this->ip_manager->get_current_ip() );
			$this->judging_app_password = false;
		}

		if ( $refused ) {
			$error->add( 'jpkcom_hide_login_blocked', 'Too many failed login attempts.' );
		}
	}

	/**
	 * Note that core has refused an application password.
	 *
	 * Only noted: code that asks for the current user would start its
	 * determination all over again in here.
	 *
	 * @since 1.3.1
	 *
	 * @param mixed $error Error object of core.
	 *
	 * @return void
	 */
	public function remember_app_password_failure( mixed $error = null ): void {
		if ( is_wp_error( $error ) && doing_filter( 'determine_current_user' ) && ! doing_filter( 'authenticate' ) ) {
			$this->app_password_error = (string) $error->get_error_code();
		}
	}

	/**
	 * Count wrong application passwords at the REST API.
	 *
	 * Too many of them refuse application passwords for this address, but never
	 * close the login page. Any website can make the browser of a visitor send
	 * such requests, so the owner could be locked out from outside.
	 *
	 * Core usually treats a request with wrong credentials as anonymous and
	 * answers it. That stays as it is: behind a directory password the browser
	 * sends those with every request, and the pages need the answers.
	 *
	 * @since 1.3.1
	 *
	 * @param mixed $result WP_Error, true if authenticated, or null.
	 *
	 * @return mixed
	 */
	public function check_rest_authentication( mixed $result = null ): mixed {
		// Asking makes core check the credentials, if it has not done so yet.
		if ( true === $result || ! isset( $_SERVER['PHP_AUTH_USER'], $_SERVER['PHP_AUTH_PW'] ) || is_user_logged_in() || '' === $this->app_password_error ) {
			return $result;
		}

		$code  = $this->app_password_error;
		$ip    = $this->ip_manager->get_current_ip();
		$until = $this->app_passwords_refused_until( $ip );

		$this->app_password_error = '';

		// Other codes mean that the account does not exist, so nothing can be
		// guessed, or that a plugin has refused a right password.
		if ( 0 === $until && 'incorrect_password' === $code && ! $this->is_exempt( $ip ) && ! $this->is_for_many( $ip ) ) {
			// phpcs:disable WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Only hashed and compared.
			$until = $this->count_app_password( $ip, (string) wp_unslash( $_SERVER['PHP_AUTH_USER'] ), (string) wp_unslash( $_SERVER['PHP_AUTH_PW'] ) );
			// phpcs:enable WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		}

		// The same words whatever the reason, or they would tell a right password
		// from a wrong one.
		return 0 !== $until && is_wp_error( $result )
			? new \WP_Error( 'jpkcom_hide_login_blocked', $this->blocked_message( $until ), [ 'status' => 429 ] )
			: $result;
	}

	/**
	 * Until when an address may not use application passwords at the REST API.
	 *
	 * @param string $ip IP address.
	 *
	 * @return int Timestamp, 0 if it may.
	 */
	private function app_passwords_refused_until( string $ip ): int {
		// Behind an undeclared proxy a few bots at the login page would cut off
		// the integrations of everybody.
		if ( $this->is_exempt( $ip ) || $this->is_for_many( $ip ) ) {
			return 0;
		}

		$until = max( (int) ( $this->ip_manager->get_block( $ip )['expiry'] ?? 0 ), $this->get_tried( $ip )['until'] );

		return $until > time() ? $until : 0;
	}

	/**
	 * Whether an address seems to stand for many visitors.
	 *
	 * Goes by forgeable headers as well, so an attacker can avoid the limit on
	 * application passwords with one. That is accepted: they are too long to be
	 * guessed, while cutting off the integrations of everybody behind an
	 * undeclared proxy does harm. The login page never relies on this.
	 *
	 * @param string $ip IP address.
	 *
	 * @return bool
	 */
	private function is_for_many( string $ip ): bool {
		return $this->ip_manager->is_shared_address( $ip ) || $this->ip_manager->hides_other_visitor( $ip );
	}

	/**
	 * Count a wrong application password if it is another guess.
	 *
	 * Sending the same one over and over is no guessing. Browsers do it behind a
	 * directory password, and so do clients whose password was revoked. The first
	 * one per user name is therefore free.
	 *
	 * @param string $ip       IP address.
	 * @param string $username User name as sent.
	 * @param string $password Password as sent.
	 *
	 * @return int Until when application passwords are refused, 0 if they are not.
	 */
	private function count_app_password( string $ip, string $username, string $password ): int {
		$tried = $this->get_tried( $ip );

		// Core also finds the account by its e-mail address and by spellings such
		// as "admin%10", so the account counts and not the text.
		$user = get_user_by( 'login', $username );
		$user = ! $user && is_email( $username ) ? get_user_by( 'email', $username ) : $user;
		$name = substr( $this->account_hash( $user instanceof \WP_User ? 'id|' . $user->ID : $username ), 0, 12 );

		// Cut short, so that nobody can check a password against it, not even with
		// the salt: countless others have the same mark.
		$mark = substr( hash_hmac( 'sha256', 'app|' . $name . '|' . $password, wp_salt( 'auth' ) ), 0, 6 );

		if ( in_array( $mark, $tried['names'][ $name ] ?? [], true ) ) {
			return 0;
		}

		$tried['names'][ $name ][] = $mark;
		$tried['names']            = array_slice( $tried['names'], -self::TRIED_NAMES, null, true );

		if ( array_sum( array_map( static fn( array $marks ): int => count( $marks ) - 1, $tried['names'] ) ) >= $this->get_max_attempts() ) {
			$tried = [
				'end'   => time() + $this->get_block_duration(),
				'until' => time() + $this->get_block_duration(),
				'names' => [],
			];
		}

		JPKCom_Hide_Login_Settings::set_temp( $this->clearable_name( 'tried', $ip ), $tried, max( 1, $tried['end'] - time() ) );

		return $tried['until'];
	}

	/**
	 * Wrong application passwords of an address within the window.
	 *
	 * @param string $ip IP address.
	 *
	 * @return array{end: int, until: int, names: array<string, string[]>} `until` is 0 unless refused.
	 */
	private function get_tried( string $ip ): array {
		$tried = JPKCom_Hide_Login_Settings::get_temp( $this->clearable_name( 'tried', $ip ) );

		if ( ! is_array( $tried ) || ! is_array( $tried['names'] ?? null ) || (int) ( $tried['end'] ?? 0 ) <= time() ) {
			return [
				'end'   => time() + $this->get_attempt_window(),
				'until' => 0,
				'names' => [],
			];
		}

		return [
			'end'   => (int) $tried['end'],
			'until' => (int) ( $tried['until'] ?? 0 ),
			'names' => array_filter( $tried['names'], 'is_array' ),
		];
	}

	/**
	 * Transient name of something that is refused without being a block.
	 *
	 * Contains the generation, so that "Clear all" lifts it as well.
	 *
	 * @param string $kind 'tried' for the application passwords an address has
	 *                     tried, 'foreign_block' for logins from other websites.
	 * @param string $ip   IP address or client key.
	 *
	 * @return string
	 */
	private function clearable_name( string $kind, string $ip ): string {
		return $kind . '_' . (int) JPKCom_Hide_Login_Settings::read( 'block_generation', 0 ) . '_' . $this->ip_manager->hash_ip( $this->ip_manager->get_client_key( $ip ) );
	}

	/**
	 * Forget the failures of an account after it logged in successfully.
	 *
	 * Only those of this account: clearing the whole counter let anyone with an
	 * account of their own guess other passwords without ever being blocked.
	 *
	 * @since 1.2.7 Tolerates foreign argument shapes.
	 * @since 1.3.0 Keeps the failures of other accounts.
	 * @since 1.5.1 In both counters.
	 *
	 * @param mixed $username Username used in login.
	 * @param mixed $user     User object, if provided.
	 *
	 * @return void
	 */
	public function clear_login_attempts( mixed $username = '', mixed $user = null ): void {
		$ip = $this->ip_manager->get_current_ip();

		// The key says whether other websites have sent them.
		$counters = array_filter(
			[ $this->get_counter( $ip, false ), $this->get_counter( $ip, true ) ],
			static fn( array $counter ): bool => [] !== $counter['failures']
		);

		if ( [] === $counters ) {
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

		$accounts = array_flip( array_map( [ $this, 'account_hash' ], $names ) );

		foreach ( $counters as $foreign => $counter ) {
			$counter['failures'] = array_diff_key( $counter['failures'], $accounts );

			$this->save_counter( $ip, $counter, (bool) $foreign );
		}
	}

	/**
	 * Limit password-reset mails per address and per account.
	 *
	 * The address comes first, and a refused one no longer counts for the
	 * account: otherwise a single stranger could keep the owner from resetting
	 * the password. A blocked address may still ask for a mail, since that is
	 * what people do who have forgotten theirs.
	 *
	 * Requests that another website sends have a limit per address of their own;
	 * five of them would otherwise keep the visitor from asking. The limit per
	 * account is common to all, since it protects whoever gets the mails.
	 *
	 * @since 1.3.0
	 * @since 1.5.1 Counts requests of other websites separately per address.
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

		$limits = [ ( $this->is_foreign_login() ? 'foreign_' : '' ) . $this->ip_manager->hash_ip( $this->ip_manager->get_client_key( $ip ) ) => self::RESET_LIMIT ];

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
	 * @since 1.5.1 Also lifts the refusal of logins from other websites.
	 *
	 * @param string $ip IP address, or IPv6 /64 range as listed.
	 *
	 * @return bool True if it was blocked, or something was refused to it.
	 */
	public function unblock( string $ip ): bool {
		$key = $this->ip_manager->get_client_key( $ip );

		if ( '' === $key ) {
			return false;
		}

		foreach ( [ false, true ] as $foreign ) {
			JPKCom_Hide_Login_Settings::delete_temp( $this->counter_name( $key, $foreign ) );
			JPKCom_Hide_Login_Settings::delete_temp( $this->strikes_name( $key, $foreign ) );
		}

		// Evaluated first: all have to go.
		$refused = $this->get_tried( $key )['until'] > time() || 0 !== $this->get_foreign_refusal( $key );
		JPKCom_Hide_Login_Settings::delete_temp( $this->clearable_name( 'tried', $key ) );
		JPKCom_Hide_Login_Settings::delete_temp( $this->clearable_name( 'foreign_block', $key ) );

		return $this->ip_manager->unblock_ip( $key ) || $refused;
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
	 * @param string $ip      IP address.
	 * @param bool   $foreign Whether this is about logins from other websites only.
	 *
	 * @return int
	 */
	private function next_level( string $ip, bool $foreign ): int {
		// An undeclared proxy may stand for many visitors; blocking them all for a
		// day would do more harm than good. An attacker can pretend to be one and
		// then gets the configured duration every time, as before 1.3.0.
		if ( 1 !== JPKCom_Hide_Login_Settings::get( 'escalation' ) || $this->ip_manager->is_shared_address( $ip ) || $this->ip_manager->hides_other_visitor( $ip ) ) {
			return 1;
		}

		$name  = $this->strikes_name( $ip, $foreign );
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
	 * Logins that other websites send have a second counter with the same rules:
	 * any website can bring them about, but any script can pretend to be one.
	 *
	 * @param string $ip      IP address.
	 * @param bool   $foreign Whether to return those that other websites have sent.
	 *
	 * @return array{end: int, failures: array<string, int>} `end` is 0 if there are none.
	 */
	private function get_counter( string $ip, bool $foreign ): array {
		$counter = JPKCom_Hide_Login_Settings::get_temp( $this->counter_name( $ip, $foreign ) );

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
	 * @param bool   $foreign Whether these are the ones other websites have sent.
	 *
	 * @return void
	 */
	private function save_counter( string $ip, array $counter, bool $foreign ): void {
		if ( [] === $counter['failures'] ) {
			JPKCom_Hide_Login_Settings::delete_temp( $this->counter_name( $ip, $foreign ) );
			return;
		}

		JPKCom_Hide_Login_Settings::set_temp( $this->counter_name( $ip, $foreign ), $counter, max( 1, $counter['end'] - time() ) );
	}

	/**
	 * Transient name of the counter of an address.
	 *
	 * The counter stores neither address nor user name; both appear only as
	 * salted hashes.
	 *
	 * @param string $ip      IP address or client key.
	 * @param bool   $foreign Whether for logins from other websites.
	 *
	 * @return string
	 */
	private function counter_name( string $ip, bool $foreign ): string {
		return ( $foreign ? 'foreign_attempts_' : 'attempts_' ) . $this->ip_manager->hash_ip( $this->ip_manager->get_client_key( $ip ) );
	}

	/**
	 * Transient name of the number of blocks an address had lately.
	 *
	 * @param string $ip      IP address or client key.
	 * @param bool   $foreign Whether for logins from other websites.
	 *
	 * @return string
	 */
	private function strikes_name( string $ip, bool $foreign ): string {
		return ( $foreign ? 'foreign_strikes_' : 'strikes_' ) . $this->ip_manager->hash_ip( $this->ip_manager->get_client_key( $ip ) );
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
	 * Have expired data deleted every hour.
	 *
	 * Up to 1.3.0 that happened once a day, so the address of a visitor could
	 * stay in the database for a day after the block had ended. On Multisite the
	 * data is network-wide and the main site cleans up for all.
	 *
	 * @since 1.3.1
	 *
	 * @return void
	 */
	public static function schedule_cleanup(): void {
		if ( is_main_site() && 'hourly' !== wp_get_schedule( self::CLEANUP_HOOK ) ) {
			wp_clear_scheduled_hook( self::CLEANUP_HOOK );
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'hourly', self::CLEANUP_HOOK );
		}
	}

	/**
	 * Remove expired data of this plugin from the database.
	 *
	 * @since 1.3.0 Covers every transient of the plugin, network-wide on Multisite.
	 * @since 1.3.1 Also the expired entries in the list of blocks.
	 *
	 * @return int Number of expired transients cleaned up.
	 */
	public function cleanup_expired_attempts(): int {
		global $wpdb;

		// Here as well, for sites that update themselves and whose dashboard
		// nobody opens.
		self::schedule_cleanup();
		$this->ip_manager->prune_index();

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
