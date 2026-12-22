<?php
/**
 * Minimal WordPress stubs for the security regression tests.
 *
 * These tests deliberately avoid a full WordPress install: the logic under test
 * is pure request handling, and a dependency-free runner means the checks also
 * run in CI on every pull request.
 *
 * @package JPKCom_Hide_Login
 * @since 1.2.5
 */

declare(strict_types=1);

define( 'ABSPATH', '/tmp/jpkcom-hide-login-tests/' );
define( 'JPKCOM_HIDE_LOGIN_DEBUG', false );
define( 'JPKCOM_HIDE_LOGIN_VERSION', '1.5.0' );
define( 'JPKCOM_HIDE_LOGIN_OPTION', 'jpkcom_hide_login_slug' );
define( 'JPKCOM_HIDE_LOGIN_NETWORK_OPTION', 'jpkcom_hide_login_network_slug' );
define( 'JPKCOM_HIDE_LOGIN_DEFAULT_SLUG', defined( 'DEFAULT_SLUG_TEST' ) ? DEFAULT_SLUG_TEST : 'jpkcom-login' );
define( 'MINUTE_IN_SECONDS', 60 );
define( 'HOUR_IN_SECONDS', 3600 );
define( 'DAY_IN_SECONDS', 86400 );

$GLOBALS['__options']    = [];
$GLOBALS['__transients'] = [];
$GLOBALS['__filters']    = [];
$GLOBALS['__logged_in']  = false;
$GLOBALS['__caps']       = [];
$GLOBALS['__actions']    = [];
$GLOBALS['__removed']    = [];
$GLOBALS['__mails']      = [];

/** Options every WordPress has. */
const SITE_OPTIONS = [
	'home'                => 'https://example.test',
	'siteurl'             => 'https://example.test',
	'permalink_structure' => '/%postname%/',
	'blogname'            => 'Test',
	'admin_email'         => 'admin@example.test',
];

function sanitize_text_field( $s ) { $s = (string) $s; return preg_match( '//u', $s ) ? trim( strip_tags( $s ) ) : ''; } // As core: invalid UTF-8 empties the text.
function wp_unslash( $s ) { return is_string( $s ) ? stripslashes( $s ) : $s; }
function wp_salt( $scheme = 'auth' ) { return 'test-salt-for-regression-tests'; }
function get_option( $k, $d = false ) { return $GLOBALS['__options'][ $k ] ?? SITE_OPTIONS[ $k ] ?? $d; }
function update_option( $k, $v ) { $GLOBALS['__options'][ $k ] = $v; return true; }
function delete_option( $k ) { unset( $GLOBALS['__options'][ $k ] ); return true; }
function get_transient( $k ) { return $GLOBALS['__transients'][ $k ] ?? false; }
function set_transient( $k, $v, $t = 0 ) { $GLOBALS['__transients'][ $k ] = $v; return true; }
// Like core: false when there was nothing to delete (1.2.14, tests/test-cli.php).
function delete_transient( $k ) { $had = isset( $GLOBALS['__transients'][ $k ] ); unset( $GLOBALS['__transients'][ $k ] ); return $had; }
function apply_filters( $tag, $val ) { $cb = $GLOBALS['__filters'][ $tag ] ?? null; return $cb ? $cb( $val ) : $val; }
function add_filter( $tag, $cb, $prio = 10, $args = 1 ) { $GLOBALS['__filters'][ $tag ] = $cb; }
function add_action( $tag, $cb, $prio = 10, $args = 1 ) {}
function remove_action( $tag, $cb, $prio = 10 ) {}
function remove_filter( $tag, $cb, $prio = 10 ) { $GLOBALS['__removed'][] = $cb; return true; }
function remove_all_filters( $tag, $prio = false ) { $GLOBALS['__removed_all'][] = $tag; return true; }
function do_action( $tag, ...$args ) { $GLOBALS['__actions'][] = [ $tag, ...$args ]; }
function did_action( $tag ) { return 1; }
function doing_filter( $tag ) { return in_array( $tag, $GLOBALS['__doing'] ?? [], true ); }
function is_main_site() { return true; }
function wp_get_schedule( $hook ) { return $GLOBALS['__cron'][ $hook ] ?? false; }
function wp_clear_scheduled_hook( $hook ) { unset( $GLOBALS['__cron'][ $hook ] ); return 1; }
function wp_schedule_event( $time, $schedule, $hook ) { $GLOBALS['__cron'][ $hook ] = $schedule; return true; }
function current_user_can( $cap ) { return in_array( $cap, $GLOBALS['__caps'], true ); }
function wp_mail( $to, $subject, $message ) { $GLOBALS['__mails'][] = compact( 'to', 'subject', 'message' ); return true; }
function wp_specialchars_decode( $s, $q = 0 ) { return $s; }
function untrailingslashit( $s ) { return rtrim( (string) $s, '/' ); }
function trailingslashit( $s ) { return untrailingslashit( $s ) . '/'; }
function get_home_url( $id = null, $p = '' ) { return home_url( $p ); }
function wp_is_recovery_mode() { return false; }
function wp_validate_user_request_key( $id, $key ) { return 7 === $id && 'valid' === $key ? true : new WP_Error( 'invalid_key' ); }
function rawurlencode_deep( $a ) { return array_map( 'rawurlencode', $a ); }
function sanitize_url( $u ) { return $u; }
function wp_using_ext_object_cache() { return true; }
function wp_cache_get( $key, $group = '', $force = false ) { $GLOBALS['__forced'][] = [ $key, $group, $force ]; return false; }
function wp_installing() { return (bool) ( $GLOBALS['__installing'] ?? false ); }
function wp_doing_cron() { return false; }
function site_url( $p = '', $s = null ) { return rtrim( get_option( 'siteurl' ), '/' ) . '/' . ltrim( (string) $p, '/' ); }
function get_user_by( $field, $value ) {
	foreach ( $GLOBALS['__users'] ?? [] as $u ) {
		if ( strtolower( 'email' === $field ? $u->user_email : $u->user_login ) === strtolower( (string) $value ) ) { return $u; }
	}
	return false;
}
function is_email( $s ) { return str_contains( (string) $s, '@' ) ? $s : false; }
function wp_date( $f, $t ) { return gmdate( $f, $t ); }
function is_multisite() { return false; }
function get_main_site_id() { return 1; }
function is_user_logged_in() { return (bool) ( $GLOBALS['__logged_in'] ?? false ); }
function home_url( $p = '', $s = null ) { return rtrim( get_option( 'home' ), '/' ) . ( '' !== (string) $p ? '/' . ltrim( (string) $p, '/' ) : '' ); }
function network_home_url( $p = '', $s = null ) { return home_url( $p, $s ); }
function add_query_arg( $args, $url = null ) {
	// Like core, this does not encode; callers have to.
	if ( ! is_array( $args ) ) {
		$args = [ $args => $url ];
		$url  = func_get_arg( 2 );
	}
	$pairs = implode( '&', array_map( static fn( $k, $v ) => "{$k}={$v}", array_keys( $args ), $args ) );
	return $url . ( str_contains( (string) $url, '?' ) ? '&' : '?' ) . $pairs;
}
function wp_parse_url( $u, $c = -1 ) { return parse_url( $u, $c ); }
function wp_parse_args( $a ) { parse_str( (string) $a, $o ); return $o; }
function status_header( $c ) {}
function nocache_headers() {}
function esc_html__( $s, $d = null ) { return $s; }
function __( $s, $d = null ) { return $s; }
function sanitize_title_with_dashes( string $s ) { return trim( preg_replace( '/[^%a-z0-9_-]+/', '', preg_replace( '/\s+/', '-', strtolower( $s ) ) ), '-' ); }
function class_exists_wc() { return false; }
function jpkcom_hide_login_log( $message, $level = 'trace' ) {}
function sanitize_key( $k ) { return strtolower( preg_replace( '/[^a-zA-Z0-9_\-]/', '', (string) $k ) ); }
function _n( $s, $p, $n, $d = null ) { return 1 === $n ? $s : $p; }
function is_wp_error( $t ) { return $t instanceof WP_Error; }

/**
 * Just enough of WP_Error for the login-protection callbacks.
 */
class WP_Error {
	public array $errors = [];
	public function __construct( $code = '', $message = '', public mixed $data = null ) {
		if ( '' !== $code ) { $this->errors[ $code ][] = $message; }
	}
	public function add( $code, $message = '' ) { $this->errors[ $code ][] = $message; }
	public function get_error_message() { return reset( $this->errors )[0] ?? ''; }
	public function get_error_codes() { return array_keys( $this->errors ); }
	public function get_error_code() { return array_key_first( $this->errors ) ?? ''; }
}

/**
 * Stands in for wp_die(); the tests treat the exception as "blocked with 404".
 */
function wp_die( $message, $title = '', $args = [] ) {
	throw new RuntimeException( 'wp_die:404' );
}

/** Just enough of WP_User for clear_login_attempts(). */
class WP_User {
	public function __construct( public string $user_login = '', public string $user_email = '', public int $ID = 1 ) {}
}

/** Forget everything a test has stored. */
function reset_state( array $server = [], array $options = [] ): void {
	$GLOBALS['__options']    = $options;
	$GLOBALS['__transients'] = $GLOBALS['__filters'] = $GLOBALS['__caps'] = $GLOBALS['__actions'] = $GLOBALS['__removed'] = $GLOBALS['__mails'] = [];
	$GLOBALS['__logged_in']  = false;
	$GLOBALS['__removed_all'] = [];
	$GLOBALS['__users']      = [];
	$GLOBALS['__installing'] = false;
	$GLOBALS['__doing']      = $GLOBALS['__cron'] = [];
	$_GET                    = $_POST = $_REQUEST = [];
	$_SERVER                 = $server + [ 'REMOTE_ADDR' => '203.0.113.9', 'REQUEST_URI' => '/', 'SCRIPT_NAME' => '/index.php', 'REQUEST_METHOD' => 'GET' ];
}

require_once __DIR__ . '/../includes/class-settings.php';
require_once __DIR__ . '/../includes/class-slug.php';

// --- tiny assertion harness -------------------------------------------------

$GLOBALS['__pass'] = 0;
$GLOBALS['__fail'] = 0;

function section( string $title ): void {
	echo "\n" . $title . "\n";
}

function chk( string $name, bool $cond, string $detail = '' ): void {
	if ( $cond ) {
		$GLOBALS['__pass']++;
		echo "  PASS  {$name}\n";
	} else {
		$GLOBALS['__fail']++;
		echo "  FAIL  {$name}" . ( '' !== $detail ? "  ({$detail})" : '' ) . "\n";
	}
}

function summary(): int {
	printf( "\n  %d passed, %d failed\n", $GLOBALS['__pass'], $GLOBALS['__fail'] );
	return $GLOBALS['__fail'] > 0 ? 1 : 0;
}
