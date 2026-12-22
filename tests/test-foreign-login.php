<?php
/**
 * Logins that another website makes a visitor's browser send.
 *
 * Up to 1.5.0 five of them closed the login page for the address of the visitor.
 * They have a counter of their own now, which refuses nothing but such logins.
 * XML-RPC is a different matter, see test-xmlrpc.php. Run with:
 *
 *     php tests/test-foreign-login.php
 *
 * @package JPKCom_Hide_Login
 * @since 1.5.1
 */

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/../includes/class-ip-manager.php';
require_once __DIR__ . '/../includes/class-login-protection.php';

$ipm  = new JPKCom_Hide_Login_IP_Manager();
$prot = new JPKCom_Hide_Login_Login_Protection( $ipm );

const IP      = '9.9.9.9';
const FOREIGN = [ 'HTTP_SEC_FETCH_SITE' => 'cross-site', 'HTTP_ORIGIN' => 'https://evil.example' ];
const OWN     = [ 'HTTP_SEC_FETCH_SITE' => 'same-origin', 'HTTP_ORIGIN' => 'https://example.test' ];
const RIGHT   = 'right';

/** What a login ended with, and whether core looked at the password. */
final class Outcome {
	public function __construct( public string $result, public bool $checked, public string $text ) {}
}

/** Send the following requests with these headers. */
function as_sent( array $headers, string $ip = IP, string $method = 'POST' ): void {
	unset( $_SERVER['HTTP_SEC_FETCH_SITE'], $_SERVER['HTTP_ORIGIN'] );
	$_SERVER = [ 'REMOTE_ADDR' => $ip, 'REQUEST_METHOD' => $method ] + $headers + $_SERVER;
}

/** One login the way wp_authenticate() and wp_signon() handle it. */
function login( array $headers, string $pass, string $user = 'admin', string $ip = IP ): Outcome {
	global $prot;
	as_sent( $headers, $ip );
	$GLOBALS['__removed'] = [];
	$result               = $prot->skip_password_check( null, $user, $pass );
	$checked              = ! in_array( 'wp_authenticate_username_password', $GLOBALS['__removed'], true );
	if ( $checked && ! is_wp_error( $result ) ) {
		$result = match ( true ) {
			'' === $user && '' === $pass => new WP_Error( 'empty_username', 'empty' ),
			'' === $pass                 => new WP_Error( 'empty_password', 'empty' ),
			RIGHT === $pass              => new WP_User( $user, $user . '@example.test' ),
			default                      => new WP_Error( 'incorrect_password', 'nope' ),
		};
	}
	$result = $prot->check_login_attempts( $result, $user, $pass ) ?? new WP_Error( 'authentication_failed', 'failed' );
	if ( $result instanceof WP_User ) {
		$prot->clear_login_attempts( $user, $result );
		return new Outcome( 'in', $checked, '' );
	}
	if ( ! in_array( $result->get_error_code(), [ 'empty_username', 'empty_password' ], true ) ) {
		$prot->handle_failed_login( $user, $result );
	}
	return new Outcome( $result->get_error_code(), $checked, implode( ' ', array_merge( ...array_values( $result->errors ) ) ) );
}

/** The same wrong login several times. */
function fail( array $headers, int $times, string $user = 'admin', string $ip = IP ): ?Outcome {
	for ( $i = 0; $i < $times; $i++ ) {
		$last = login( $headers, 'wrong', $user, $ip );
	}
	return $last ?? null;
}

/** The block, or the refusal of foreign logins, ends. The history stays. */
function wait_for_end( int $seconds ): void {
	foreach ( $GLOBALS['__transients'] as $name => &$value ) {
		foreach ( [ 'end', 'expiry', 'until', 'at' ] as $key ) {
			if ( is_array( $value ) && isset( $value[ $key ] ) ) {
				$value[ $key ] -= $seconds;
			}
		}
		if ( is_int( $value ) && $value > 1e9 ) {
			$value -= $seconds;
		}
	}
}

function fired( string $tag ): int { return count( array_filter( $GLOBALS['__actions'], static fn( $a ) => $tag === $a[0] ) ); }

const BLOCKED = 'jpkcom_hide_login_blocked';

section( 'The visitor of a malicious website' );
foreach ( [
	'a page on another domain'                            => FOREIGN,
	'without Origin'                                      => [ 'HTTP_SEC_FETCH_SITE' => 'cross-site' ],
	'a neighbour on a subdomain'                          => [ 'HTTP_SEC_FETCH_SITE' => 'same-site', 'HTTP_ORIGIN' => 'https://evil.example.test' ],
	'no HTTPS or an old browser: Origin alone'            => [ 'HTTP_ORIGIN' => 'http://evil.example' ],
	'a page that hides its origin (sandbox, no-referrer)' => [ 'HTTP_ORIGIN' => 'null' ],
] as $name => $headers ) {
	reset_state();
	fail( $headers, 9 );
	$same = login( $headers, RIGHT );
	chk( "{$name}: the login page stays open", 'in' === login( OWN, RIGHT )->result && 'in' === login( [], RIGHT )->result && ! $ipm->is_ip_blocked( IP ) );
	chk( "{$name}: such logins are refused", BLOCKED === $same->result, $same->result );
}
reset_state();
fail( FOREIGN, 9 );
fail( OWN, 4 );
chk( 'nor does it use up the attempts of the visitor', 'in' === login( OWN, RIGHT )->result );

section( 'The owner logs in from another domain' );
reset_state();
chk( 'the right password works', 'in' === login( FOREIGN, RIGHT )->result );
$hint = fail( FOREIGN, 4 );
chk( 'four typing errors do no harm', 'in' === login( FOREIGN, RIGHT )->result );
chk( 'and the hint counts down as ever', str_contains( $hint->text, '1 login attempt remaining.' ), $hint->text );

section( 'Too many foreign failures' );
reset_state();
$fifth = fail( FOREIGN, 5 );
$right = login( FOREIGN, RIGHT );
$wrong = login( FOREIGN, 'wrong' );
chk( 'the fifth one says so', str_contains( $fifth->text, 'Too many failed login attempts. Please try again in 10 minutes.' ), $fifth->text );
chk( 'then right and wrong are answered alike', $right == $wrong && BLOCKED === $right->result );
chk( 'without looking at the password', ! $right->checked );
reset_state();
fail( [], 5 );
chk( 'in the words of a normal block', login( [], RIGHT )->text === $right->text, $right->text );
reset_state();
fail( FOREIGN, 5 );
as_sent( FOREIGN );
chk( 'the refusal is enforced at 30, not only at 1', is_wp_error( $prot->check_login_attempts( new WP_User( 'admin' ), 'admin', RIGHT ) ) );
chk( 'and applies to the result of a directory service', BLOCKED === $prot->check_login_attempts( new WP_User( 'ldap' ) )->get_error_code() );
chk( 'other addresses are not affected', 'in' === login( FOREIGN, RIGHT, 'admin', '8.8.8.8' )->result );
as_sent( FOREIGN, IP, 'GET' );
$GLOBALS['__removed'] = [];
$prot->skip_password_check( null, '', '' );
$empty = new WP_Error( 'empty_username', 'empty' );
$empty->add( 'empty_password', 'empty' );
chk( 'following a link to the login page shows no error', [] === $GLOBALS['__removed'] && $empty === $prot->check_login_attempts( $empty, '', '' ) );
chk( 'but whoever is let in without a user name by a plugin is refused as well', is_wp_error( $prot->check_login_attempts( new WP_User( 'sso' ), '', '' ) ) );
chk( 'and a secret of a plugin cannot be tried out this way', BLOCKED === $prot->check_login_attempts( new WP_Error( 'wrong_token', 'x' ), '', '' )->get_error_code() );

section( 'Not a way around the protection' );
reset_state();
$checked = 0;
for ( $i = 0; $i < 30; $i++ ) {
	$checked += (int) login( FOREIGN, 'wrong' )->checked + (int) login( [], 'wrong' )->checked;
}
chk( 'whoever sends both kinds gets one more budget of the same size', 10 === $checked, (string) $checked );
reset_state();
foreach ( [ 600, 3600, 86400, 86400 ] as $n => $seconds ) {
	fail( FOREIGN, 5, "user{$n}" );
	wait_for_end( $seconds - 60 );
	$before = login( FOREIGN, RIGHT )->result;
	wait_for_end( 61 );
	chk( 'refusal ' . ( $n + 1 ) . " lasts {$seconds} s", BLOCKED === $before && 'in' === login( FOREIGN, RIGHT, 'visitor' )->result, $before );
}
fail( OWN, 5, 'other' );
$block = $ipm->get_block( IP );
chk( 'and does not make the first normal block a long one', 600 === ( $block['expiry'] ?? 0 ) - ( $block['blocked_at'] ?? 0 ), (string) json_encode( $block ) );
reset_state();
fail( [], 5 );
wait_for_end( 601 );
fail( FOREIGN, 5 );
chk( 'nor the other way round', str_contains( login( FOREIGN, 'wrong' )->text, 'in 10 minutes' ) );
reset_state();
fail( FOREIGN, 5 );
$before = $GLOBALS['__transients'];
fail( FOREIGN, 9 );
chk( 'refused attempts change nothing, so waiting helps', $before === $GLOBALS['__transients'] );
wait_for_end( 601 );
fail( FOREIGN, 1 );
chk( 'and the first typo afterwards does not renew the refusal', 'in' === login( FOREIGN, RIGHT )->result );
reset_state();
fail( FOREIGN, 4 );
wait_for_end( 901 );
fail( FOREIGN, 4 );
chk( 'the window is the same', 'in' === login( FOREIGN, RIGHT )->result );
reset_state();
fail( [], 5 );
$r = login( FOREIGN, RIGHT );
chk( 'a normal block refuses foreign logins as well', BLOCKED === $r->result && ! $r->checked );
$before = $GLOBALS['__transients'];
fail( FOREIGN, 9 );
chk( 'which are not counted meanwhile', $before === $GLOBALS['__transients'] );
reset_state();
for ( $n = 1; $n <= 10; $n++ ) {
	fail( FOREIGN, 2, 'admin', "8.8.8.{$n}" );
}
chk( 'they count for the account', 1 === fired( 'jpkcom_hide_login_account_under_attack' ) );
fail( FOREIGN, 2, 'admin', '8.8.9.1' );
chk( 'which lowers the limit for foreign logins', BLOCKED === login( FOREIGN, RIGHT, 'admin', '8.8.9.1' )->result );
fail( [], 2, 'admin', '8.8.9.2' );
chk( 'and for normal ones', $ipm->is_ip_blocked( '8.8.9.2' ) );

section( 'Other software and the owner' );
reset_state( [], [ 'jpkcom_hide_login_notify' => 1 ] );
for ( $n = 0; $n < 3; $n++ ) {
	fail( FOREIGN, 5, "user{$n}" );
	wait_for_end( 90000 );
}
chk( 'no firewall hears of it: it would lock out the visitor', 0 === fired( 'jpkcom_hide_login_ip_blocked' ) && 0 === fired( 'jpkcom_hide_login_failed_login' ) );
chk( 'no mail says that the address is blocked', [] === $GLOBALS['__mails'] );
reset_state();
fail( FOREIGN, 5 );
chk( 'it is no entry in the list of blocks', [] === $ipm->get_blocked_ips() );
chk( 'neither address nor name is stored', [] !== $GLOBALS['__transients'] && ! preg_match( '/9\.9\.9\.9|admin/', json_encode( $GLOBALS['__transients'] ) ) );
$stored = $GLOBALS['__transients'];
chk( 'unblocking the address lifts it, and says so', $prot->unblock( IP ) && 'in' === login( FOREIGN, RIGHT )->result );
chk( 'nothing is left of it', [] === array_filter( array_keys( $GLOBALS['__transients'] ), static fn( $n ) => str_contains( $n, $ipm->hash_ip( IP ) ) ), implode( ' ', array_keys( $GLOBALS['__transients'] ) ) );
chk( 'the second time there is nothing to lift', ! $prot->unblock( IP ) );
$GLOBALS['__transients'] = $stored;
$ipm->clear_all_blocks();
chk( 'so does clearing all blocks', 'in' === login( FOREIGN, RIGHT )->result );

section( 'A successful login' );
foreach ( [ 'normal' => OWN, 'foreign' => FOREIGN ] as $name => $headers ) {
	reset_state();
	fail( OWN, 3 );
	fail( FOREIGN, 3 );
	fail( FOREIGN, 1, 'other' );
	login( $headers, RIGHT );
	fail( OWN, 4 );
	fail( FOREIGN, 3 );
	$open = 'in' === login( OWN, RIGHT, 'third' )->result && 'in' === login( FOREIGN, RIGHT, 'third' )->result;
	fail( FOREIGN, 1 );
	chk( "{$name}: clears the failures of the account in both counters, and only those", $open && BLOCKED === login( FOREIGN, RIGHT, 'third' )->result );
	reset_state();
	fail( FOREIGN, 5 );
	login( OWN, RIGHT );
	chk( "{$name}: does not lift the refusal", BLOCKED === login( FOREIGN, RIGHT )->result );
}

section( 'Exempt, shared and unknown addresses' );
reset_state( [], [ 'jpkcom_hide_login_ip_whitelist' => [ IP ] ] );
fail( FOREIGN, 9 );
chk( 'whitelisted: neither counted nor refused', 'in' === login( FOREIGN, RIGHT )->result && [] === $GLOBALS['__transients'] );
reset_state();
fail( FOREIGN, 5 );
$GLOBALS['__options']['jpkcom_hide_login_ip_whitelist'] = [ IP ];
chk( 'whitelisted while refused: helps at once', 'in' === login( FOREIGN, RIGHT )->result );
reset_state();
fail( FOREIGN, 9, 'admin', '127.0.0.1' );
chk( 'the server itself: the same', 'in' === login( FOREIGN, RIGHT, 'admin', '127.0.0.1' )->result && [] === $GLOBALS['__transients'] );
reset_state( [ 'HTTP_X_REAL_IP' => '8.8.8.8' ] );
add_filter( 'jpkcom_hide_login_trusted_proxies', fn() => [ '10.0.0.0/8' ] );
fail( FOREIGN, 9, 'admin', '10.0.0.1' );
chk( 'unknown: the same', 'in' === login( FOREIGN, RIGHT, 'admin', '10.0.0.1' )->result && [] === $GLOBALS['__transients'] );
reset_state();
for ( $n = 1; $n <= 10; $n++ ) {
	fail( FOREIGN, 2, 'admin', "8.8.8.{$n}" );
}
fail( FOREIGN, 4, 'admin', '172.70.1.1' );
chk( 'Cloudflare: no stricter limit', 'in' === login( FOREIGN, RIGHT, 'third', '172.70.1.1' )->result );
wait_for_end( 61 );
fail( FOREIGN, 4, 'admin', '172.70.1.1' );
chk( 'and the shorter window', 'in' === login( FOREIGN, RIGHT, 'third', '172.70.1.1' )->result );
reset_state();
for ( $n = 0; $n < 3; $n++ ) {
	fail( FOREIGN, 5, "user{$n}", '172.70.1.1' );
	$text = login( FOREIGN, 'wrong', 'x', '172.70.1.1' )->text;
	wait_for_end( 601 );
}
chk( 'and no escalation', str_contains( $text, 'in 10 minutes' ), $text );
reset_state();
fail( FOREIGN, 3, 'admin', '2001:db8:1:2::1' );
fail( FOREIGN, 2, 'admin', '2001:db8:1:2::2' );
chk( 'IPv6: per /64', BLOCKED === login( FOREIGN, RIGHT, 'admin', '2001:db8:1:2::3' )->result && 'in' === login( FOREIGN, RIGHT, 'admin', '2001:db8:1:3::3' )->result );

section( 'What is not foreign' );
foreach ( [
	'the login page itself'                                => OWN,
	'the own site under another name than WordPress knows' => [ 'HTTP_SEC_FETCH_SITE' => 'same-origin', 'HTTP_ORIGIN' => 'https://proxy.internal' ],
	'Origin alone: the own site'                           => [ 'HTTP_ORIGIN' => 'http://example.test' ],
	'a script without headers'                             => [],
	'an app that names itself in Origin'                   => [ 'HTTP_SEC_FETCH_SITE' => 'cross-site', 'HTTP_ORIGIN' => 'capacitor://localhost' ],
] as $name => $headers ) {
	reset_state();
	fail( $headers, 5 );
	chk( "{$name}: counted as ever", $ipm->is_ip_blocked( IP ) && 1 === fired( 'jpkcom_hide_login_ip_blocked' ) && 5 === fired( 'jpkcom_hide_login_failed_login' ) );
}
reset_state();
add_filter( 'jpkcom_hide_login_foreign_xmlrpc', fn() => true );
fail( [], 5 );
chk( 'the filter for XML-RPC does not concern login forms', $ipm->is_ip_blocked( IP ) );

section( 'Password-reset mails' );
/** Request a reset mail; true if it would be sent. */
function reset_mail( array $headers, int $id, string $ip = IP ): bool {
	global $prot;
	as_sent( $headers, $ip );
	$e = new WP_Error();
	$prot->limit_reset_mails( $e, new WP_User( "user{$id}", "u{$id}@example.test", $id ) );
	return [] === $e->errors;
}
reset_state();
$sent = 0;
for ( $i = 1; $i <= 9; $i++ ) {
	$sent += (int) reset_mail( FOREIGN, $i );
}
chk( 'another website can have five sent', 5 === $sent, (string) $sent );
$sent = 0;
for ( $i = 1; $i <= 9; $i++ ) {
	$sent += (int) reset_mail( OWN, 1 );
}
chk( 'and the visitor still has five of his own', 5 === $sent, (string) $sent );
reset_state();
$sent = 0;
for ( $i = 1; $i <= 30; $i++ ) {
	$sent += (int) reset_mail( 0 === $i % 2 ? FOREIGN : OWN, 1, "8.8.8.{$i}" );
}
chk( 'the limit per account is common to both', 20 === $sent, (string) $sent );

section( 'Foreign argument shapes' );
reset_state();
fail( FOREIGN, 5 );
as_sent( FOREIGN );
chk( 'do no harm', is_wp_error( $prot->check_login_attempts() ) && null === $prot->skip_password_check() && is_wp_error( $prot->check_login_attempts( null, [], 7 ) ) && null === $prot->skip_password_check( null, [], null ) );

exit( summary() );
