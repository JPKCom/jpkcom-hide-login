<?php
/**
 * Client address, whitelist, blocks and failure counting.
 *
 * Every section names the behaviour of 1.2.14 it guards against. Run with:
 *
 *     php tests/test-protection.php
 *
 * @package JPKCom_Hide_Login
 * @since 1.3.0
 */

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/../includes/class-ip-manager.php';
require_once __DIR__ . '/../includes/class-login-protection.php';
require_once __DIR__ . '/../includes/class-health.php';

$ipm  = new JPKCom_Hide_Login_IP_Manager();
$prot = new JPKCom_Hide_Login_Login_Protection( $ipm );

/** Fail a login as a visitor and return the errors the visitor sees. */
function fail_as( string $ip, string $user = 'admin', int $times = 1 ): WP_Error {
	global $prot;
	$_SERVER['REMOTE_ADDR'] = $ip;
	for ( $i = 0; $i < $times; $i++ ) {
		$error = new WP_Error( 'incorrect_password', 'nope' );
		$prot->handle_failed_login( $user, $error );
	}
	return $error;
}

section( 'One address, one spelling' );
foreach ( [
	'2001:DB8:0:0::1'      => '2001:db8::1',
	'::ffff:192.0.2.1'     => '192.0.2.1',
	'192.0.2.1:4711'       => '192.0.2.1',
	'[2001:db8::1]:443'    => '2001:db8::1',
	' "[2001:db8::1]" '    => '2001:db8::1',
	'192.0.2.1, 192.0.2.2' => '',
	'unix:'                => '',
	'999.1.1.1'            => '',
	'192.0.2.1:x'          => '',
	'64:ff9b::808:808'     => '8.8.8.8',
] as $in => $out ) {
	chk( "normalize {$in}", $out === $ipm->normalize_ip( $in ), $ipm->normalize_ip( $in ) );
}
chk( 'an IPv6 client is its /64', '2001:db8:1:2::/64' === $ipm->get_client_key( '2001:db8:1:2:3:4:5:6' ) );
chk( 'a listed range maps to itself', '2001:db8:1:2::/64' === $ipm->get_client_key( '2001:db8:1:2::/64' ) );
chk( 'an IPv4 client is itself', '192.0.2.1' === $ipm->get_client_key( '192.0.2.1' ) );
chk( 'garbage has no key', '' === $ipm->get_client_key( 'x' ) );

section( 'Client address behind proxies' );
reset_state( [ 'REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_FORWARDED_FOR' => '8.8.4.4:1234, 10.0.0.2' ] );
add_filter( 'jpkcom_hide_login_trusted_proxies', fn() => [ '10.0.0.0/8' ] );
chk( 'a port in the chain is dropped', '8.8.4.4' === $ipm->get_current_ip() );
$_SERVER['HTTP_X_FORWARDED_FOR'] = '8.8.4.4, garbage';
chk( 'garbage ends the walk at the proxy', '10.0.0.1' === $ipm->get_current_ip() );
reset_state( [ 'REMOTE_ADDR' => 'unix:', 'HTTP_X_FORWARDED_FOR' => '8.8.4.4' ] );
chk( 'a Unix socket is not trusted by itself', 'unknown' === $ipm->get_current_ip() );
add_filter( 'jpkcom_hide_login_trusted_proxies', fn() => [ 'unix:' ] );
chk( 'but can be declared', '8.8.4.4' === $ipm->get_current_ip() );
reset_state( [ 'REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_FORWARDED_FOR' => '127.0.0.1' ] );
add_filter( 'jpkcom_hide_login_trusted_proxies', fn() => [ '10.0.0.0/8' ] );
chk( 'a forwarded loopback address is not whitelisted', ! $ipm->is_ip_whitelisted( $ipm->get_current_ip() ) );

section( 'The server itself is exempt only without a proxy in between' );
reset_state( [ 'REMOTE_ADDR' => '127.0.0.1' ] );
chk( 'direct request from the server', $ipm->is_ip_whitelisted( '127.0.0.1' ) );
$_SERVER['HTTP_X_FORWARDED_FOR'] = '203.0.113.5';
chk( 'undeclared proxy on the same machine: not whitelisted', ! $ipm->is_ip_whitelisted( '127.0.0.1' ) );
fail_as( '127.0.0.1', 'admin', 20 );
chk( 'and not blocked either, as that would lock out everybody', ! $ipm->is_ip_blocked( '127.0.0.1' ) );
unset( $_SERVER['HTTP_X_FORWARDED_FOR'] );
add_filter( 'jpkcom_hide_login_trust_localhost', fn() => false );
chk( 'can be switched off', ! $ipm->is_ip_whitelisted( '127.0.0.1' ) );
reset_state( [ 'REMOTE_ADDR' => '' ] );
fail_as( '', 'admin', 20 );
chk( 'no address: nothing is blocked', [] === $ipm->get_blocked_ips() );

add_filter( 'jpkcom_hide_login_trust_localhost', fn() => false );
$_SERVER['REMOTE_ADDR'] = '127.0.0.1';
fail_as( '127.0.0.1', 'admin', 5 );
chk( 'without the exemption the own address is counted like any other', $ipm->is_ip_blocked( '127.0.0.1' ) );
$ipm->unblock_ip( '127.0.0.1' );
$_SERVER['HTTP_X_FORWARDED_FOR'] = '9.9.9.9';
fail_as( '127.0.0.1', 'admin', 5 );
chk( 'and no header gets a neighbour on the same server out of that', $ipm->is_ip_blocked( '127.0.0.1' ) );
unset( $_SERVER['HTTP_X_FORWARDED_FOR'] );

section( 'Whitelist' );
reset_state( [], [ 'jpkcom_hide_login_ip_whitelist' => [ '2001:DB8::A', '::ffff:198.51.100.0/120' ] ] );
chk( 'an entry stored in another spelling matches', $ipm->is_ip_whitelisted( '2001:db8::a' ) );
chk( 'a v4-mapped range matches', $ipm->is_ip_whitelisted( '198.51.100.77' ) && ! $ipm->is_ip_whitelisted( '198.51.101.1' ) );
$GLOBALS['__options']['jpkcom_hide_login_ip_whitelist'][] = '64:ff9b::808:0/112';
chk( 'so does a NAT64 range', $ipm->is_ip_whitelisted( '64:ff9b::808:808' ) && ! $ipm->is_ip_whitelisted( '8.9.8.8' ) );
chk( 'and can be removed in any spelling', $ipm->remove_from_whitelist( '2001:db8:0::a' ) && ! $ipm->is_ip_whitelisted( '2001:db8::a' ) );
reset_state();
chk( 'ranges that cover everything are refused', ! $ipm->add_to_whitelist( '0.0.0.0/0' ) && ! $ipm->add_to_whitelist( '::/0' ) && ! $ipm->add_to_whitelist( '1.2.3.4/00' ) && ! $ipm->add_to_whitelist( '::ffff:0:0/96' ) );
chk( 'large ranges are recognised', $ipm->is_broad_range( '0.0.0.0/1' ) && $ipm->is_broad_range( '2000::/3' ) && $ipm->is_broad_range( '::ffff:8.0.0.0/101' ) && ! $ipm->covers_everything( '1.2.3.4/abc' ) && ! $ipm->is_broad_range( '10.0.0.0/8' ) && ! $ipm->is_broad_range( '192.0.2.1' ) );
chk( 'a note is kept with the entry', $ipm->add_to_whitelist( '192.0.2.1', 'Office' ) && [ '192.0.2.1' => 'Office' ] === $ipm->get_whitelist_notes() );
chk( 'adding again adds nothing', $ipm->add_to_whitelist( '::ffff:192.0.2.1' ) && [ '192.0.2.1' ] === $ipm->get_whitelist() );
fail_as( '192.0.2.1', 'admin', 20 );
chk( 'a whitelisted address is never blocked', ! $ipm->is_ip_blocked( '192.0.2.1' ) );
$ipm->remove_from_whitelist( '192.0.2.1' );
chk( 'the note goes with the entry', [] === $ipm->get_whitelist_notes() );

section( 'Blocks' );
reset_state();
$ipm->block_ip( '8.8.8.8', 600 );
$ipm->block_ip( '8.8.4.4', 600 );
chk( 'two blocks do not share storage', $ipm->is_ip_blocked( '8.8.8.8' ) && $ipm->is_ip_blocked( '8.8.4.4' ) && 2 === count( $ipm->get_blocked_ips() ) );
unset( $GLOBALS['__transients']['jpkcom_hide_login_block_index'] );
chk( 'a lost list loses no block', $ipm->is_ip_blocked( '8.8.8.8' ) );
$ipm->clear_all_blocks();
chk( 'clearing lifts even blocks missing in the list', ! $ipm->is_ip_blocked( '8.8.8.8' ) );
$ipm->block_ip( '2001:db8:5:6::1', 600 );
chk( 'the neighbour in the same /64 is blocked', $ipm->is_ip_blocked( '2001:db8:5:6:ffff::1' ) && ! $ipm->is_ip_blocked( '2001:db8:5:7::1' ) );

section( 'Counting failures' );
reset_state();
$e = fail_as( '8.8.8.8', 'admin', 4 );
chk( 'the hint counts this failure already', '1 login attempt remaining.' === ( $e->errors['jpkcom_hide_login_attempts'][0] ?? '' ), json_encode( $e->errors ) );
$e = fail_as( '8.8.8.8' );
chk( 'the fifth failure announces the block', 'Too many failed login attempts. Please try again in 10 minutes.' === ( $e->errors['jpkcom_hide_login_blocked'][0] ?? '' ), json_encode( $e->errors ) );
chk( 'other software hears about it', [ 'jpkcom_hide_login_ip_blocked', '8.8.8.8', 600, 1, 'admin' ] === end( $GLOBALS['__actions'] ) );
$prot->skip_password_check();
chk( 'no password is hashed for a blocked address', in_array( 'wp_authenticate_username_password', $GLOBALS['__removed'], true ) && in_array( 'wp_authenticate_application_password', $GLOBALS['__removed'], true ) );
chk( 'the right password does not help', is_wp_error( $prot->check_login_attempts( new WP_User( 'admin' ), 'admin' ) ) );
$prot->unblock( '8.8.8.8' );
$e = fail_as( '8.8.8.8' );
chk( 'unblocking also resets the counter', ! $ipm->is_ip_blocked( '8.8.8.8' ) && isset( $e->errors['jpkcom_hide_login_attempts'] ) );

reset_state();
fail_as( '8.8.8.8', 'admin', 4 );
$prot->clear_login_attempts( 'mallory', new WP_User( 'mallory', 'm@example.test' ) );
fail_as( '8.8.8.8' );
chk( 'an own login does not clear the failures of another account', $ipm->is_ip_blocked( '8.8.8.8' ) );

reset_state();
fail_as( '8.8.8.8', 'Anna@Example.test', 2 );
fail_as( '8.8.8.8', 'anna', 2 );
$prot->clear_login_attempts( 'anna', new WP_User( 'anna', 'anna@example.test' ) );
fail_as( '8.8.8.8', 'anna', 4 );
chk( 'the own failures are cleared, by name and by address', ! $ipm->is_ip_blocked( '8.8.8.8' ) );
chk( 'the counter stores neither address nor name', ! str_contains( json_encode( $GLOBALS['__transients'] ) ?: '', 'anna' ) && ! str_contains( json_encode( $GLOBALS['__transients'] ) ?: '', '8.8.8.8' ) );

reset_state();
$GLOBALS['__users'] = [ new WP_User( 'boss', 'boss@example.test', 1 ), new WP_User( 'boss@example.test', 'evil@example.test', 2 ) ];
for ( $i = 0; $i < 5; $i++ ) {
	fail_as( '8.8.8.8', 'boss@example.test' );
	$prot->clear_login_attempts( 'boss@example.test', $GLOBALS['__users'][1] );
}
chk( "a user named like someone's e-mail address does not clear that person's failures", $ipm->is_ip_blocked( '8.8.8.8' ) );

reset_state( [], [ 'jpkcom_hide_login_attempt_window' => 100 ] );
fail_as( '8.8.8.8', 'typo', 4 );
foreach ( $GLOBALS['__transients'] as $name => &$value ) {
	if ( str_starts_with( $name, 'jpkcom_hide_login_attempts_' ) ) { $value['end'] -= 60; }
}
unset( $value );
$prot->clear_login_attempts( 'colleague', new WP_User( 'colleague', 'c@example.test', 3 ) );
fail_as( '8.8.4.4' ); // Somebody else.
$left = array_filter( $GLOBALS['__transients'], static fn( $v, $n ) => str_starts_with( $n, 'jpkcom_hide_login_attempts_' ) && $v['end'] < time() + 50, ARRAY_FILTER_USE_BOTH );
chk( "a colleague's login does not prolong old failures", 1 === count( $left ) );
foreach ( $GLOBALS['__transients'] as $name => &$value ) {
	if ( str_starts_with( $name, 'jpkcom_hide_login_attempts_' ) ) { $value['end'] -= 60; }
}
unset( $value );
fail_as( '8.8.8.8', 'typo' );
chk( 'the window ends, whatever happens in between', ! $ipm->is_ip_blocked( '8.8.8.8' ) );
reset_state();
$GLOBALS['__transients'][ 'jpkcom_hide_login_attempts_' . $ipm->hash_ip( '8.8.8.8' ) ] = 4;
fail_as( '8.8.8.8' );
chk( 'a counter of 1.2.x is ignored', ! $ipm->is_ip_blocked( '8.8.8.8' ) );

section( 'Accounts' );
reset_state( [], [ 'jpkcom_hide_login_attempt_window' => 100 ] );
for ( $n = 1; $n <= 30; $n++ ) {
	fail_as( "8.8.8.{$n}", 'admin' );
	foreach ( $GLOBALS['__transients'] as $name => &$value ) { // Ten seconds pass.
		if ( str_starts_with( $name, 'jpkcom_hide_login_account_' ) && is_array( $value ) ) { $value['end'] -= 10; }
	}
	unset( $value );
}
fail_as( '8.8.4.4', 'admin', 2 );
chk( 'slow background noise never makes it an attack', ! $ipm->is_ip_blocked( '8.8.4.4' ) );

section( 'Forged headers behind a declared proxy' );
foreach ( [ '<!--x>', "\xff", '<x', 'foo' ] as $junk ) {
	reset_state( [ 'REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_FORWARDED_FOR' => $junk . ', 8.8.4.4' ] );
	add_filter( 'jpkcom_hide_login_trusted_proxies', fn() => [ '10.0.0.1' ] );
	chk( 'the visitor stays known with ' . json_encode( $junk, JSON_INVALID_UTF8_SUBSTITUTE ), '8.8.4.4' === $ipm->get_current_ip(), $ipm->get_current_ip() );
}

section( 'Addresses that stand for many visitors' );
reset_state( [ 'REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_FORWARDED_FOR' => '9.9.9.9, 172.70.1.1', 'HTTP_CF_CONNECTING_IP' => '9.9.9.9' ] );
add_filter( 'jpkcom_hide_login_trusted_proxies', fn() => [ '10.0.0.1' ] );
chk( 'a Cloudflare server in front of the declared proxy is recognised', '172.70.1.1' === $ipm->get_current_ip() && $ipm->is_shared_address( '172.70.1.1' ) );
reset_state( [ 'REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_FORWARDED_FOR' => '8.8.8.8', 'HTTP_CF_CONNECTING_IP' => '9.9.9.9' ] );
add_filter( 'jpkcom_hide_login_trusted_proxies', fn() => [ '10.0.0.1' ] );
chk( 'behind a declared proxy a forged header changes nothing', ! $ipm->hides_other_visitor( '8.8.8.8' ) );
foreach ( [ '172.70.1.1' => true, '2606:4700::1' => true, '192.168.1.1' => true, '8.8.8.8' => false ] as $address => $many ) {
	chk( "{$address} " . ( $many ? 'may stand' : 'does not stand' ) . ' for many visitors', $many === $ipm->is_shared_address( $address ) );
}
reset_state();
for ( $n = 1; $n <= 10; $n++ ) {
	fail_as( "8.8.8.{$n}", 'admin', 2 );
}
fail_as( '172.70.1.1', 'admin', 2 );
$ends = array_column( array_filter( $GLOBALS['__transients'], static fn( $v, $n ) => str_starts_with( $n, 'jpkcom_hide_login_attempts_' . $ipm->hash_ip( '172.70.1.1' ) ), ARRAY_FILTER_USE_BOTH ), 'end' );
chk( 'Cloudflare: neither the stricter limit nor the longer window', ! $ipm->is_ip_blocked( '172.70.1.1' ) && [] !== $ends && $ends[0] <= time() + 60 );
reset_state( [ 'HTTP_CF_CONNECTING_IP' => '9.9.9.9' ] );
fail_as( '8.8.8.8' );
$ends = array_column( array_filter( $GLOBALS['__transients'], static fn( $v, $n ) => str_starts_with( $n, 'jpkcom_hide_login_attempts_' ), ARRAY_FILTER_USE_BOTH ), 'end' );
chk( 'a forged header does not shorten the window', [] !== $ends && $ends[0] > time() + 800 );
reset_state();
fail_as( '192.168.1.1', 'admin' );
$ends = array_column( array_filter( $GLOBALS['__transients'], static fn( $n ) => str_starts_with( $n, 'jpkcom_hide_login_attempts_' ), ARRAY_FILTER_USE_KEY ), 'end' );
chk( 'the window stays at 60 seconds as before 1.3.0', [] !== $ends && $ends[0] <= time() + 60 );
reset_state( [], [ 'jpkcom_hide_login_attempt_window' => 900 ] );
fail_as( '192.168.1.1', 'admin' );
$ends = array_column( array_filter( $GLOBALS['__transients'], static fn( $n ) => str_starts_with( $n, 'jpkcom_hide_login_attempts_' ), ARRAY_FILTER_USE_KEY ), 'end' );
chk( 'unless the owner has chosen one', [] !== $ends && $ends[0] > time() + 800 );
reset_state();
for ( $n = 1; $n <= 10; $n++ ) {
	fail_as( "8.8.8.{$n}", 'admin', 2 );
}
fail_as( '192.168.1.1', 'admin', 2 );
chk( 'an attacked account does not block them after two failures', ! $ipm->is_ip_blocked( '192.168.1.1' ) );
reset_state( [ 'REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_REAL_IP' => '8.8.8.8' ] );
add_filter( 'jpkcom_hide_login_trusted_proxies', fn() => [ '10.0.0.0/8' ] );
fail_as( '10.0.0.1', 'admin', 9 );
chk( 'a proxy that names the visitor in another header is not blocked for everybody', 'unknown' === $ipm->get_current_ip() && [] === $ipm->get_blocked_ips() );
add_filter( 'jpkcom_hide_login_client_ip_header', fn() => 'CF-Connecting-IP' );
chk( 'but whoever avoids a header the owner has named is counted', '10.0.0.1' === $ipm->get_current_ip() );
$GLOBALS['__filters']['jpkcom_hide_login_client_ip_header'] = [];
unset( $_SERVER['HTTP_X_REAL_IP'] );
chk( 'a direct request from the trusted range is counted', '10.0.0.1' === $ipm->get_current_ip() );
reset_state( [ 'HTTP_CF_CONNECTING_IP' => '93.184.216.34' ] );
for ( $n = 0; $n < 3; $n++ ) {
	fail_as( '172.64.10.10', "user{$n}", 5 );
	$block = $ipm->get_block( '172.64.10.10' );
	$ipm->unblock_ip( '172.64.10.10' );
}
chk( 'no escalation for an undeclared Cloudflare server', 600 === $block['expiry'] - $block['blocked_at'] );

reset_state();
JPKCom_Hide_Login_Settings::get_temp( 'x' );
chk( 'a shared object cache is asked for the current state', in_array( [ 'jpkcom_hide_login_x', 'transient', true ], $GLOBALS['__forced'] ?? [], true ) );

section( 'Repeat offenders' );
reset_state();
foreach ( [ 600, 3600, 86400, 86400 ] as $n => $seconds ) {
	fail_as( '8.8.8.8', "user{$n}", 5 );
	$block = $ipm->get_block( '8.8.8.8' );
	chk( 'block ' . ( $n + 1 ) . " lasts {$seconds} s", null !== $block && $seconds === $block['expiry'] - $block['blocked_at'], json_encode( $block ) );
	$ipm->unblock_ip( '8.8.8.8' ); // Only the block expires, the history stays.
	$strikes = 'jpkcom_hide_login_strikes_' . $ipm->hash_ip( '8.8.8.8' );
	if ( is_array( $GLOBALS['__transients'][ $strikes ] ?? null ) ) { $GLOBALS['__transients'][ $strikes ]['at'] -= $seconds; }
}
reset_state();
for ( $n = 0; $n < 3; $n++ ) {
	fail_as( '192.168.1.1', "user{$n}", 5 );
	$block = $ipm->get_block( '192.168.1.1' );
	$ipm->unblock_ip( '192.168.1.1' );
}
chk( 'no escalation for a non-public address', 600 === $block['expiry'] - $block['blocked_at'] );
reset_state();
fail_as( '8.8.8.8', 'a', 5 );
$ipm->unblock_ip( '8.8.8.8' ); // What a parallel request sees that started earlier.
fail_as( '8.8.8.8', 'b', 5 );
$block = $ipm->get_block( '8.8.8.8' );
chk( 'one burst of parallel guesses is one strike', 600 === $block['expiry'] - $block['blocked_at'] );

section( 'An account attacked from many addresses' );
reset_state( [], [ 'jpkcom_hide_login_notify' => 1 ] );
for ( $n = 1; $n <= 10; $n++ ) {
	fail_as( "8.8.8.{$n}", 'admin', 2 );
}
chk( 'below the threshold nobody is blocked early', ! $ipm->is_ip_blocked( '8.8.8.9' ) );
chk( 'other software hears about it once', 1 === count( array_filter( $GLOBALS['__actions'], static fn( $a ) => 'jpkcom_hide_login_account_under_attack' === $a[0] ) ) );
chk( 'the owner gets one mail, without the login URL', 1 === count( $GLOBALS['__mails'] ) && ! str_contains( implode( $GLOBALS['__mails'][0] ), 'jpkcom-login' ) );
fail_as( '8.8.9.1', 'admin', 2 );
chk( 'then two failures suffice', $ipm->is_ip_blocked( '8.8.9.1' ) );
fail_as( '8.8.9.2', 'other', 2 );
chk( 'for other accounts nothing changes', ! $ipm->is_ip_blocked( '8.8.9.2' ) );
$_SERVER['REMOTE_ADDR'] = '8.8.9.3';
chk( 'the account itself is never locked', 'ok' === $prot->check_login_attempts( 'ok', 'admin' ) );

section( 'Application passwords at the REST API' );
/** Send Basic credentials to the REST API; the error the client gets, or the result so far. */
function rest_as( string $ip, string $user, string $pass, string $code = 'incorrect_password', mixed $result = null ): mixed {
	global $prot;
	$_SERVER = [ 'REMOTE_ADDR' => $ip, 'PHP_AUTH_USER' => $user, 'PHP_AUTH_PW' => $pass ] + $_SERVER;
	$GLOBALS['__doing'] = [ 'rest_authentication_errors', 'determine_current_user' ];
	$error              = new WP_Error( $code, 'nope' );
	$prot->remember_app_password_failure( $error );
	$GLOBALS['__doing'] = [ 'rest_authentication_errors' ];
	return $prot->check_rest_authentication( $result ?? $error );
}
/** Error code of a REST answer. */
function code( mixed $r ): string { return is_wp_error( $r ) ? $r->get_error_code() : ''; }

/** What core does with the right password: the error code if it is refused. */
function right_password( string $ip ): string {
	global $prot;
	$_SERVER['REMOTE_ADDR'] = $ip;
	$GLOBALS['__doing']     = [ 'determine_current_user' ];
	$e                      = new WP_Error();
	$prot->refuse_app_password( $e );
	$GLOBALS['__doing'] = [];
	return $e->get_error_code();
}
const REFUSED = 'jpkcom_hide_login_blocked';

reset_state();
for ( $i = 1; $i <= 30; $i++ ) {
	$r = rest_as( '8.8.8.8', 'staging', 'the-same' );
}
chk( 'the same credentials over and over, as behind a directory password, do not count', 'incorrect_password' === code( $r ) && '' === right_password( '8.8.8.8' ) );
chk( 'neither password nor name nor address is stored', [] !== $GLOBALS['__transients'] && ! preg_match( '/the-same|staging|8\.8\.8\.8/', json_encode( $GLOBALS['__transients'] ) ) );
for ( $i = 1; $i <= 30; $i++ ) {
	rest_as( '8.8.8.8', "colleague{$i}", "own-{$i}" );
}
chk( 'nor do many people with a directory password of their own', '' === right_password( '8.8.8.8' ) );
for ( $i = 1; $i <= 30; $i++ ) {
	rest_as( '8.8.8.8', 'api-client', "signature-{$i}", 'invalid_username' );
}
chk( 'nor credentials for an account that does not exist', '' === right_password( '8.8.8.8' ) );
for ( $i = 1; $i <= 30; $i++ ) {
	rest_as( '8.8.8.8', 'admin', "right-{$i}", 'policy_says_no' );
}
chk( 'nor a right password that a plugin refuses', '' === right_password( '8.8.8.8' ) );

reset_state();
for ( $i = 1; $i <= 5; $i++ ) {
	$r = rest_as( '8.8.8.8', 'admin', "guess-{$i}" );
}
chk( 'the first wrong password of an account is free, four more are within the limit', '' === right_password( '8.8.8.8' ) && 'incorrect_password' === code( $r ) );
$r = rest_as( '8.8.8.8', 'admin', 'guess-6' );
chk( 'after the fifth counted one application passwords are refused', REFUSED === right_password( '8.8.8.8' ) && REFUSED === code( $r ) && 429 === ( $r->data['status'] ?? 0 ), code( $r ) );
chk( 'but the login page stays open: a foreign website can make a browser send such requests', ! $ipm->is_ip_blocked( '8.8.8.8' ) && 'ok' === $prot->check_login_attempts( 'ok', 'admin' ) && [] === $ipm->get_blocked_ips() );
foreach ( [ 'incorrect_password', 'invalid_username', 'application_passwords_disabled_for_user', 'policy_says_no', REFUSED ] as $code ) {
	chk( "while refused, '{$code}' is answered like all others", REFUSED === code( rest_as( '8.8.8.8', 'admin', 'x', $code ) ) );
}
chk( 'other addresses are not refused', '' === right_password( '8.8.4.4' ) );
chk( 'for the block duration, not for the window', abs( max( array_column( $GLOBALS['__transients'], 'until' ) ) - time() - 600 ) < 5 );
$_SERVER = [ 'REMOTE_ADDR' => '8.8.8.8' ] + $_SERVER;
$GLOBALS['__doing'] = [ 'determine_current_user' ];
$prot->remember_app_password_failure( new WP_Error( 'incorrect_password' ) );
$GLOBALS['__doing'] = [];
chk( 'where core goes on as anonymous, so do we', null === $prot->check_rest_authentication( null ) );
$names = $GLOBALS['__transients'];
chk( 'unblocking the address lifts it', $prot->unblock( '8.8.8.8' ) && '' === right_password( '8.8.8.8' ) );
$GLOBALS['__transients'] = $names;
$ipm->clear_all_blocks();
chk( 'so does clearing all blocks', '' === right_password( '8.8.8.8' ) );
$GLOBALS['__options']    = [];
$GLOBALS['__transients'] = $names;
foreach ( $GLOBALS['__transients'] as $n => &$value ) {
	if ( str_contains( $n, 'tried_' ) ) { $value['end'] = $value['until'] = time() - 1; }
}
unset( $value );
chk( 'and it ends by itself', '' === right_password( '8.8.8.8' ) );

reset_state();
fail_as( '8.8.8.8', 'admin', 5 );
chk( 'an address blocked at the login page is refused as well', REFUSED === right_password( '8.8.8.8' ) );
$GLOBALS['__doing'] = [ 'authenticate' ];
$e = new WP_Error();
$prot->refuse_app_password( $e );
chk( 'XML-RPC is left to the block itself', '' === $e->get_error_code() );
reset_state();
fail_as( '172.70.1.1', 'admin', 5 );
chk( 'but not one that stands for many visitors: their integrations kept working in 1.3.0', $ipm->is_ip_blocked( '172.70.1.1' ) && '' === right_password( '172.70.1.1' ) );
for ( $i = 1; $i <= 9; $i++ ) {
	rest_as( '172.70.1.1', 'admin', "guess-{$i}" );
}
chk( 'nor are guesses counted there', '' === right_password( '172.70.1.1' ) );

reset_state();
$GLOBALS['__logged_in'] = true;
for ( $i = 1; $i <= 9; $i++ ) {
	rest_as( '8.8.8.8', 'admin', "real-{$i}" );
}
chk( 'not counted if another plugin accepts the same credentials', '' === right_password( '8.8.8.8' ) );
$GLOBALS['__logged_in'] = false;
for ( $i = 1; $i <= 9; $i++ ) {
	$r = rest_as( '8.8.8.8', 'admin', "real-{$i}", 'incorrect_password', true );
}
chk( 'nor if it reports success itself', '' === right_password( '8.8.8.8' ) && true === $r );

reset_state();
$GLOBALS['__users'] = [ new WP_User( 'admin', 'admin@example.test', 1 ) ];
foreach ( [ 'admin', 'ADMIN', 'admin@example.test', 'admin', 'Admin', 'admin' ] as $i => $spelling ) {
	rest_as( '8.8.8.8', $spelling, "guess-{$i}" );
}
chk( 'all spellings of one account share one free guess', REFUSED === right_password( '8.8.8.8' ) );

reset_state( [ 'HTTP_X_REAL_IP' => '1.1.1.1' ] );
fail_as( '8.8.8.8', 'admin', 5 );
chk( 'a header that names another visitor spares the integrations, but never the login page', '' === right_password( '8.8.8.8' ) && $ipm->is_ip_blocked( '8.8.8.8' ) );

$prot = new JPKCom_Hide_Login_Login_Protection( $ipm );
reset_state( [ 'PHP_AUTH_USER' => 'admin', 'REMOTE_ADDR' => '8.8.8.8' ] );
for ( $i = 1; $i <= 9; $i++ ) { // XML-RPC checks in `authenticate`.
	$_SERVER['PHP_AUTH_PW'] = "guess-{$i}";
	$GLOBALS['__doing']     = [ 'authenticate' ];
	$prot->remember_app_password_failure( new WP_Error( 'incorrect_password' ) );
	$GLOBALS['__doing']     = [];
	$prot->check_rest_authentication( null );
}
chk( 'a check within authenticate is not counted here', [] === $GLOBALS['__transients'] );
reset_state( [], [ 'jpkcom_hide_login_ip_whitelist' => [ '8.8.8.8' ] ] );
for ( $i = 1; $i <= 9; $i++ ) {
	rest_as( '8.8.8.8', 'admin', "guess-{$i}" );
}
chk( 'a whitelisted address is neither refused nor recorded', '' === right_password( '8.8.8.8' ) && [] === $GLOBALS['__transients'] );
reset_state( [ 'REMOTE_ADDR' => '8.8.8.8' ] );
$GLOBALS['__doing'] = [ 'determine_current_user' ];
$prot->remember_app_password_failure( new WP_Error( 'incorrect_password' ) );
$GLOBALS['__doing'] = [];
chk( 'a request without credentials passes unchanged', null === $prot->check_rest_authentication( null ) && [] === $GLOBALS['__transients'] );
chk( 'foreign argument shapes do no harm', ( static function () use ( $prot ): bool {
	$prot->remember_app_password_failure();
	$prot->refuse_app_password( 'x' );
	return 'x' === $prot->check_rest_authentication( 'x' );
} )() );

section( 'Cleaning up' );
reset_state();
$GLOBALS['__cron'] = [ 'jpkcom_hide_login_cleanup_attempts' => 'daily' ];
JPKCom_Hide_Login_Login_Protection::schedule_cleanup();
chk( 'the daily event of 1.3.0 becomes an hourly one', 'hourly' === $GLOBALS['__cron']['jpkcom_hide_login_cleanup_attempts'] );
$GLOBALS['wpdb'] = new class() {
	public string $options = 'wp_options';
	public function esc_like( $s ) { return $s; }
	public function prepare( $q ) { return $q; }
	public function get_col() { return []; }
};
$ipm->block_ip( '8.8.8.8', 600 );
$ipm->block_ip( '8.8.4.4', 86400 );
$GLOBALS['__transients']['jpkcom_hide_login_block_index'][ $ipm->hash_ip( '8.8.8.8' ) ]['expiry'] = time() - 1;
$GLOBALS['__cron'] = [ 'jpkcom_hide_login_cleanup_attempts' => 'daily' ];
$prot->cleanup_expired_attempts();
$index = json_encode( $GLOBALS['__transients']['jpkcom_hide_login_block_index'] );
chk( 'an expired block leaves the list while a longer one lasts', ! str_contains( $index, '8.8.8.8' ) && str_contains( $index, '8.8.4.4' ), $index );
chk( 'the cleanup itself moves to the hourly event', 'hourly' === $GLOBALS['__cron']['jpkcom_hide_login_cleanup_attempts'] );

section( 'Password-reset mails' );
/** Request a reset mail for an account; true if it would be sent. */
function reset_mail( string $ip, int $id ): bool {
	global $prot;
	$_SERVER['REMOTE_ADDR'] = $ip;
	$e                      = new WP_Error();
	$prot->limit_reset_mails( $e, new WP_User( "user{$id}", "u{$id}@example.test", $id ) );
	return [] === $e->errors;
}
reset_state();
for ( $i = 1; $i <= 5; $i++ ) {
	$sent = reset_mail( '8.8.8.8', 1 );
}
chk( 'five per address, then none', $sent && ! reset_mail( '8.8.8.8', 1 ) );
chk( 'the owner can still reset from elsewhere', reset_mail( '8.8.4.4', 1 ) );
$rows = count( $GLOBALS['__transients'] );
for ( $i = 10; $i <= 40; $i++ ) {
	reset_mail( '8.8.8.8', $i );
}
chk( 'a refused address stores nothing more', $rows === count( $GLOBALS['__transients'] ) );
reset_state();
for ( $i = 1; $i <= 20; $i++ ) {
	$sent = reset_mail( "8.8.8.{$i}", 1 );
}
chk( 'twenty per account, then none', $sent && ! reset_mail( '8.8.8.21', 1 ) && reset_mail( '8.8.8.22', 2 ) );
reset_state();
fail_as( '8.8.8.8', 'admin', 5 );
chk( 'a blocked address may still ask for a reset', reset_mail( '8.8.8.8', 1 ) );
$GLOBALS['__caps'] = [ 'edit_users' ];
for ( $i = 1; $i <= 9; $i++ ) {
	$sent = reset_mail( '8.8.8.8', 1 );
}
chk( 'administrators are not limited', $sent );
reset_state( [], [ 'jpkcom_hide_login_limit_reset_mails' => 0 ] );
for ( $i = 1; $i <= 9; $i++ ) {
	$sent = reset_mail( '8.8.8.8', 1 );
}
chk( 'can be switched off', $sent );

section( 'Warnings about the visitor address' );
$health = new JPKCom_Hide_Login_Health( $ipm );
foreach ( [
	// [ expected problem, trusted proxies, REMOTE_ADDR, headers ]
	'direct visitor'                                => [ '', [], '9.9.9.9', [] ],
	'visitor behind a company proxy'                => [ '', [], '9.9.9.9', [ 'X_FORWARDED_FOR' => '192.168.5.5' ] ],
	'undeclared local proxy'                        => [ 'proxy', [], '127.0.0.1', [ 'X_FORWARDED_FOR' => '9.9.9.9' ] ],
	'undeclared container router'                   => [ 'proxy', [], '172.18.0.1', [] ],
	'undeclared Cloudflare'                         => [ 'proxy', [], '172.64.1.1', [ 'CF_CONNECTING_IP' => '9.9.9.9', 'X_FORWARDED_FOR' => '9.9.9.9' ] ],
	'undeclared Cloudflare, nginx, Apache'          => [ 'proxy', [], '172.64.1.1', [ 'CF_CONNECTING_IP' => '9.9.9.9', 'X_REAL_IP' => '172.64.1.1', 'X_FORWARDED_FOR' => '9.9.9.9, 172.64.1.1' ] ],
	'web server resolves Cloudflare'                => [ '', [], '9.9.9.9', [ 'CF_CONNECTING_IP' => '9.9.9.9' ] ],
	'the same, with the constant defined as well'   => [ '', [ '172.64.0.0/13' ], '9.9.9.9', [ 'CF_CONNECTING_IP' => '9.9.9.9', 'X_FORWARDED_FOR' => '9.9.9.9' ] ],
	'Plesk: nginx and Apache with mod_remoteip'     => [ '', [], '9.9.9.9', [ 'X_REAL_IP' => '9.9.9.9' ] ],
	'declared Cloudflare'                           => [ '', [ '172.64.0.0/13' ], '172.64.1.1', [ 'CF_CONNECTING_IP' => '9.9.9.9', 'X_FORWARDED_FOR' => '9.9.9.9' ] ],
	'declared proxy'                                => [ '', [ '10.0.0.1' ], '10.0.0.1', [ 'X_FORWARDED_FOR' => '9.9.9.9' ] ],
	'declared proxy, visitor in the own network'    => [ '', [ '10.0.0.1' ], '10.0.0.1', [ 'X_FORWARDED_FOR' => '192.168.1.20' ] ],
	'declared proxy that names nobody'              => [ 'header', [ '127.0.0.1' ], '127.0.0.1', [] ],
	'declared proxy with another header'            => [ 'header', [ '10.0.0.1' ], '10.0.0.1', [ 'X_REAL_IP' => '9.9.9.9' ] ],
	'a second, undeclared proxy'                    => [ 'header', [ '10.0.0.1' ], '10.0.0.1', [ 'X_FORWARDED_FOR' => '9.9.9.9, 10.0.0.7' ] ],
	'declared proxy behind an undeclared Cloudflare' => [ 'header', [ '10.0.0.1' ], '10.0.0.1', [ 'CF_CONNECTING_IP' => '9.9.9.9', 'X_FORWARDED_FOR' => '9.9.9.9, 172.64.1.1' ] ],
] as $name => [ $expected, $trusted, $remote, $headers ] ) {
	$server = [ 'REMOTE_ADDR' => $remote ];
	foreach ( $headers as $h => $v ) {
		$server[ 'HTTP_' . $h ] = $v;
	}
	reset_state( $server );
	add_filter( 'jpkcom_hide_login_trusted_proxies', fn() => $trusted );
	$found = $health->client_problem()['id'] ?? '';
	chk( $name . ( '' === $expected ? ': no warning' : ': warning' ), $expected === $found, "got '{$found}'" );
}

section( 'A hint where only X-Forwarded-For differs' );
foreach ( [
	// [ hint expected, trusted proxies, REMOTE_ADDR, headers ]
	'a public address behind another one'       => [ true, [], '8.8.8.8', [ 'X_FORWARDED_FOR' => '9.9.9.9' ] ],
	'direct visitor'                            => [ false, [], '9.9.9.9', [] ],
	'visitor behind a company proxy'            => [ false, [], '9.9.9.9', [ 'X_FORWARDED_FOR' => '192.168.5.5' ] ],
	'web server has restored the address'       => [ false, [], '9.9.9.9', [ 'X_FORWARDED_FOR' => '9.9.9.9' ] ],
	'the same, stated in X-Real-IP'             => [ false, [], '9.9.9.9', [ 'X_FORWARDED_FOR' => '8.8.8.8', 'X_REAL_IP' => '9.9.9.9' ] ],
	'web server resolves Cloudflare'            => [ false, [], '9.9.9.9', [ 'X_FORWARDED_FOR' => '8.8.8.8', 'CF_CONNECTING_IP' => '9.9.9.9' ] ],
	'undeclared container router (has a warning)' => [ false, [], '172.18.0.1', [ 'X_FORWARDED_FOR' => '9.9.9.9' ] ],
	'declared proxy'                            => [ false, [ '8.8.8.8' ], '8.8.8.8', [ 'X_FORWARDED_FOR' => '9.9.9.9' ] ],
] as $name => [ $expected, $trusted, $remote, $headers ] ) {
	$server = [ 'REMOTE_ADDR' => $remote ];
	foreach ( $headers as $h => $v ) {
		$server[ 'HTTP_' . $h ] = $v;
	}
	reset_state( $server );
	add_filter( 'jpkcom_hide_login_trusted_proxies', fn() => $trusted );
	$hint = $health->forwarding_hint();
	chk( $name . ( $expected ? ': hint' : ': no hint' ), $expected === ( '' !== $hint ), $hint );
}
reset_state( [ 'REMOTE_ADDR' => '8.8.8.8', 'HTTP_X_FORWARDED_FOR' => '9.9.9.9' ] );
chk( 'a hint is no warning, as anybody can send the header', null === $health->client_problem() );

section( 'Settings' );
reset_state( [], [ 'jpkcom_hide_login_max_attempts' => '0', 'jpkcom_hide_login_block_duration' => 'x', 'jpkcom_hide_login_attempt_window' => '120' ] );
chk( 'unusable stored values fall back to the default', 5 === $prot->get_max_attempts() && 600 === $prot->get_block_duration() );
chk( 'a stored window is kept, the default is 15 minutes', 120 === $prot->get_attempt_window() && 900 === JPKCom_Hide_Login_Settings::DEFAULTS['attempt_window'] );

// PHP without mbstring: WordPress works there, so the plugin has to as well.
if ( function_exists( 'mb_strtolower' ) ) {
	section( 'Without mbstring' );
	exec( escapeshellarg( PHP_BINARY ) . ' -d disable_functions=mb_strtolower ' . escapeshellarg( __FILE__ ) . ' 2>&1', $out, $status );
	chk( 'everything above holds', 0 === $status, implode( ' ', array_slice( $out, -3 ) ) );
}

exit( summary() );
