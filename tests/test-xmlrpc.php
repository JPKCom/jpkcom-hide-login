<?php
/**
 * XML-RPC requests that another website makes a visitor's browser send.
 *
 * Up to 1.5.0 five of them closed the login page for the address of the visitor.
 * A process of its own, because XMLRPC_REQUEST is a constant. Run with:
 *
 *     php tests/test-xmlrpc.php
 *
 * @package JPKCom_Hide_Login
 * @since 1.5.1
 */

declare(strict_types=1);

define( 'XMLRPC_REQUEST', true );

require_once __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/../includes/class-ip-manager.php';
require_once __DIR__ . '/../includes/class-login-protection.php';

$ipm  = new JPKCom_Hide_Login_IP_Manager();
$prot = new JPKCom_Hide_Login_Login_Protection( $ipm );

/**
 * Six failed logins the way wp_authenticate() handles them.
 *
 * @return array{refused: bool, unchecked: bool, blocked: bool, counted: bool}
 */
function attack( array $headers, array $options = [], ?callable $filter = null, string $ip = '9.9.9.9' ): array {
	global $prot, $ipm;
	$server = [ 'REMOTE_ADDR' => $ip, 'REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/xmlrpc.php', 'SCRIPT_NAME' => '/xmlrpc.php' ];
	foreach ( $headers as $name => $value ) {
		$server[ 'HTTP_' . strtoupper( strtr( $name, '-', '_' ) ) ] = $value;
	}
	reset_state( $server, $options );
	if ( $filter ) {
		add_filter( 'jpkcom_hide_login_foreign_xmlrpc', $filter );
	}
	$first = null;
	for ( $i = 0; $i < 6; $i++ ) {
		$user    = $prot->skip_password_check( null );
		$first ??= [ is_wp_error( $user ), in_array( 'authenticate', $GLOBALS['__removed_all'], true ) ];
		$prot->handle_failed_login( 'admin', is_wp_error( $user ) ? $user : new WP_Error( 'incorrect_password', 'nope' ) );
	}
	return [
		'refused'   => $first[0],
		'unchecked' => $first[1],
		'blocked'   => $ipm->is_ip_blocked( $ip ),
		'counted'   => [] !== $GLOBALS['__transients'],
	];
}

const REFUSED = [ 'refused' => true, 'unchecked' => true, 'blocked' => false, 'counted' => false ];
const AS_EVER = [ 'refused' => false, 'unchecked' => false, 'blocked' => true, 'counted' => true ];

section( 'Another website: no password is checked and nothing is counted' );
foreach ( [
	'a page on another domain'                              => [ 'Sec-Fetch-Site' => 'cross-site', 'Origin' => 'https://evil.example' ],
	'without Origin'                                        => [ 'Sec-Fetch-Site' => 'cross-site' ],
	'a neighbour on a subdomain'                            => [ 'Sec-Fetch-Site' => 'same-site', 'Origin' => 'https://evil.example.test' ],
	'the same without Origin'                               => [ 'Sec-Fetch-Site' => 'same-site' ],
	'spelled differently'                                   => [ 'Sec-Fetch-Site' => ' Cross-Site ' ],
	'the browser has the last word, not Origin'             => [ 'Sec-Fetch-Site' => 'cross-site', 'Origin' => 'https://example.test' ],
	'no HTTPS or an old browser: Origin alone'              => [ 'Origin' => 'http://evil.example' ],
	'a page that hides its origin (sandbox, no-referrer)'   => [ 'Origin' => 'null' ],
	'a domain that only starts like the own one'            => [ 'Origin' => 'https://example.test.evil.example' ],
	'the own domain as user name'                           => [ 'Origin' => 'https://example.test@evil.example' ],
	'an Origin that is no address'                          => [ 'Origin' => 'https://' ],
	'an unknown value of Sec-Fetch-Site: Origin decides'    => [ 'Sec-Fetch-Site' => 'new-value', 'Origin' => 'https://evil.example' ],
] as $name => $headers ) {
	$r = attack( $headers );
	chk( $name, REFUSED === $r, (string) json_encode( $r ) );
}
$r = attack( [ 'Sec-Fetch-Site' => 'cross-site' ], [ 'jpkcom_hide_login_xmlrpc_app_passwords_only' => 1 ] );
chk( 'also when only application passwords are accepted', REFUSED === $r, (string) json_encode( $r ) );
$r = attack( [ 'Sec-Fetch-Site' => 'cross-site' ], [ 'jpkcom_hide_login_ip_whitelist' => [ '9.9.9.9' ] ] );
chk( 'also from a whitelisted address', REFUSED === $r, (string) json_encode( $r ) );

section( 'Everything else is checked and counted as ever' );
foreach ( [
	'an app or a server (Jetpack, scripts): no header at all' => [],
	'empty headers'                                         => [ 'Sec-Fetch-Site' => '', 'Origin' => '' ],
	'a page of the own site'                                => [ 'Sec-Fetch-Site' => 'same-origin', 'Origin' => 'https://example.test' ],
	'the own site under another name than WordPress knows'  => [ 'Sec-Fetch-Site' => 'same-origin', 'Origin' => 'https://proxy.internal' ],
	'called up by the visitor, or an extension'             => [ 'Sec-Fetch-Site' => 'none' ],
	'Origin alone: the own site'                            => [ 'Origin' => 'http://EXAMPLE.test:8080' ],
	'an app that names itself in Origin'                    => [ 'Sec-Fetch-Site' => 'cross-site', 'Origin' => 'capacitor://localhost' ],
	'the same without Sec-Fetch-Site'                       => [ 'Origin' => 'moz-extension://0a1b' ],
] as $name => $headers ) {
	$r = attack( $headers );
	chk( $name, AS_EVER === $r, (string) json_encode( $r ) );
}
$r = attack( [ 'Origin' => 'https://core.example.net' ], [ 'siteurl' => 'https://core.example.net/wp' ] );
chk( 'the address of WordPress counts as own as well', AS_EVER === $r, (string) json_encode( $r ) );

section( 'The filter' );
$r = attack( [ 'Sec-Fetch-Site' => 'cross-site', 'Origin' => 'https://app.example' ], [], fn( $foreign ) => false );
chk( 'an own app on another domain can be let in, and is counted', AS_EVER === $r, (string) json_encode( $r ) );
$r = attack( [], [], fn( $foreign ) => 1 );
chk( 'a filter that returns no boolean does no harm', REFUSED === $r, (string) json_encode( $r ) );

section( 'A blocked address stays blocked' );
reset_state( [ 'REMOTE_ADDR' => '9.9.9.9', 'HTTP_SEC_FETCH_SITE' => 'cross-site' ] );
$ipm->block_ip( '9.9.9.9', 600 );
chk( 'these headers do not help it', is_wp_error( $prot->skip_password_check( null ) ) && is_wp_error( $prot->check_login_attempts( new WP_User( 'admin' ), 'admin' ) ) );

exit( summary() );
