<?php
/**
 * Routing and URLs of the masked login page.
 *
 * Every section names the behaviour of 1.2.14 it guards against. Run with:
 *
 *     php tests/test-mask.php
 *
 * @package JPKCom_Hide_Login
 * @since 1.3.0
 */

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/../includes/class-ip-manager.php';
require_once __DIR__ . '/../includes/class-health.php';
require_once __DIR__ . '/../includes/class-mask-login.php';

$mask = new JPKCom_Hide_Login_Mask_Login( new JPKCom_Hide_Login_IP_Manager() );

/** Whether a request is recognised as the masked login page. */
function is_login( string $uri, string $slug = 'tuer', string $home = 'https://example.test' ): bool {
	global $mask;
	reset_state(
		[ 'REQUEST_URI' => $uri, 'QUERY_STRING' => (string) ( explode( '?', $uri, 2 )[1] ?? '' ) ],
		[ 'jpkcom_hide_login_slug' => $slug, 'home' => $home ]
	);
	return ( new ReflectionMethod( $mask, 'matches_login_url' ) )->invoke( $mask );
}

/** Whether a request is answered as blocked. */
function denied( string $uri, string $script, array $get = [], ?array $post = null, array $options = [] ): bool {
	global $mask;
	reset_state( [ 'REQUEST_URI' => $uri, 'SCRIPT_NAME' => $script, 'REQUEST_METHOD' => null === $post ? 'GET' : 'POST' ], $options );
	$_GET     = $get;
	$_POST    = $post ?? [];
	$_REQUEST = array_merge( $_GET, $_POST );
	try {
		$mask->handle_login_request();
		return false;
	} catch ( RuntimeException $e ) {
		return true;
	}
}

section( 'The login page is found in every layout' );
chk( '/tuer', is_login( '/tuer' ) );
chk( '/tuer/?action=lostpassword', is_login( '/tuer/?action=lostpassword' ) );
chk( '/?tuer (plain permalinks)', is_login( '/?tuer' ) );
chk( '/?tuer=&wp_lang=de_DE (language form)', is_login( '/?tuer=&wp_lang=de_DE' ) );
chk( '/index.php/tuer/', is_login( '/index.php/tuer/' ) );
chk( 'WordPress in a subdirectory', is_login( '/blog/tuer/', 'tuer', 'https://example.test/blog' ) );
chk( 'subdirectory with /?tuer', is_login( '/blog/?tuer', 'tuer', 'https://example.test/blog' ) );
chk( 'a percent-encoded slug stored by 1.2.x', is_login( '/m%C3%BCller/', 'm%c3%bcller' ) );
foreach ( [ '/', '/tuer/x/', '/x/tuer/', '/?x=tuer', '/?tuer=1', '/?x&tuer', '/tuer2', '/seite/?tuer' ] as $uri ) {
	chk( "not {$uri}", ! is_login( $uri ) );
}
chk( 'not the slug above the home path', ! is_login( '/blog/', 'blog', 'https://example.test/blog' ) );

section( 'One query parameter does not open wp-login.php' );
chk( '?wc-ajax=1', denied( '/wp-login.php?wc-ajax=1', '/wp-login.php', [ 'wc-ajax' => '1' ] ) );
chk( 'wp-admin with ?wc-ajax=1', denied( '/wp-admin/?wc-ajax=1', '/wp-admin/index.php', [ 'wc-ajax' => '1' ] ) );
chk( 'wp-register.php', denied( '/wp-register.php', '/index.php' ) );
chk( 'upper case on a case-insensitive file system', denied( '/WP-LOGIN.PHP', '/WP-LOGIN.PHP' ) );
chk( 'wp-admin of core in its own directory', denied( '/wp/wp-admin/', '/wp/wp-admin/index.php' ) );
foreach ( [ '%C2%A0', ',', '%20', '!', '.', '%C2%A0/' ] as $tail ) {
	chk( "wp-register.php{$tail}, which core's redirect would clean up", denied( "/wp-register.php{$tail}?robots=1", '/index.php' ) );
}
chk( 'path info does not pass for admin-ajax.php (nginx)', denied( '/wp-login.php/admin-ajax.php', '/wp-login.php/admin-ajax.php' ) );
chk( 'admin-ajax.php itself with path info', ! denied( '/wp-admin/admin-ajax.php/x', '/wp-admin/admin-ajax.php/x' ) );
chk( 'upgrade.php is closed', denied( '/wp-admin/upgrade.php', '/wp-admin/upgrade.php' ) );
chk( "but open for core's own request during a network upgrade", ( static function () use ( $mask ): bool {
	reset_state( [ 'REQUEST_URI' => '/wp-admin/upgrade.php?step=upgrade_db', 'SCRIPT_NAME' => '/wp-admin/upgrade.php' ] );
	$GLOBALS['__installing'] = true;
	try { $mask->handle_login_request(); return true; } catch ( RuntimeException $e ) { return false; }
} )() );
chk( 'admin-post.php stays reachable', ! denied( '/wp-admin/admin-post.php', '/wp-admin/admin-post.php' ) );
chk( 'a page below another path is not blocked', ! denied( '/docs/wp-admin/', '/index.php' ) );
chk( 'the server itself may open wp-login.php', ( static function () use ( $mask ): bool {
	reset_state( [ 'REMOTE_ADDR' => '127.0.0.1', 'REQUEST_URI' => '/wp-login.php', 'SCRIPT_NAME' => '/wp-login.php' ] );
	$mask->handle_login_request();
	return true;
} )() );

section( 'Protected posts work without giving the form away' );
$pp = [ 'action' => 'postpass' ];
chk( 'the password form passes', ! denied( '/wp-login.php?action=postpass', '/wp-login.php', $pp, [ 'post_password' => 'x' ] ) );
chk( 'GET does not', denied( '/wp-login.php?action=postpass', '/wp-login.php', $pp ) );
chk( 'another action in the body does not', denied( '/wp-login.php?action=postpass', '/wp-login.php', $pp, [ 'post_password' => 'x', 'action' => 'login' ] ) );
chk( 'key in the query does not', denied( '/wp-login.php?action=postpass&key=1', '/wp-login.php', $pp + [ 'key' => '1' ], [ 'post_password' => 'x' ] ) );
chk( 'checkemail in the query does not', denied( '/wp-login.php?action=postpass&checkemail=1', '/wp-login.php', $pp + [ 'checkemail' => '1' ], [ 'post_password' => 'x' ] ) );
chk( 'an array as password does not', denied( '/wp-login.php?action=postpass', '/wp-login.php', $pp, [ 'post_password' => [ 'x' ] ] ) );

section( 'Links of privacy requests' );
$ca = [ 'action' => 'confirmaction', 'request_id' => '7', 'confirm_key' => 'valid' ];
chk( 'a valid link passes', ! denied( '/wp-login.php?action=confirmaction', '/wp-login.php', $ca ) );
chk( 'an invalid one does not', denied( '/wp-login.php?action=confirmaction', '/wp-login.php', [ 'confirm_key' => 'x' ] + $ca ) );
chk( 'a POST does not', denied( '/wp-login.php?action=confirmaction', '/wp-login.php', $ca, [ 'action' => 'login' ] ) );

section( 'URLs' );
reset_state( [], [ 'jpkcom_hide_login_slug' => 'tuer' ] );
$url = static fn( string $path ): string => $mask->filter_site_url( 'https://example.test/' . $path, $path, 'login' );
chk( 'login', 'https://example.test/tuer/' === $url( 'wp-login.php' ) );
chk( 'the query stays as it is', 'https://example.test/tuer/?login=John%20Doe&key=a%2Bb&action=rp' === $url( 'wp-login.php?login=John%20Doe&key=a%2Bb&action=rp' ) );
chk( 'the public password form keeps its address', 'https://example.test/wp-login.php?action=postpass' === $url( 'wp-login.php?action=postpass' ) );
chk( 'other files keep theirs', 'https://example.test/my-wp-login.php' === $url( 'my-wp-login.php' ) );
chk( 'wp-login.php as a parameter is no login URL', 'https://example.test/x?u=/wp-login.php' === $url( 'x?u=/wp-login.php' ) );
chk( 'a URL of another site is left alone', 'https://other.test/wp-login.php' === $mask->filter_login_url( 'https://other.test/wp-login.php' ) );
chk( 'a page of WooCommerce is left alone', 'https://example.test/konto/lost/' === $mask->filter_lostpassword_url( 'https://example.test/konto/lost/', 'https://example.test/' ) );
chk( 'a redirect is added encoded', 'https://example.test/tuer/?redirect_to=https%3A%2F%2Fexample.test%2F%3Fa%3D1%26b%3D2' === $mask->filter_login_url( 'https://example.test/wp-login.php', 'https://example.test/?a=1&b=2' ) );
chk( 'the target after logout is left alone', 'https://example.test/danke/' === $mask->filter_logout_redirect( 'https://example.test/danke/' ) );
chk( 'but masked if it is wp-login.php', 'https://example.test/tuer/?loggedout=true' === $mask->filter_logout_redirect( 'wp-login.php?loggedout=true' ) );
$GLOBALS['__options']['permalink_structure'] = '';
chk( 'plain permalinks', 'https://example.test/?tuer&action=rp' === $url( 'wp-login.php?action=rp' ) );
$GLOBALS['__options']['permalink_structure'] = '/%postname%/';
$GLOBALS['__options']['jpkcom_hide_login_selftest'] = [ 'slug' => 'tuer', 'result' => 'failed', 'time' => time() ];
chk( 'missing rewrite rules', 'https://example.test/?tuer' === $url( 'wp-login.php' ) );
$GLOBALS['__options']['jpkcom_hide_login_selftest']['slug'] = 'alt';
chk( 'the result for a former slug does not count', 'https://example.test/tuer/' === $url( 'wp-login.php' ) );

reset_state( [ 'REQUEST_URI' => '/?tuer', 'QUERY_STRING' => 'tuer' ], [ 'jpkcom_hide_login_slug' => 'tuer' ] );
( new ReflectionMethod( $mask, 'matches_login_url' ) )->invoke( $mask );
chk( 'a form opened through /?tuer posts there', 'https://example.test/?tuer&action=lostpassword' === $url( 'wp-login.php?action=lostpassword' ) );
JPKCom_Hide_Login_Slug::$query_request = false;

section( 'A login URL is recognised in a redirect' );
foreach ( [ '/%postname%/' => '/tuer/', '' => '/?tuer' ] as $structure => $path ) {
	reset_state( [], [ 'jpkcom_hide_login_slug' => 'tuer', 'permalink_structure' => $structure ] );
	( new ReflectionProperty( JPKCom_Hide_Login_Slug::class, 'issued' ) )->setValue( null, [] ); // As in a new request.
	$sep = str_contains( $path, '?' ) ? '&' : '?';
	foreach ( [ "https://example.test{$path}", "http://example.test{$path}", "//EXAMPLE.test{$path}", $path, rtrim( "https://example.test{$path}", '/' ), "https://example.test{$path}{$sep}redirect_to=x", "https://other.test/sso?next=" . rawurlencode( "https://example.test{$path}" ), "https://other.test/sso?next=" . rawurlencode( rawurlencode( "https://example.test{$path}" ) ) ] as $to ) {
		chk( $to, JPKCom_Hide_Login_Slug::is_named_in( $to ) );
	}
	chk( "both forms with permalinks '{$structure}'", JPKCom_Hide_Login_Slug::is_named_in( 'https://example.test/tuer/' ) && JPKCom_Hide_Login_Slug::is_named_in( 'https://example.test/?tuer' ) && JPKCom_Hide_Login_Slug::is_named_in( '/tuer' ) && JPKCom_Hide_Login_Slug::is_named_in( '/?tuer' ) );
	foreach ( [ 'https://example.test/', 'https://example.test/tuer-info/', 'https://example.test/?tuer-info', 'https://example.test/tuer_2/', 'https://example.test/x/tuer/', 'https://other.test/tuer/', 'https://other.test/?tuer', '/tuerkei/', '' ] as $to ) {
		chk( "not '{$to}'", ! JPKCom_Hide_Login_Slug::is_named_in( $to ) );
	}
}
reset_state( [], [ 'jpkcom_hide_login_slug' => 'm%c3%bcller' ] );
chk( 'a percent-encoded slug stored by 1.2.x', JPKCom_Hide_Login_Slug::is_named_in( 'https://example.test/m%C3%BCller/' ) );
reset_state( [], [ 'jpkcom_hide_login_slug' => 'tuer' ] );

section( 'The default slug is as lenient as before' );
foreach ( [ '/geheim/' => 'geheim', 'Mein-Login' => 'mein-login' ] as $in => $out ) {
	exec( escapeshellarg( PHP_BINARY ) . ' -r ' . escapeshellarg( 'define( "DEFAULT_SLUG_TEST", ' . var_export( $in, true ) . ' ); require "' . __DIR__ . '/bootstrap.php"; echo JPKCom_Hide_Login_Slug::current();' ), $o );
	chk( "JPKCOM_HIDE_LOGIN_DEFAULT_SLUG '{$in}'", $out === end( $o ), (string) end( $o ) );
}
exec( escapeshellarg( PHP_BINARY ) . ' -r ' . escapeshellarg( 'define( "DEFAULT_SLUG_TEST", 4711 ); require "' . __DIR__ . '/bootstrap.php"; echo JPKCom_Hide_Login_Slug::current();' ) . ' 2>&1', $o );
chk( 'a number', '4711' === end( $o ), (string) end( $o ) );
reset_state( [], [ 'jpkcom_hide_login_slug' => 'tuer' ] );

section( 'Mails' );
chk( 'the recovery link stays at wp-login.php', 'https://example.test/wp-login.php?action=enter_recovery_mode&rm_token=t%2B1&rm_key=k' === $mask->filter_recovery_url( 'x', 't+1', 'k' ) );
$mail = $mask->filter_request_mail( 'Go: ###CONFIRM_URL###', [ 'confirm_url' => 'https://example.test/tuer/?action=confirmaction&request_id=7&confirm_key=abc' ] );
chk( 'the privacy mail does not contain the slug', 'Go: https://example.test/wp-login.php?action=confirmaction&request_id=7&confirm_key=abc' === $mail, $mail );

section( 'Later pages cannot take the slug' );
chk( 'top-level page', true === $mask->reserve_hierarchical_slug( false, 'tuer', 'page', 0 ) );
chk( 'child pages may', false === $mask->reserve_hierarchical_slug( false, 'tuer', 'page', 5 ) );
chk( 'post', true === $mask->reserve_flat_slug( false, 'tuer' ) && false === $mask->reserve_flat_slug( false, 'x' ) );

exit( summary() );
