<?php
/**
 * Integration tests against a real WordPress.
 *
 * The unit tests stub WordPress, so a leak or a lock-out that core causes goes
 * unnoticed there - up to 1.2.14 that hid half a dozen of each. This runner
 * walks the real request paths in four layouts: a single site, WordPress in a
 * subdirectory, core in its own directory and a subdirectory multisite. The
 * switches of 1.5.0 have a site of their own, and so do logins that other
 * websites send.
 *
 *     tests/integration/lab up [wp-version]
 *     php tests/integration/run.php [single|switches|foreign|subdir|coredir|ms ...]
 *     tests/integration/lab down
 *
 * @package JPKCom_Hide_Login
 * @since 1.3.0
 */

declare(strict_types=1);

const LAB  = __DIR__ . '/lab';
const SLUG = 'geheimtuer';

$GLOBALS['ok']  = 0;
$GLOBALS['bad'] = [];

function chk( string $name, bool $cond, string $detail = '' ): void {
	if ( $cond ) {
		$GLOBALS['ok']++;
		echo "  PASS  {$name}\n";
		return;
	}
	$GLOBALS['bad'][] = $name;
	echo "  FAIL  {$name}" . ( '' !== $detail ? '  (' . substr( $detail, 0, 300 ) . ')' : '' ) . "\n";
}

function section( string $t ): void { echo "\n{$t}\n"; }

function sh( array $cmd, ?int &$status = null, string $stdin = '' ): string {
	$p = proc_open( $cmd, [ [ 'pipe', 'r' ], [ 'pipe', 'w' ], [ 'redirect', 1 ] ], $pipes );
	fwrite( $pipes[0], $stdin );
	fclose( $pipes[0] );
	$out    = (string) stream_get_contents( $pipes[1] );
	$status = proc_close( $p );
	return trim( $out );
}

/** One site of the lab. */
final class Site {
	public string $host;
	private static int $ip = 1;

	public function __construct( public string $name, string $layout ) {
		$this->host = "http://{$name}.lab.test:18099";
		$out        = sh( [ LAB, 'new', $name, $layout ], $status );
		if ( 0 !== $status ) {
			fwrite( STDERR, "could not create site {$name}: {$out}\n" );
			exit( 2 );
		}
	}

	public function wp( string ...$args ): string { return sh( [ LAB, 'wp', $this->name, ...$args ] ); }
	public function wp_status( string ...$args ): int { sh( [ LAB, 'wp', $this->name, ...$args ], $s ); return $s; }
	public function eval( string $php ): string { return $this->wp( 'eval', $php ); }
	public function mu( string $file, string $php ): void {
		sh( [ 'docker', 'exec', '-i', 'jpkcom-hide-login-lab-web', 'bash', '-c', 'cat > "$(cat /sites/.' . $this->name . '.path)/wp-content/mu-plugins/' . $file . '"' ], $s, "<?php\n" . $php );
	}
	public function exec( string $bash ): string {
		return sh( [ 'docker', 'exec', 'jpkcom-hide-login-lab-web', 'bash', '-c', 'cd "$(cat /sites/.' . $this->name . '.path)" && ' . $bash ] );
	}
	/** A fresh client address. From a range for examples, so the plugin takes it for a proxy that stands for many. */
	public static function ip(): string { return '198.51.100.' . self::$ip++; }
	/** A fresh client address the plugin takes for a single visitor. */
	public static function single_ip(): string { return '8.8.4.' . self::$ip++; }

	/** @return array{status:int,location:string,head:string,body:string} */
	public function get( string $path, array $args = [], ?string $ip = null ): array {
		$raw = sh( [ LAB, 'curl', $this->name, $path, '-i', '-H', 'X-Forwarded-For: ' . ( $ip ?? '203.0.113.200' ), ...$args ] );
		do {
			[ $head, $raw ] = array_pad( preg_split( "/\r?\n\r?\n/", $raw, 2 ), 2, '' );
		} while ( preg_match( '#^HTTP/\S+ 100#', $head ) );
		preg_match( '#^HTTP/\S+ (\d+)#', $head, $m );
		preg_match( '/^Location: (.*)$/mi', $head, $l );
		return [ 'status' => (int) ( $m[1] ?? 0 ), 'location' => trim( $l[1] ?? '' ), 'head' => $head, 'body' => $raw ];
	}

	public function login( string $path, string $user, string $pass, ?string $ip = null, string $jar = '' ): array {
		$args = [ '-H', 'Cookie: wordpress_test_cookie=WP%20Cookie%20check', '--data-urlencode', "log={$user}", '--data-urlencode', "pwd={$pass}" ];
		if ( '' !== $jar ) {
			array_push( $args, '-c', $jar );
		}
		return $this->get( $path, $args, $ip );
	}

	/** Mails captured since the last call. */
	public function mails(): array {
		$raw = $this->exec( 'cat wp-content/mails.log 2>/dev/null; rm -f wp-content/mails.log' );
		return array_values( array_filter( array_map( fn( $l ) => json_decode( $l, true ), explode( "\n", $raw ) ) ) );
	}
}

const MAIL_TRAP = <<<'PHP'
add_filter( 'pre_wp_mail', function ( $r, $a ) {
	file_put_contents( WP_CONTENT_DIR . '/mails.log', json_encode( [ 'to' => $a['to'], 'subject' => $a['subject'], 'message' => $a['message'] ] ) . "\n", FILE_APPEND );
	@chmod( WP_CONTENT_DIR . '/mails.log', 0666 );
	return true;
}, 10, 2 );
PHP;

/** What a browser says about a request that a page of another website sends. */
const FOREIGN = [
	'HTTPS'                       => [ '-H', 'Sec-Fetch-Site: cross-site', '-H', 'Origin: https://evil.example' ],
	'HTTPS, a neighbour'          => [ '-H', 'Sec-Fetch-Site: same-site', '-H', 'Origin: http://evil.lab.test:18099' ],
	'no HTTPS, so only an Origin' => [ '-H', 'Origin: http://evil.example' ],
	'Origin: null'                => [ '-H', 'Origin: null' ],
];

function leaks( array $r, string $slug = SLUG ): bool { return str_contains( $r['location'] . $r['head'] . $r['body'], $slug ); }
function form( array $r ): bool { return 200 === $r['status'] && str_contains( $r['body'], 'id="loginform"' ); }
function brief( array $r ): string { return $r['status'] . ' ' . $r['location'] . ' ' . trim( preg_replace( '/\s+/', ' ', strip_tags( preg_replace( '#<(style|script)\b.*?</\1>#s', '', $r['body'] ) ) ) ); }
function errors( array $r ): string { return preg_match( '#<div[^>]*id="login_error".*?</div>#s', $r['body'], $m ) ? trim( preg_replace( '/\s+/', ' ', strip_tags( $m[0] ) ) ) : ''; }
function jar(): string { return (string) tempnam( sys_get_temp_dir(), 'jar' ); }

/** No plugin message may show up in the debug log. */
function check_debug_log( Site $s ): void {
	// The lab blocks external requests; core and the updater complain about that.
	$log = $s->exec( 'grep -vE "WordPress.org or this server|JPKCom Plugin Updater: Failed to fetch|blocked ip=" wp-content/debug.log 2>/dev/null | head -5' );
	chk( "{$s->name}: debug.log is clean", '' === $log, $log );
}

/** Anonymous requests that must neither show the form nor disclose the slug. */
function check_probes( Site $s, string $core = '' ): void {
	foreach ( [
		'/wp-login.php', '/wp-login.php?wc-ajax=1', '/wp-login.php?action=postpass', '/wp-login.php?action=confirmaction', '/wp-login.php?action=entered_recovery_mode',
		'/wp-register.php', '/wp-register.php%C2%A0?robots=1', '/wp-register.php,?robots=1', '/wp-register.php%20?feed=old', '/xx/wp-register.php', '/index.php/wp-register.php', '/wp-signup.php',
		'/wp-admin/', '/wp-admin/?wc-ajax=1', '/wp-admin/customize.php', '/wp-admin/async-upload.php?action=upload-attachment', '/wp-admin/options.php',
		'/wp-admin/admin-ajax.php?page=font-library&action=x', '/wp-admin/admin-ajax.php?page=options-connectors&action=x',
		'/wp-admin/admin-post.php?page=font-library', '/login', '/admin', '/dashboard', '/.well-known/change-password',
	] as $p ) {
		$r = $s->get( $core . $p );
		// Older versions of WordPress lack some of the pages and answer with nothing.
		chk( "{$s->name}: anonymous {$core}{$p}", ! form( $r ) && ! leaks( $r ) && ( $r['status'] >= 400 || '' === $r['body'] . $r['location'] ), brief( $r ) );
	}
}

function test_single(): void {
	section( 'Single site' );
	$s = new Site( 'itsingle', 'single' );
	$s->mu( 'mails.php', MAIL_TRAP );
	$s->wp( 'jpkcom-hide-login', 'set-slug', SLUG );
	$L = '/' . SLUG . '/';

	chk( 'the slug serves the login form', form( $s->get( $L ) ) );
	chk( 'the slug works without trailing slash', form( $s->get( '/' . SLUG ) ) );
	chk( '/?<slug> works as a fallback', form( $s->get( '/?' . SLUG ) ) );
	chk( 'a later query key is no login request', ! form( $s->get( '/?a=1&' . SLUG ) ) );
	check_probes( $s );

	section( 'Login and logged-in requests' );
	$j = jar();
	$r = $s->login( $L, 'admin', 'pw-admin', Site::ip(), $j );
	chk( 'login redirects to the dashboard', 302 === $r['status'] && str_ends_with( $r['location'], '/wp-admin/' ), brief( $r ) );
	chk( 'dashboard opens', 200 === $s->get( '/wp-admin/', [ '-b', $j ] )['status'] );
	chk( 'customizer opens', 200 === $s->get( '/wp-admin/customize.php', [ '-b', $j ] )['status'] );
	chk( '/admin still leads logged-in users to the dashboard', 302 === $s->get( '/admin', [ '-b', $j ] )['status'] );
	$r = $s->get( '/.well-known/change-password', [ '-b', $j ] );
	if ( str_contains( $s->eval( "readfile( ABSPATH . WPINC . '/canonical.php' );" ), 'wp_change_password_url' ) ) {
		chk( 'change-password leads logged-in users to the profile', 302 === $r['status'] && str_contains( $r['location'], 'profile.php' ), brief( $r ) );
	}
	$r = $s->get( '/wp-admin/options-general.php?page=jpkcom-hide-login', [ '-b', $j ] );
	preg_match_all( '/\sid="([^"]+)"/', preg_replace( '#<script\b.*?</script>#s', '', strstr( $r['body'], '<div class="wrap">' ) ?: '' ), $ids );
	chk( 'settings page renders with unique ids', 200 === $r['status'] && count( $ids[1] ) > 5 && $ids[1] === array_unique( $ids[1] ), implode( ',', array_diff_assoc( $ids[1], array_unique( $ids[1] ) ) ) );
	chk( 'masked page is not cacheable', str_contains( $s->get( $L )['head'], 'no-store' ) );

	section( 'Anonymous endpoints that must keep working' );
	$s->mu( 'nopriv.php', "add_action( 'admin_post_nopriv_it', fn() => die( 'nopriv-ok' ) ); add_action( 'wp_ajax_nopriv_it', fn() => die( 'ajax-ok' ) );
		add_action( 'template_redirect', function () { if ( isset( \$_GET['gate'] ) ) { auth_redirect(); } if ( isset( \$_GET['force'] ) ) { wp_safe_redirect( wp_login_url() ); exit; } } );" );
	chk( 'admin-post.php nopriv handler', 'nopriv-ok' === $s->get( '/wp-admin/admin-post.php?action=it' )['body'] );
	chk( 'admin-ajax.php nopriv handler', 'ajax-ok' === $s->get( '/wp-admin/admin-ajax.php?action=it' )['body'] );
	chk( 'REST index', 200 === $s->get( '/wp-json/' )['status'] );
	$r = $s->get( '/?gate=1' );
	chk( 'auth_redirect() on the front end does not disclose the slug', 404 === $r['status'] && ! leaks( $r ), brief( $r ) );
	$r = $s->get( '/?force=1' );
	chk( 'a deliberate redirect to wp_login_url() still works', 302 === $r['status'] && leaks( $r ), brief( $r ) );

	section( 'A site whose pages all ask for a login' );
	$s->mu( 'gate.php', "add_action( 'template_redirect', function () { if ( isset( \$_COOKIE['gate'] ) && ! is_user_logged_in() ) { auth_redirect(); } } );" );
	foreach ( [ 'message', 'theme', 'home' ] as $mode ) {
		$s->wp( 'option', 'update', 'jpkcom_hide_login_blocked_response', $mode );
		$g = static fn( string $p ): array => $s->get( $p, [ '-H', 'Cookie: gate=1' ] );
		$r = $g( '/' );
		chk( "{$mode}: the closed home page leads to the login", 302 === $r['status'] && str_contains( $r['location'], $L ), brief( $r ) );
		$r = $g( '/hello-world/' );
		chk( "{$mode}: other pages do not", ! leaks( $r ) && ( 'home' === $mode ? $r['location'] === $s->host . '/' : 404 === $r['status'] ), brief( $r ) );
		$r = $g( '/wp-login.php' );
		chk( "{$mode}: wp-login.php neither crashes nor leaks", ! leaks( $r ) && in_array( $r['status'], [ 302, 404 ], true ), brief( $r ) );
		$r = $g( '/?gf_page=x' );
		chk( "{$mode}: a query does not open the exception", ! leaks( $r ), brief( $r ) );
	}
	// Multilingual plugins: the real home page is /de/ or /?lang=de.
	$follow = static function ( string $p ) use ( $s ): array {
		for ( $i = 0; $i < 6; $i++ ) {
			$r = $s->get( $p, [ '-H', 'Cookie: gate=1; lang=1' ] );
			if ( '' === $r['location'] ) {
				return $r;
			}
			$p = substr( $r['location'], strlen( $s->host ) );
		}
		return [ 'status' => 0 ] + $r;
	};
	foreach ( [ '/de/', '/?lang=de' ] as $home ) {
		$s->mu( 'home.php', "if ( isset( \$_COOKIE['lang'] ) ) {
			add_filter( 'home_url', fn( \$u, \$p ) => '/' === \$p ? str_replace( ':18099/', ':18099{$home}', \$u ) : \$u, 10, 2 );
			add_filter( 'request', fn( \$q ) => 'de' === ( \$q['pagename'] ?? \$q['name'] ?? '' ) ? [] : \$q );
		}" );
		foreach ( [ 'message', 'theme', 'home' ] as $mode ) {
			$s->wp( 'option', 'update', 'jpkcom_hide_login_blocked_response', $mode );
			$r = $follow( $home );
			chk( "{$mode}: the closed home page {$home} leads to the login", form( $r ), brief( $r ) );
			$r = $follow( '/wp-login.php' );
			chk( "{$mode}: and wp-login.php does not go round in circles with {$home}", in_array( $r['status'], [ 200, 404 ], true ), brief( $r ) );
		}
	}
	$s->mu( 'home.php', "add_action( 'template_redirect', function () { if ( isset( \$_COOKIE['lang'] ) && '/' === \$_SERVER['REQUEST_URI'] ) { wp_redirect( '/de/' ); exit; } }, 0 );
		add_filter( 'request', fn( \$q ) => 'de' === ( \$q['pagename'] ?? \$q['name'] ?? '' ) ? [] : \$q );" );
	$r = $s->get( '/de/', [ '-H', 'Cookie: gate=1; lang=1' ] );
	chk( 'home: no circle either if home_url() does not name the language', 404 === $r['status'], brief( $r ) );
	$s->mu( 'home.php', '' );
	$s->wp( 'option', 'delete', 'jpkcom_hide_login_blocked_response' );

	section( 'Plugins that put a language directory into home_url()' );
	$s->mu( 'lang.php', "add_filter( 'home_url', fn( \$u, \$p ) => isset( \$_COOKIE['de'] ) ? str_replace( ':18099/', ':18099/de/', \$u ) : \$u, 10, 2 );" );
	preg_match( '#<form name="loginform"[^>]*action="([^"]+)"#', $s->get( $L, [ '-H', 'Cookie: de=1' ] )['body'], $a );
	chk( 'the login form posts to the real login URL', $s->host . $L === ( $a[1] ?? '' ), $a[1] ?? 'no form' );

	section( 'Password-protected post' );
	$s->wp( 'post', 'create', '--post_title=Geschuetzt', '--post_name=geschuetzt', '--post_content=Inhalt', '--post_password=pp', '--post_status=publish' );
	foreach ( [ '/', '/geschuetzt/', '/feed/' ] as $p ) {
		chk( "no slug in {$p}", ! leaks( $s->get( $p ) ) );
	}
	$j = jar();
	$r = $s->get( '/wp-login.php?action=postpass', [ '-c', $j, '-d', 'post_password=pp', '-e', $s->host . '/geschuetzt/' ] );
	chk( 'the post password is accepted', 302 === $r['status'] && str_contains( $r['head'], 'wp-postpass_' ), brief( $r ) );
	chk( 'and unlocks the post', str_contains( $s->get( '/geschuetzt/', [ '-b', $j ] )['body'], 'Inhalt' ) );
	$tc = [ '-H', 'Cookie: wordpress_test_cookie=WP%20Cookie%20check' ];
	foreach ( [
		'action overridden in the body' => [ '/wp-login.php?action=postpass', [ ...$tc, '-d', 'action=login&post_password=x&log=admin&pwd=pw-admin' ] ],
		'key in the query'              => [ '/wp-login.php?action=postpass&key=1', [ '-d', 'post_password=x' ] ],
		'checkemail in the query'       => [ '/wp-login.php?action=postpass&checkemail=1', [ '-d', 'post_password=x' ] ],
		'array password'                => [ '/wp-login.php?action=postpass', [ '-d', 'post_password[]=x' ] ],
		'no password'                   => [ '/wp-login.php?action=postpass', [ '-d', 'a=b' ] ],
	] as $n => [ $p, $a ] ) {
		$r = $s->get( $p, $a );
		chk( "postpass exception refuses: {$n}", 404 === $r['status'] && ! leaks( $r ), brief( $r ) );
	}

	section( 'Mails and links' );
	$s->wp( 'user', 'create', 'John Doe', 'john@example.com', '--user_pass=pw-john', '--role=subscriber' );
	$s->mails();
	$s->get( $L . '?action=lostpassword', [ '--data-urlencode', 'user_login=John Doe' ], Site::ip() );
	$m = $s->mails()[0]['message'] ?? '';
	preg_match( '#https?://\S+#', strstr( $m, 'key=' ) ? preg_replace( '/^.*?(http\S*key=\S*).*$/s', '$1', $m ) : '', $u );
	chk( 'reset link is encoded and uses the slug', str_contains( $m, 'John%20Doe' ) && str_contains( $u[0] ?? '', SLUG ), $m );
	$j = jar();
	$p = substr( $u[0] ?? '/', strlen( $s->host ) );
	$s->get( $p, [ '-c', $j ] );
	chk( 'reset link opens the form for a new password', str_contains( $s->get( $L . '?action=rp', [ '-b', $j ] )['body'], 'resetpassform' ) );
	chk( 'encoded redirect_to stays intact', str_ends_with( $s->eval( "echo site_url( 'wp-login.php?redirect_to=' . rawurlencode( 'http://h/e.php?s=a%26b&x=1' ) );" ), '?redirect_to=http%3A%2F%2Fh%2Fe.php%3Fs%3Da%2526b%26x%3D1' ) );
	$s->mails();
	$s->eval( "wp_send_user_request( wp_create_user_request( 'kunde@extern.example', 'export_personal_data' ) );" );
	$m = $s->mails()[0]['message'] ?? '';
	preg_match( '#http\S*confirmaction\S*#', $m, $u );
	chk( 'privacy mail does not contain the slug', '' !== $m && ! str_contains( $m, SLUG ), $m );
	$p = substr( $u[0] ?? '/', strlen( $s->host ) );
	$r = $s->get( $p, [ '-d', 'action=login' ] );
	chk( 'a valid confirmation link does not open the login form', ! form( $r ) && ! leaks( $r ), brief( $r ) );
	$r = $s->get( $p );
	chk( 'and confirms the request', 200 === $r['status'] && str_contains( $r['body'], 'Thanks for confirming' ) && ! leaks( $r ), brief( $r ) );

	section( 'Recovery mode' );
	$s->mails();
	$s->exec( 'mkdir -p wp-content/plugins/crash && echo "<?php /* Plugin Name: Crash */ add_action( \"admin_init\", function () { if ( ! wp_doing_ajax() ) { does_not_exist(); } } );" > wp-content/plugins/crash/crash.php' );
	$s->wp( 'option', 'update', 'active_plugins', '["crash/crash.php","jpkcom-hide-login/jpkcom-hide-login.php"]', '--format=json' );
	$j = jar();
	$s->login( $L, 'admin', 'pw-admin', Site::ip(), $j );
	$s->get( '/wp-admin/', [ '-b', $j ] );
	$m = $s->mails()[0]['message'] ?? '';
	preg_match( '#http\S*enter_recovery_mode\S*#', $m, $u );
	$j2 = jar();
	$r  = $s->get( substr( $u[0] ?? '/', strlen( $s->host ) ), [ '-c', $j2 ] );
	chk( 'the mail link starts recovery mode', 302 === $r['status'] && str_contains( $r['head'], 'wordpress_rec_' ), ( $u[0] ?? 'no link' ) . ' ' . brief( $r ) );
	$r = $s->get( '/wp-login.php?action=entered_recovery_mode', [ '-b', $j2 ] );
	chk( 'and leads on to the masked page', 302 === $r['status'] && str_contains( $r['location'], SLUG ), brief( $r ) );
	$s->wp( 'option', 'update', 'active_plugins', '["jpkcom-hide-login/jpkcom-hide-login.php"]', '--format=json' );
	$s->exec( ': > wp-content/debug.log' ); // Holds the crash caused above.

	section( 'Brute-force protection' );
	$ip    = Site::ip();
	$hints = [];
	for ( $i = 0; $i < 5; $i++ ) {
		$hints[] = errors( $s->login( $L, 'admin', 'wrong', $ip ) );
		if ( 1 === $i ) {
			$open = $s->get( $L, [], $ip );
		}
	}
	chk( 'merely opening the form after a failure shows no error', form( $open ) && '' === errors( $open ), errors( $open ) );
	foreach ( [ 4, 3, 2 ] as $i => $n ) {
		chk( "failure " . ( $i + 1 ) . " says {$n} remaining", str_contains( $hints[ $i ], "{$n} login attempts remaining" ), $hints[ $i ] );
	}
	chk( 'failure 4 says 1 remaining', str_contains( $hints[3], '1 login attempt remaining' ), $hints[3] );
	chk( 'failure 5 says blocked for 10 minutes', str_contains( $hints[4], 'try again in 10 minutes' ), $hints[4] );
	$r = $s->login( $L, 'admin', 'pw-admin', $ip );
	chk( 'the correct password is refused while blocked', 200 === $r['status'] && str_contains( errors( $r ), 'Too many failed login attempts' ), brief( $r ) );
	chk( 'another address can log in', 302 === $s->login( $L, 'admin', 'pw-admin', Site::ip() )['status'] );
	chk( 'the form tells a blocked address how long to wait', str_contains( errors( $s->get( $L, [], $ip ) ), 'try again in' ) );
	chk( 'unblocking one address works', 0 === $s->wp_status( 'jpkcom-hide-login', 'blocked', 'remove', $ip ) && 302 === $s->login( $L, 'admin', 'pw-admin', $ip )['status'] );
	$ip = Site::ip();
	for ( $round = 0; $round < 2; $round++ ) {
		for ( $i = 0; $i < 4; $i++ ) {
			$s->login( $L, 'admin', 'wrong', $ip );
		}
		$s->login( $L, 'John Doe', 'pw-john', $ip );
	}
	chk( 'a login with an own account does not reset failures of another', str_contains( $s->wp( 'jpkcom-hide-login', 'blocked', 'list' ), $ip ) );
	for ( $i = 1; $i <= 6; $i++ ) {
		$s->login( $L, 'admin', 'wrong', "2001:db8:1:1::{$i}" );
	}
	chk( 'IPv6 addresses of one /64 share a counter', str_contains( $s->wp( 'jpkcom-hide-login', 'blocked', 'list' ), '2001:db8:1:1::/64' ) );
	$s->wp( 'jpkcom-hide-login', 'blocked', 'clear' );
	chk( 'clear lifts every block', 302 === $s->login( $L, 'admin', 'pw-admin', $ip )['status'] );
	$ip = Site::ip();
	$x  = static fn( $pw ) => "<?xml version=\"1.0\"?><methodCall><methodName>wp.getUsersBlogs</methodName><params><param><value>admin</value></param><param><value>{$pw}</value></param></params></methodCall>";
	for ( $i = 0; $i < 5; $i++ ) {
		$s->get( '/xmlrpc.php', [ '-d', $x( 'wrong' ) ], $ip );
	}
	chk( 'XML-RPC failures count as well', ! str_contains( $s->get( '/xmlrpc.php', [ '-d', $x( 'pw-admin' ) ], $ip )['body'], 'isAdmin' ) );
	$body = jar();
	file_put_contents( $body, $x( 'wrong' ) );
	$burst = [];
	for ( $n = 0; $n < 4; $n++ ) {
		// An address that stands for many visitors never escalates, so it would hide the defect.
		$burst[] = $ip = Site::single_ip();
		sh( [ 'bash', '-c', "seq 30 | xargs -P 30 -I{} curl -s -o /dev/null --resolve {$s->name}.lab.test:18099:127.0.0.1 -H 'X-Forwarded-For: {$ip}' -d @{$body} '{$s->host}/xmlrpc.php?{}'" ] );
		// Parallel failures can overwrite each other's count on a busy machine. These cannot, and once refused they do not count.
		for ( $i = 0; $i < 5; $i++ ) {
			$s->get( '/xmlrpc.php', [ '-d', $x( 'wrong' ) ], $ip );
		}
	}
	$levels = $s->eval( "foreach ( get_transient( 'jpkcom_hide_login_block_index' ) ?: [] as \$b ) { echo \$b['ip'], '=', \$b['level'], ';'; }" );
	chk( 'a burst of parallel guesses is one block of ten minutes', [] === array_filter( $burst, fn( $ip ) => ! str_contains( $levels, "{$ip}=1;" ) ), $levels );

	section( 'XML-RPC requests of other websites' );
	$s->wp( 'jpkcom-hide-login', 'blocked', 'clear' );
	// Stand-ins for a directory service and for a plugin that ignores the errors of others.
	$s->mu( 'directory.php', "foreach ( [ 10, 50 ] as \$at ) { add_filter( 'authenticate', function ( \$u, \$n, \$p ) { if ( 'directory' === \$p ) { file_put_contents( WP_CONTENT_DIR . '/asked.log', 'x', FILE_APPEND ); return get_user_by( 'login', 'admin' ); } return \$u; }, \$at, 3 ); }\nadd_filter( 'wp_is_application_passwords_available', '__return_true' );" );
	$app = $s->wp( 'user', 'application-password', 'create', 'admin', 'xmlrpc', '--porcelain' );
	foreach ( FOREIGN as $name => $headers ) {
		$ip      = Site::single_ip();
		$headers = [ '-H', 'Content-Type: text/plain;charset=UTF-8', ...$headers ];
		for ( $i = 0; $i < 6; $i++ ) {
			$r = $s->get( '/xmlrpc.php', [ ...$headers, '-d', $x( 'wrong' ) ], $ip );
		}
		$right = $s->get( '/xmlrpc.php', [ ...$headers, '-d', $x( 'pw-admin' ) ], $ip );
		chk( "{$name}: the answer does not tell a right password from a wrong one", str_contains( $r['body'], '<int>403</int>' ) && $r['body'] === $right['body'], brief( $right ) );
		chk( "{$name}: nor a right application password", $r['body'] === $s->get( '/xmlrpc.php', [ ...$headers, '-d', $x( $app ) ], $ip )['body'] );
		chk( "{$name}: no other plugin is asked", $r['body'] === $s->get( '/xmlrpc.php', [ ...$headers, '-d', $x( 'directory' ) ], $ip )['body'] && '' === $s->exec( 'cat wp-content/asked.log 2>/dev/null' ) );
		chk( "{$name}: the login page stays open for the visitor", 302 === $s->login( $L, 'admin', 'pw-admin', $ip )['status'] );
	}
	$ip = Site::single_ip();
	foreach ( [
		'without the headers'            => [],
		'from a page of the own site'    => [ '-H', 'Sec-Fetch-Site: same-origin', '-H', "Origin: {$s->host}" ],
		'the same without HTTPS'         => [ '-H', "Origin: {$s->host}" ],
		'an app that names itself'       => [ '-H', 'Sec-Fetch-Site: cross-site', '-H', 'Origin: capacitor://localhost' ],
	] as $name => $headers ) {
		foreach ( [ 'password' => 'pw-admin', 'application password' => $app, 'directory service' => 'directory' ] as $kind => $pw ) {
			$r = $s->get( '/xmlrpc.php', [ ...$headers, '-d', $x( $pw ) ], $ip );
			chk( "{$name}: {$kind} works", str_contains( $r['body'], 'isAdmin' ), brief( $r ) );
		}
	}
	$call  = static fn( $pw ) => "<value><struct><member><name>methodName</name><value>wp.getUsersBlogs</value></member><member><name>params</name><value><array><data><value>admin</value><value>{$pw}</value></data></array></value></member></struct></value>";
	$multi = '<?xml version="1.0"?><methodCall><methodName>system.multicall</methodName><params><param><value><array><data>' . $call( 'w1' ) . $call( 'w2' ) . $call( 'pw-admin' ) . '</data></array></value></param></params></methodCall>';
	$ip    = Site::single_ip();
	for ( $i = 0; $i < 6; $i++ ) {
		$r = $s->get( '/xmlrpc.php', [ ...FOREIGN['HTTPS'], '-d', $multi ], $ip );
	}
	chk( 'system.multicall of another website: refused', ! str_contains( $r['body'], 'isAdmin' ) && 3 === substr_count( $r['body'], '<int>403</int>' ), brief( $r ) );
	chk( 'and not counted', 302 === $s->login( $L, 'admin', 'pw-admin', $ip )['status'] );
	for ( $i = 0; $i < 5; $i++ ) {
		$r = $s->get( '/xmlrpc.php', [ '-d', $multi ], $ip );
	}
	chk( 'system.multicall without the headers is counted', ! str_contains( $r['body'], 'isAdmin' ) && str_contains( errors( $s->login( $L, 'admin', 'pw-admin', $ip ) ), 'Too many failed login attempts' ) );
	$s->exec( 'rm -f wp-content/mu-plugins/directory.php wp-content/asked.log' );
	$s->wp( 'jpkcom-hide-login', 'blocked', 'clear' );

	$s->wp( 'option', 'update', 'jpkcom_hide_login_xmlrpc_app_passwords_only', '1' );
	chk( 'XML-RPC can be limited to application passwords', ! str_contains( $s->get( '/xmlrpc.php', [ '-d', $x( 'pw-admin' ) ], Site::ip() )['body'], 'isAdmin' ) );

	section( 'Application passwords at the REST API' );
	$s->mu( 'apppass.php', "add_filter( 'wp_is_application_passwords_available', '__return_true' );" );
	$pw   = $s->wp( 'user', 'application-password', 'create', 'admin', 'test', '--porcelain' );
	$rest = static fn( string $user, string $pass, string $ip, string $path = '/wp-json/wp/v2/users/me' ) => $s->get( $path, [ '-u', "{$user}:{$pass}" ], $ip );
	$ip   = Site::single_ip();
	$r    = $rest( 'admin', $pw, $ip );
	chk( 'the right one works', 200 === $r['status'], brief( $r ) );
	for ( $i = 0; $i < 12; $i++ ) {
		$r = $rest( 'staging', 'directory-password', $ip, '/wp-json/wp/v2/posts' );
	}
	chk( 'a directory password sent with every request blocks nobody', 200 === $r['status'] && 200 === $rest( 'admin', $pw, $ip )['status'] && 302 === $s->login( $L, 'admin', 'pw-admin', $ip )['status'], brief( $r ) );
	$ip = Site::single_ip();
	for ( $i = 0; $i < 8; $i++ ) {
		$s->wp( 'user', 'create', "rest{$i}", "rest{$i}@example.com" );
		$rest( "rest{$i}", "directory-{$i}", $ip, '/wp-json/wp/v2/posts' );
		$rest( "nobody{$i}", "directory-{$i}", $ip, '/wp-json/wp/v2/posts' );
	}
	chk( 'nor do colleagues who each have their own', 200 === $rest( 'admin', $pw, $ip )['status'] );
	$ip = Site::single_ip();
	for ( $i = 0; $i < 7; $i++ ) {
		$r = $rest( 'admin', "guess-{$i}", $ip );
	}
	$good = $rest( 'admin', $pw, $ip );
	chk( 'after too many guesses the right one is refused, in the same words', 401 === $r['status'] && $good['status'] === $r['status'] && $good['body'] === $r['body'], brief( $good ) );
	chk( 'public content stays available, with a directory password or without', 200 === $s->get( '/wp-json/wp/v2/posts', [], $ip )['status'] && 200 === $rest( 'staging', 'directory-password', $ip, '/wp-json/wp/v2/posts' )['status'] );
	// Core then asks for the language of the user while it determines the user.
	$local = static fn( string $pass ) => $s->get( '/wp-json/wp/v2/users/me?_locale=user', [ '-u', "admin:{$pass}", '-H', 'Accept: application/json' ], $ip );
	$good  = $local( $pw );
	$bad   = $local( 'guess-y' );
	chk( 'also where WordPress asks for the language of the user', 401 === $good['status'] && $good['body'] === $bad['body'], brief( $good ) );
	$s->mu( 'early.php', "add_filter( 'rest_authentication_errors', function ( \$e ) { is_user_logged_in(); return \$e; }, 5 ); add_action( 'wp_authenticate_application_password_errors', function ( \$e ) { \$e->add( 'policy', 'No.' ); }, 5 );" );
	$bad  = $rest( 'admin', 'guess-x', $ip );
	$good = $rest( 'admin', $pw, $ip );
	chk( 'where WordPress reports the refusal, both say blocked, even if a plugin refuses too', 429 === $bad['status'] && str_contains( $bad['body'], 'jpkcom_hide_login_blocked' ) && $good['body'] === $bad['body'] && $good['status'] === $bad['status'], brief( $bad ) . ' / ' . brief( $good ) );
	$s->mu( 'early.php', '' );
	chk( 'the login page stays open for that address', 302 === $s->login( $L, 'admin', 'pw-admin', $ip )['status'] );
	chk( 'another address is not affected', 200 === $rest( 'admin', $pw, Site::single_ip() )['status'] );
	$s->wp( 'jpkcom-hide-login', 'blocked', 'remove', $ip );
	chk( 'blocked remove lifts it', 200 === $rest( 'admin', $pw, $ip )['status'] );
	$ip = Site::single_ip();
	for ( $i = 10; $i < 17; $i++ ) {
		$rest( "admin%{$i}", "guess-{$i}", $ip );
	}
	chk( 'spellings of one user name are no way round', 401 === $rest( 'admin', $pw, $ip )['status'] );
	// Reading an expired transient deletes it, in the middle of determining the user.
	$s->mu( 'log.php', "add_action( 'delete_option', function () { wp_get_current_user(); } );" );
	$s->eval( "global \$wpdb; \$wpdb->query( \"UPDATE {\$wpdb->options} SET option_value = 1 WHERE option_name LIKE '\\_transient\\_timeout\\_jpkcom\\_hide\\_login\\_tried%'\" );" );
	$r = $rest( 'admin', $pw, $ip );
	chk( 'a plugin may ask for the user when an option is deleted', 200 === $r['status'], brief( $r ) );
	$s->mu( 'log.php', '' );
	$ip = Site::single_ip();
	for ( $i = 0; $i < 5; $i++ ) {
		$s->login( $L, 'admin', 'wrong', $ip );
	}
	chk( 'an address blocked at the login page cannot use one either', 401 === $rest( 'admin', $pw, $ip )['status'] );
	// A plugin that accepts the real password at the REST API, as "Basic Auth" does.
	$s->mu( 'basic.php', "add_filter( 'determine_current_user', function ( \$u ) { if ( \$u || ! isset( \$_SERVER['PHP_AUTH_USER'] ) || ! defined( 'REST_REQUEST' ) ) { return \$u; } \$x = get_user_by( 'login', \$_SERVER['PHP_AUTH_USER'] ); return \$x && 'real-' . \$x->user_login === \$_SERVER['PHP_AUTH_PW'] ? \$x->ID : \$u; }, 25 ); add_filter( 'rest_authentication_errors', fn( \$e ) => is_user_logged_in() ? true : \$e, 5 );" );
	$ip = Site::single_ip();
	for ( $i = 0; $i < 8; $i++ ) {
		$r = $rest( "rest{$i}", "real-rest{$i}", $ip );
	}
	$s->mu( 'basic.php', '' );
	chk( 'people who log in through another plugin are not refused', 200 === $r['status'] && 200 === $rest( 'admin', $pw, $ip )['status'], brief( $r ) );

	section( 'Abilities API' );
	$run  = '/wp-json/wp-abilities/v1/abilities/jpkcom-hide-login/get-status/run';
	$ip   = Site::single_ip();
	$json = static fn( array $r ): array => (array) json_decode( $r['body'], true );
	$s->wp( 'user', 'create', 'editor1', 'editor1@example.com', '--role=editor' );
	$epw = $s->wp( 'user', 'application-password', 'create', 'editor1', 'test', '--porcelain' );
	$s->wp( 'jpkcom-hide-login', 'whitelist', 'add', '9.0.0.0/7' );
	$s->wp( 'option', 'update', 'comment_registration', '1' );
	$state = static fn(): string => $s->wp( 'db', 'query', "SELECT MD5( GROUP_CONCAT( option_name, option_value ORDER BY option_name SEPARATOR '|' ) ) FROM wp_options WHERE option_name LIKE '%jpkcom%' OR option_name = 'cron'", '--skip-column-names' );
	$rest( 'admin', $pw, $ip, $run ); // Whatever any first request writes.
	$before = $state();
	$r      = $rest( 'admin', $pw, $ip, $run );
	$a      = $json( $r );
	chk( 'an administrator gets the status', 200 === $r['status'] && true === ( $a['mask_active'] ?? null ) && true === ( $a['visitor_checked'] ?? null ), brief( $r ) );
	chk( 'with the problems', [] === array_diff( [ 'comments', 'whitelist_broad' ], array_column( $a['problems'] ?? [], 'id' ) ), brief( $r ) );
	chk( 'without slug, login URL or addresses', ! leaks( $r ) && ! str_contains( $r['body'], '.lab.test' ) && 0 === preg_match( '/\b\d+\.\d+\.\d+\.\d+/', $r['body'] ), brief( $r ) );
	chk( 'and nothing is written', 32 === strlen( $before ) && $before === $state() );
	$s->wp( 'jpkcom-hide-login', 'protection', 'max-attempts', '7' );
	chk( 'which the check would notice', $before !== $state() && 7 === ( $json( $rest( 'admin', $pw, $ip, $run ) )['settings']['max_attempts'] ?? 0 ) );
	$s->wp( 'jpkcom-hide-login', 'protection', 'max-attempts', '5' );
	$r = $rest( 'editor1', $epw, $ip, $run );
	chk( 'an editor does not', 403 === $r['status'] && ! str_contains( $r['body'], 'mask_active' ), brief( $r ) );
	$r = $s->get( $run, [], $ip );
	chk( 'a visitor does not', 401 === $r['status'] && ! leaks( $r ), brief( $r ) );
	foreach ( [ 'a visitor' => [], 'an administrator' => [ '-u', "admin:{$pw}" ] ] as $who => $auth ) {
		$r = $s->get( $run . '?input%5Bx%5D=1', $auth, $ip );
		chk( "an unknown key from {$who} is refused, not fatal", in_array( $r['status'], [ 400, 401 ], true ) && ! leaks( $r ), brief( $r ) );
	}
	$r = $rest( 'admin', $pw, $ip, '/wp-json/wp-abilities/v1/abilities/jpkcom-hide-login/get-status' );
	chk( 'it is listed as read-only', 200 === $r['status'] && true === ( $json( $r )['meta']['annotations']['readonly'] ?? null ), brief( $r ) );
	chk( 'a visitor cannot list it', 401 === $s->get( '/wp-json/wp-abilities/v1/abilities', [], $ip )['status'] );
	$s->wp( 'config', 'set', 'JPKCOM_HIDE_LOGIN_ABILITIES', 'false', '--raw' );
	chk( 'JPKCOM_HIDE_LOGIN_ABILITIES withdraws it', 404 === $rest( 'admin', $pw, $ip, $run )['status'] );
	$s->wp( 'config', 'delete', 'JPKCOM_HIDE_LOGIN_ABILITIES' );
	$s->wp( 'option', 'update', 'comment_registration', '0' );
	$s->wp( 'jpkcom-hide-login', 'whitelist', 'remove', '9.0.0.0/7' );

	section( 'Cleaning up' );
	$s->eval( "wp_clear_scheduled_hook( 'delete_expired_transients' ); wp_clear_scheduled_hook( 'jpkcom_hide_login_cleanup_attempts' ); wp_schedule_event( time() - 5, 'daily', 'jpkcom_hide_login_cleanup_attempts' ); set_transient( 'jpkcom_hide_login_block_0_old', [ 'ip' => '198.51.100.250' ], 600 ); update_option( '_transient_timeout_jpkcom_hide_login_block_0_old', time() - 5 );" );
	$s->get( '/wp-cron.php?doing_wp_cron' );
	chk( 'an expired block is deleted', '0' === $s->wp( 'db', 'query', "SELECT COUNT(*) FROM wp_options WHERE option_value LIKE '%198.51.100.250%'", '--skip-column-names' ) );
	chk( 'and the event of 1.3.0 becomes hourly without a visit to the dashboard', 'hourly' === $s->eval( "echo wp_get_schedule( 'jpkcom_hide_login_cleanup_attempts' );" ) );
	$s->mails();
	$ip = Site::ip();
	for ( $i = 0; $i < 8; $i++ ) {
		$r = $s->get( $L . '?action=lostpassword', [ '-d', 'user_login=admin' ], $ip );
	}
	chk( 'password-reset mails are limited', count( $s->mails() ) <= 5 && ! str_contains( $r['location'], 'checkemail' ), brief( $r ) );

	$s->get( $L . '?action=lostpassword', [ '-d', 'user_login=admin' ], Site::ip() );
	chk( 'the owner can still reset from elsewhere', 1 === count( $s->mails() ) );

	$j = jar();
	$s->login( $L, 'admin', 'pw-admin', Site::ip(), $j );
	preg_match( '#name="action" value="jpkcom_hide_login_save_protection".*?</form>#s', $s->get( '/wp-admin/options-general.php?page=jpkcom-hide-login', [ '-b', $j ] )['body'], $f );
	preg_match( '#name="jpkcom_hide_login_nonce" value="([^"]+)"#', $f[0] ?? '', $w );
	$s->wp( 'option', 'delete', 'jpkcom_hide_login_attempt_window' );
	$save = static fn( string $window ) => $s->get( '/wp-admin/admin-post.php', [ '-b', $j, '-d', "action=jpkcom_hide_login_save_protection&jpkcom_hide_login_nonce={$w[1]}&max_attempts=5&attempt_window={$window}&block_duration=600&blocked_response=message&escalation=1&limit_reset_mails=1&notify=1" ] );
	$save( '900' );
	chk( 'the settings form does not store a window nobody has changed', '1' === $s->wp( 'option', 'get', 'jpkcom_hide_login_notify' ) && str_contains( $s->wp( 'option', 'get', 'jpkcom_hide_login_attempt_window' ), 'Error' ) );
	$save( '800' );
	$save( '900' );
	chk( 'but one that has been changed before', '900' === $s->wp( 'option', 'get', 'jpkcom_hide_login_attempt_window' ) );

	$page = static fn( string $forwarded ) => $s->get( '/wp-admin/options-general.php?page=jpkcom-hide-login', [ '-b', $j ], $forwarded )['body'];
	chk( 'the settings page hints at a proxy that only sends X-Forwarded-For', str_contains( $page( '8.8.8.8, 9.9.9.9' ), 'another address than 9.9.9.9' ) );
	chk( 'but not to a direct visitor', ! str_contains( $page( '9.9.9.9' ), 'another address than' ) );

	section( 'Slug validation and self-test' );
	$s->wp( 'post', 'create', '--post_type=page', '--post_title=Kontakt', '--post_name=kontakt', '--post_status=publish' );
	foreach ( [ 'wp-content', 'wp-includes', 'wp-json', 'feed', 'author', 'page', 'login', 'kontakt', '???', 'xmlrpc.php', '2026' ] as $bad ) {
		chk( "set-slug refuses {$bad}", 0 !== $s->wp_status( 'jpkcom-hide-login', 'set-slug', $bad ) );
	}
	$s->wp( 'jpkcom-hide-login', 'set-slug', 'zugang-für-kunden' );
	$new = $s->eval( 'echo wp_login_url();' );
	chk( 'an umlaut slug is transliterated and works', form( $s->get( substr( $new, strlen( $s->host ) ) ) ) && ! str_contains( $new, '%' ), $new );
	$s->wp( 'option', 'update', 'jpkcom_hide_login_slug', 'm%c3%bcller' );
	chk( 'an umlaut slug stored by 1.2.x works again', form( $s->get( '/m%C3%BCller/' ) ) );
	$s->wp( 'jpkcom-hide-login', 'set-slug', SLUG );
	$id = $s->wp( 'post', 'create', '--post_type=page', '--post_title=' . SLUG, '--post_status=publish', '--porcelain' );
	chk( 'a later page cannot take the slug', SLUG . '-2' === $s->wp( 'post', 'get', $id, '--field=post_name' ) );
	$s->wp( 'post', 'delete', $id, '--force' ); // Its title would look like a leak in every menu.
	chk( 'self-test confirms the login URL', str_contains( $s->wp( 'jpkcom-hide-login', 'check' ), 'Login URL answers' ), $s->wp( 'jpkcom-hide-login', 'check' ) );

	$out = $s->wp( 'jpkcom-hide-login', 'check' );
	chk( 'check finds no leak on a healthy site', str_contains( $out, 'Success: None' ), $out );
	$s->mu( 'leak.php', "add_action( 'wp_footer', function () { echo '<script>var x=' . json_encode( [ 'u' => wp_login_url() ] ) . ';</script>'; } );" );
	chk( 'check finds a login URL in JSON', 1 === $s->wp_status( 'jpkcom-hide-login', 'check' ) );
	$s->mu( 'leak.php', "add_action( 'wp_footer', function () { echo '<a href=\"https://x.example/?to=' . rawurlencode( wp_login_url() ) . '\">x</a>'; } );" );
	chk( 'check finds an encoded login URL', 1 === $s->wp_status( 'jpkcom-hide-login', 'check' ) );
	$s->mu( 'leak.php', '' );

	section( 'Language switcher' );
	$s->exec( 'mkdir -p wp-content/languages && cat > wp-content/languages/de_DE.l10n.php <<< "<?php return [ \"language\" => \"de_DE\", \"messages\" => [ \"Username or Email Address\" => \"Benutzername oder E-Mail-Adresse\" ] ];" && touch wp-content/languages/de_DE.mo' );
	chk( 'wp_lang changes the texts of the login page', str_contains( $s->get( $L . '?wp_lang=de_DE' )['body'], 'Benutzername oder E-Mail-Adresse' ) );

	section( 'Answer for blocked requests' );
	$s->wp( 'option', 'update', 'jpkcom_hide_login_blocked_response', 'theme' );
	$theme = $s->get( '/gibt-es-nicht/' );
	preg_match( '#<title>.*?</title>#s', $theme['body'], $t );
	foreach ( [ '/wp-login.php', '/wp-admin/', '/wp-admin/customize.php' ] as $p ) {
		$r = $s->get( $p );
		chk( "theme 404 for {$p}", 404 === $r['status'] && str_contains( $r['body'], $t[0] ) && 1 === substr_count( $r['body'], '<html' ) && ! leaks( $r ), brief( $r ) );
	}
	$s->wp( 'option', 'update', 'jpkcom_hide_login_blocked_response', 'home' );
	$r = $s->get( '/wp-login.php' );
	chk( 'redirect to the home page', 302 === $r['status'] && $r['location'] === $s->host . '/', brief( $r ) );
	$s->wp( 'option', 'delete', 'jpkcom_hide_login_blocked_response' );

	section( 'Plain permalinks' );
	$s->wp( 'option', 'update', 'permalink_structure', '' );
	$s->exec( 'mv .htaccess .htaccess.off' );
	$url = $s->eval( 'echo wp_login_url();' );
	chk( 'the login URL switches to the query form', $url === $s->host . '/?' . SLUG, $url );
	$r = $s->get( '/?' . SLUG );
	preg_match( '#<form name="loginform"[^>]*action="([^"]+)"#', $r['body'], $a );
	$p = substr( html_entity_decode( $a[1] ?? '' ), strlen( $s->host ) );
	chk( 'and login works there', 302 === $s->login( $p ?: '/', 'admin', 'pw-admin', Site::ip() )['status'], $p );
	$r = $s->get( '/?' . SLUG . '&action=lostpassword' );
	chk( 'lost password works there', str_contains( $r['body'], 'lostpasswordform' ) );
	$s->wp( 'option', 'update', 'permalink_structure', '/%postname%/' );
	$s->wp( 'option', 'delete', 'jpkcom_hide_login_selftest' );
	preg_match( '#<form name="loginform"[^>]*action="([^"]+)"#', $s->get( '/?' . SLUG )['body'], $a );
	chk( 'the form of /?slug posts to /?slug even before the self-test', $s->host . '/?' . SLUG === ( $a[1] ?? '' ), $a[1] ?? 'no form' );
	chk( 'missing rewrite rules are detected and bridged', str_contains( $s->wp( 'jpkcom-hide-login', 'check' ), '/?' . SLUG ), $s->wp( 'jpkcom-hide-login', 'check' ) );
	chk( 'wp_login_url() then uses the working form', $s->host . '/?' . SLUG === $s->eval( 'echo wp_login_url();' ) );
	$s->mu( 'timeout.php', "add_filter( 'pre_http_request', fn() => new WP_Error( 'http_request_failed', 'cURL error 28' ) );" );
	$s->wp( 'jpkcom-hide-login', 'check' );
	chk( 'a self-test without an answer does not undo that', $s->host . '/?' . SLUG === $s->eval( 'echo wp_login_url();' ) );
	$s->mu( 'timeout.php', '' );
	$s->exec( 'mv .htaccess.off .htaccess' );
	$s->wp( 'jpkcom-hide-login', 'check' );
	chk( 'and returns to the pretty URL once it works', $s->host . $L === $s->eval( 'echo wp_login_url();' ) );

	section( 'wp-config.php switches' );
	$s->wp( 'config', 'set', 'JPKCOM_HIDE_LOGIN_SLUG', 'notzugang' );
	chk( 'JPKCOM_HIDE_LOGIN_SLUG wins over the stored slug', form( $s->get( '/notzugang/' ) ) && ! form( $s->get( $L ) ) );
	$s->wp( 'config', 'delete', 'JPKCOM_HIDE_LOGIN_SLUG' );
	$s->wp( 'config', 'set', 'JPKCOM_HIDE_LOGIN_DISABLE', 'true', '--raw' );
	$r = $s->get( '/wp-login.php' );
	chk( 'JPKCOM_HIDE_LOGIN_DISABLE opens wp-login.php', form( $r ) && ! leaks( $r ), brief( $r ) );
	$r = $s->get( '/wp-json/wp-abilities/v1/abilities/jpkcom-hide-login/get-status/run', [ '-u', "admin:{$pw}" ], Site::single_ip() );
	chk( 'the ability says that nothing is masked', 200 === $r['status'] && str_contains( $r['body'], '"mask_active":false' ) && str_contains( $r['body'], '"id":"disabled"' ), brief( $r ) );
	chk( 'and status then names the address that works', str_contains( $s->wp( 'jpkcom-hide-login', 'status' ), $s->host . '/wp-login.php' ) );
	$s->wp( 'config', 'delete', 'JPKCOM_HIDE_LOGIN_DISABLE' );

	section( 'Uninstall' );
	check_debug_log( $s );
	$s->wp( 'option', 'update', 'jpkcom_hide_login_delete_data', '1' );
	$s->wp( 'plugin', 'uninstall', 'jpkcom-hide-login', '--deactivate' );
	chk( 'uninstall removes the data when asked to', '0' === $s->wp( 'db', 'query', "SELECT COUNT(*) FROM wp_options WHERE option_name LIKE '%jpkcom\\_hide\\_login%'", '--skip-column-names' ), $s->wp( 'option', 'list', '--search=*jpkcom_hide_login*', '--field=option_name' ) );
}

function test_switches(): void {
	section( 'Switches in wp-config.php that are off by default' );
	$s = new Site( 'itswitches', 'single' );
	$s->wp( 'jpkcom-hide-login', 'set-slug', SLUG );
	$L   = '/' . SLUG . '/';
	$on  = static fn( string $name, string $value = 'true' ) => $s->wp( 'config', 'set', $name, $value, '--raw' );
	$off = static fn( string $name ) => $s->wp( 'config', 'delete', $name );
	$j   = jar();
	$s->login( $L, 'admin', 'pw-admin', Site::ip(), $j );

	section( 'JPKCOM_HIDE_LOGIN_BLOCK_REST_REDIRECT' );
	// The two ways a REST endpoint redirects: AI Engine calls wp_safe_redirect(),
	// ActivityPub and IndieAuth return a response with a Location header.
	$s->mu( 'restgate.php', "add_action( 'rest_api_init', function () {
		\$route = fn( \$name, \$callback ) => register_rest_route( 'it/v1', '/' . \$name, [ 'methods' => [ 'GET', 'POST' ], 'permission_callback' => '__return_true', 'callback' => \$callback ] );
		\$route( 'call', function () { wp_safe_redirect( wp_login_url( home_url( '/x' ) ) ); exit; } );
		\$route( 'answer', fn() => new WP_REST_Response( [ 'url' => wp_login_url() ], 302, [ 'Location' => wp_login_url() ] ) );
		\$route( 'nested', function () { wp_safe_redirect( add_query_arg( 'next', rawurlencode( wp_login_url() ), home_url( '/sso/' ) ) ); exit; } );
		\$route( 'other', function () { wp_safe_redirect( home_url( '/' . '" . SLUG . "-info/' ) ); exit; } );
	} );
	add_action( 'admin_post_nopriv_it', function () { wp_safe_redirect( wp_login_url() ); exit; } );
	add_action( 'wp_ajax_nopriv_it', function () { wp_safe_redirect( wp_login_url() ); exit; } );
	add_action( 'template_redirect', function () {
		if ( isset( \$_GET['bye'] ) ) { wp_logout(); }
		if ( isset( \$_GET['force'] ) || isset( \$_GET['bye'] ) ) { wp_safe_redirect( wp_login_url() ); exit; }
	} );" );
	foreach ( [ 'call', 'answer', 'nested' ] as $k ) {
		$r = $s->get( "/wp-json/it/v1/{$k}" );
		chk( "off: {$k} redirects visitors as before", 302 === $r['status'] && leaks( $r ), brief( $r ) );
	}
	$on( 'JPKCOM_HIDE_LOGIN_BLOCK_REST_REDIRECT' );
	foreach ( [ 'call', 'answer', 'nested' ] as $k ) {
		foreach ( [ "/wp-json/it/v1/{$k}", "/?rest_route=/it/v1/{$k}" ] as $p ) {
			$r = $s->get( $p );
			chk( "on: {$p} asks visitors to log in, without the address", 401 === $r['status'] && str_contains( $r['body'], 'log in' ) && ! leaks( $r ), brief( $r ) );
		}
		$r = $s->get( "/wp-json/it/v1/{$k}", [ '-X', 'POST', '-H', 'Accept: application/json' ] );
		chk( "on: {$k} does so by POST and in JSON", 401 === $r['status'] && null !== json_decode( $r['body'] ) && ! leaks( $r ), brief( $r ) );
		// Without a nonce core takes a logged-in browser for a visitor at the REST API.
		$r = $s->get( "/wp-json/it/v1/{$k}", [ '-b', $j ] );
		chk( "on: {$k} still redirects a logged-in browser", 302 === $r['status'] && leaks( $r ), brief( $r ) );
	}
	$r = $s->get( '/wp-json/it/v1/answer', [ '-H', 'Cookie: ' . $s->eval( 'echo LOGGED_IN_COOKIE;' ) . '=admin%7C9999999999%7Cx%7Cy' ] );
	chk( 'on: a forged login cookie does not help', 401 === $r['status'] && ! leaks( $r ), brief( $r ) );
	$r = $s->get( '/wp-json/it/v1/other' );
	chk( 'on: a page whose address merely begins with the slug is none of our business', 302 === $r['status'], brief( $r ) );
	foreach ( [ '/?force=1', '/wp-admin/admin-post.php?action=it', '/wp-admin/admin-ajax.php?action=it' ] as $p ) {
		$r = $s->get( $p );
		chk( "on: outside the REST API {$p} still leads to the login", 302 === $r['status'] && str_contains( $r['location'], $L ), brief( $r ) );
	}
	$j2 = jar();
	$s->login( $L, 'admin', 'pw-admin', Site::ip(), $j2 );
	$r = $s->get( '/?bye=1', [ '-b', $j2 ] );
	chk( 'on: so does a logout on the front end', 302 === $r['status'] && str_contains( $r['location'], $L ), brief( $r ) );
	$s->wp( 'option', 'update', 'permalink_structure', '' );
	$r = $s->get( '/?rest_route=/it/v1/answer' );
	chk( 'on: recognises the login URL with plain permalinks', 401 === $r['status'] && ! leaks( $r ), brief( $r ) );
	$s->wp( 'option', 'update', 'permalink_structure', '/%postname%/' );
	$on( 'JPKCOM_HIDE_LOGIN_BLOCK_REST_REDIRECT', "'false'" );
	chk( "the text 'false' does not switch it on", 302 === $s->get( '/wp-json/it/v1/call' )['status'] );
	$off( 'JPKCOM_HIDE_LOGIN_BLOCK_REST_REDIRECT' );

	section( 'JPKCOM_HIDE_LOGIN_SERVE_LATE' );
	// A plugin that attaches its field and its check to the login on `init` 10.
	$s->mu( 'captcha.php', "add_action( 'init', function () {
		add_action( 'login_form', function () { echo '<input name=\"it-captcha\">'; } );
		add_filter( 'authenticate', fn( \$u ) => isset( \$_POST['log'] ) && 'solved' !== ( \$_POST['it-captcha'] ?? '' ) ? new WP_Error( 'it', 'captcha missing' ) : \$u, 30 );
	} );" );
	$with = static fn( string $captcha ) => $s->get( $L, [ '-H', 'Cookie: wordpress_test_cookie=WP%20Cookie%20check', '-d', "log=admin&pwd=pw-admin&it-captcha={$captcha}" ], Site::ip() );
	$gate = "add_action( 'init', function () { if ( isset( \$_COOKIE['gate'] ) && 'wp-login.php' !== basename( \$_SERVER['SCRIPT_NAME'] ) ) { status_header( 503 ); die( 'maintenance' ); } } );";
	$s->mu( 'gate.php', $gate );
	$closed = [ '-H', 'Cookie: gate=1' ];
	chk( 'off: the login page comes before other plugins, as before', form( $s->get( $L, $closed ) ) );
	$on( 'JPKCOM_HIDE_LOGIN_SERVE_LATE' );
	$r = $s->get( $L );
	chk( 'on: a field added on init is there', form( $r ) && str_contains( $r['body'], 'it-captcha' ), brief( $r ) );
	$r = $with( '' );
	chk( 'on: and its check applies', 200 === $r['status'] && str_contains( errors( $r ), 'captcha missing' ), brief( $r ) );
	$r = $with( 'solved' );
	chk( 'on: login works', 302 === $r['status'] && str_ends_with( $r['location'], '/wp-admin/' ), brief( $r ) );
	chk( 'on: /?<slug> works', form( $s->get( '/?' . SLUG ) ) );
	chk( 'on: the documented price, a plugin on init may answer first', 503 === $s->get( $L, $closed )['status'] );
	foreach ( [ '/wp-login.php', '/wp-admin/', '/wp-admin/customize.php' ] as $p ) {
		$r = $s->get( $p, $closed );
		chk( "on: {$p} is still refused before other plugins run", 404 === $r['status'] && ! leaks( $r ), brief( $r ) );
	}
	chk( 'on: the self-test confirms the login URL', str_contains( $s->wp( 'jpkcom-hide-login', 'check' ), 'Login URL answers' ) );
	$s->mu( 'gate.php', str_replace( "isset( \$_COOKIE['gate'] )", '! defined( "WP_CLI" )', $gate ) );
	$out = $s->wp( 'jpkcom-hide-login', 'check' );
	chk( 'on: and notices when another plugin answers instead', ! str_contains( $out, 'Login URL answers' ) && str_contains( $out, 'JPKCOM_HIDE_LOGIN_SERVE_LATE' ), $out );
	$state = (array) json_decode( $s->wp( 'jpkcom-hide-login', 'status', '--format=json' ), true );
	chk( 'on: which status then reports, in spite of the earlier success', 'unknown' === ( $state['self_test'] ?? '' ) && [ 'selftest' => 'warning' ] === array_column( $state['problems'] ?? [], 'level', 'id' ), (string) json_encode( $state['problems'] ?? null ) );
	$s->mu( 'gate.php', '' );
	$j2 = jar();
	$s->get( $L, [ '-c', $j2, '-H', 'Cookie: wordpress_test_cookie=WP%20Cookie%20check', '-d', 'log=admin&pwd=pw-admin&it-captcha=solved' ], Site::ip() );
	$result = static fn(): string => (string) $s->eval( 'echo JPKCom_Hide_Login_Health::self_test_result();' );
	$off( 'JPKCOM_HIDE_LOGIN_SERVE_LATE' );
	$s->wp( 'jpkcom-hide-login', 'check' );
	$on( 'JPKCOM_HIDE_LOGIN_SERVE_LATE' );
	$s->mu( 'gate.php', "add_action( 'init', function () { if ( str_contains( \$_SERVER['REQUEST_URI'], '" . SLUG . "' ) && 'wp-login.php' !== basename( \$_SERVER['SCRIPT_NAME'] ) ) { status_header( 503 ); die( 'maintenance' ); } } );" );
	chk( 'on: the result from before the switch', 'ok' === $result(), $result() );
	$s->get( '/wp-admin/', [ '-b', $j2 ] );
	chk( 'on: is renewed with the next visit to the dashboard', 'unknown' === $result(), $result() );
	$s->mu( 'gate.php', '' );
	$s->mu( 'captcha.php', '' );
	$off( 'JPKCOM_HIDE_LOGIN_SERVE_LATE' );
	$s->wp( 'jpkcom-hide-login', 'check' );

	section( 'check knows plugins that give the login URL away' );
	$out = $s->wp( 'jpkcom-hide-login', 'check' );
	chk( 'a site without them is healthy', str_contains( $out, 'Success: None' ) && ! str_contains( $out, 'oauth' ), $out );
	// The cart of WooCommerce prints wpLoginUrl, percent-encoded within JSON.
	$cart = $s->wp( 'post', 'create', '--post_type=page', '--post_title=Cart', '--post_name=cart', '--post_status=publish', '--porcelain' );
	$s->wp( 'post', 'create', '--post_title=Newest', '--post_status=publish' );
	$s->mu( 'woo.php', "function wc_get_page_permalink( \$page ) { return 'cart' === \$page ? get_permalink( {$cart} ) : home_url(); }
		add_action( 'wp_footer', function () { if ( is_page( {$cart} ) ) { echo '<script>var s = JSON.parse( decodeURIComponent( \'' . rawurlencode( wp_json_encode( [ 'wpLoginUrl' => wp_login_url() ] ) ) . '\' ) );</script>'; } } );" );
	$out = $s->wp( 'jpkcom-hide-login', 'check' );
	chk( 'the cart of WooCommerce', 1 === preg_match( '#/cart/\s+200\s+YES#', $out ) && str_contains( $out, 'Error: 1 address' ), $out );
	$s->mu( 'woo.php', '' );
	$s->mu( 'aiengine.php', "define( 'MWAI_VERSION', 'test' ); add_action( 'rest_api_init', fn() => register_rest_route( 'mcp/v1', '/oauth/authorize', [ [ 'methods' => 'GET', 'permission_callback' => '__return_true', 'callback' => fn() => new WP_Error( 'x', 'x', [ 'status' => 400 ] ) ], [ 'methods' => 'POST', 'permission_callback' => '__return_true', 'callback' => function () { wp_safe_redirect( wp_login_url() ); exit; } ] ] ) );" );
	$out = $s->wp( 'jpkcom-hide-login', 'check' );
	chk( 'the MCP login of AI Engine, which only a POST request shows', 1 === preg_match( '#POST \S+/oauth/authorize\s+302\s+YES#', $out ) && str_contains( $out, 'Error: 1 address' ), $out );
	$on( 'JPKCOM_HIDE_LOGIN_BLOCK_REST_REDIRECT' );
	$out = $s->wp( 'jpkcom-hide-login', 'check' );
	chk( 'which the switch closes', str_contains( $out, 'Success: None' ) && str_contains( $out, 'oauth/authorize' ), $out );
	$off( 'JPKCOM_HIDE_LOGIN_BLOCK_REST_REDIRECT' );
	check_debug_log( $s );
}

function test_foreign(): void {
	section( 'Logins that another website sends' );
	$s = new Site( 'itforeign', 'single' );
	$L = '/' . SLUG . '/';
	$s->wp( 'jpkcom-hide-login', 'set-slug', SLUG );
	$s->wp( 'config', 'set', 'JPKCOM_HIDE_LOGIN_LOG_BLOCKS', 'true', '--raw' );
	$s->mu( 'mails.php', MAIL_TRAP );
	// A login form on the front end, a directory service, a plugin that counts how
	// often a password is checked, and a firewall that bans whom it hears of.
	$s->mu( 'front.php', "add_action( 'template_redirect', function () {
		if ( ! isset( \$_POST['front'] ) ) { return; }
		\$u = wp_signon( [ 'user_login' => wp_unslash( \$_POST['front'] ), 'user_password' => wp_unslash( \$_POST['secret'] ) ] );
		die( is_wp_error( \$u ) ? implode( ',', \$u->get_error_codes() ) . ' ' . implode( ' ', \$u->get_error_messages() ) : 'welcome' );
	} );
	function it_log( \$file ) { file_put_contents( WP_CONTENT_DIR . '/' . \$file, 'x', FILE_APPEND ); }
	add_filter( 'check_password', function ( \$ok ) { it_log( 'checked.log' ); return \$ok; } );
	add_filter( 'authenticate', fn( \$u, \$n, \$p ) => 'directory' === \$p ? get_user_by( 'login', 'admin' ) : \$u, 10, 3 );
	add_action( 'jpkcom_hide_login_ip_blocked', fn() => it_log( 'firewall.log' ) );
	add_action( 'jpkcom_hide_login_failed_login', fn() => it_log( 'firewall.log' ) );" );
	foreach ( [ 'anna', 'bert' ] as $user ) {
		$s->wp( 'user', 'create', $user, "{$user}@example.com" );
	}
	$count = static fn( string $file ): int => strlen( $s->exec( "cat wp-content/{$file} 2>/dev/null" ) );
	$own   = [ '-H', 'Sec-Fetch-Site: same-origin', '-H', "Origin: {$s->host}" ];
	$page  = static fn( string $pw, string $ip, array $headers, string $user = 'admin' ) => $s->get( $L, [ ...$headers, '-H', 'Cookie: wordpress_test_cookie=WP%20Cookie%20check', '-d', "log={$user}&pwd={$pw}" ], $ip );
	$front = static fn( string $pw, string $ip, array $headers ) => $s->get( '/', [ ...$headers, '-d', "front=admin&secret={$pw}" ], $ip );
	$in    = static fn( array $r ): bool => 302 === $r['status'] && str_ends_with( $r['location'], '/wp-admin/' ) || 'welcome' === $r['body'];
	$text  = static fn( array $r ): string => errors( $r ) ?: $r['body'];

	foreach ( [ 'login page' => $page, 'front-end form' => $front ] as $form => $send ) {
		foreach ( FOREIGN as $name => $headers ) {
			$ip    = Site::single_ip();
			$first = $send( 'pw-admin', $ip, $headers );
			for ( $i = 0; $i < 6; $i++ ) {
				$wrong = $send( 'wrong', $ip, $headers );
			}
			$checked = $count( 'checked.log' );
			$right   = $send( 'pw-admin', $ip, $headers );
			chk( "{$form}, {$name}: the right password works, so a form on another domain does", $in( $first ), brief( $first ) );
			chk( "{$form}, {$name}: after five wrong ones it is refused, like a wrong one", ! $in( $right ) && str_contains( $text( $right ), 'Too many failed login attempts' ) && $text( $right ) === $text( $wrong ), $text( $right ) );
			chk( "{$form}, {$name}: without checking it", $checked === $count( 'checked.log' ) && $checked > 0 );
			chk( "{$form}, {$name}: a directory service does not help", ! $in( $send( 'directory', $ip, $headers ) ) );
			$r = $s->get( $L, $headers, $ip );
			chk( "{$form}, {$name}: a link to the login page shows no error", form( $r ) && '' === errors( $r ), errors( $r ) );
			chk( "{$form}, {$name}: the visitor can log in everywhere", $in( $page( 'pw-admin', $ip, $own ) ) && $in( $front( 'pw-admin', $ip, $own ) ) && $in( $page( 'pw-admin', $ip, [] ) ) );
			$last = $ip;
		}
	}

	section( 'Neither the list of blocks nor a firewall knows of it' );
	chk( 'no entry in the list', ! str_contains( $s->wp( 'jpkcom-hide-login', 'blocked', 'list' ), '8.8.4.' ) );
	chk( 'no line for fail2ban', ! str_contains( $s->exec( 'cat wp-content/debug.log 2>/dev/null' ), 'blocked ip=' ) );
	chk( 'no hook that names the address', 0 === $count( 'firewall.log' ) );
	$cross = FOREIGN['HTTPS'];
	chk( 'blocked remove lifts it and says so', str_contains( $s->wp( 'jpkcom-hide-login', 'blocked', 'remove', $last ), 'no longer blocked' ) && $in( $page( 'pw-admin', $last, $cross ) ) );
	$refuse = static function () use ( $page, $cross ): string {
		$ip = Site::single_ip();
		for ( $i = 0; $i < 5; $i++ ) {
			$page( 'wrong', $ip, $cross );
		}
		return $ip;
	};
	$ip  = $refuse();
	$out = $s->wp( 'jpkcom-hide-login', 'blocked', 'clear' );
	chk( 'so does blocked clear, without claiming that there was nothing to do', $in( $page( 'pw-admin', $ip, $cross ) ) && ! str_contains( $out, 'Nothing to clear' ), $out );
	$j = jar();
	$s->login( $L, 'admin', 'pw-admin', Site::ip(), $j );
	$settings = static fn(): string => $s->get( '/wp-admin/options-general.php?page=jpkcom-hide-login', [ '-b', $j ] )['body'];
	$click    = static function ( string $action, string $ip = '' ) use ( $s, $j, $settings ): void {
		preg_match( '#name="action" value="jpkcom_hide_login_' . $action . '".*?</form>#s', $settings(), $f );
		preg_match( '#name="jpkcom_hide_login_nonce" value="([^"]+)"#', $f[0] ?? '', $w );
		$s->get( '/wp-admin/admin-post.php', [ '-b', $j, '-d', "action=jpkcom_hide_login_{$action}&jpkcom_hide_login_nonce=" . ( $w[1] ?? '' ) . "&whitelist_ip={$ip}" ] );
	};
	$ip   = $refuse();
	$html = $settings();
	chk( 'the settings page lists no address but says that there may be refusals', str_contains( $html, 'No IPs are currently blocked.' ) && str_contains( $html, 'not listed' ) );
	$click( 'clear_blocks' );
	chk( 'and its button "Clear all" lifts them while the list is empty', $in( $page( 'pw-admin', $ip, $cross ) ) );
	$listed = Site::single_ip();
	// Accounts of their own from here on: "admin" counts as under attack by now.
	for ( $i = 0; $i < 5; $i++ ) {
		$page( 'wrong', $listed, $own, 'anna' );
	}
	chk( 'normal failures are reported as ever', 6 === $count( 'firewall.log' ) && str_contains( $s->exec( 'cat wp-content/debug.log' ), "blocked ip={$listed} duration=600 level=1" ) );
	chk( 'and refuse foreign logins too', ! $in( $page( 'pw-admin', $listed, $cross ) ) );
	$ip = $refuse(); // The form is only there because $listed is blocked.
	$click( 'unblock', $ip );
	chk( 'the button "Unblock" lifts it', $in( $page( 'pw-admin', $ip, $cross ) ) );
	$ip = $refuse();
	$click( 'clear_blocks' );
	chk( 'the button "Clear all" lifts it together with the blocks', $in( $page( 'pw-admin', $ip, $cross ) ) && $in( $page( 'pw-admin', $listed, $own ) ) );

	section( 'Scripts gain little' );
	$ip = Site::single_ip();
	$s->exec( 'rm -f wp-content/checked.log' );
	for ( $i = 0; $i < 9; $i++ ) {
		$page( 'wrong', $ip, $cross, 'bert' );
		$page( 'wrong', $ip, [], 'bert' );
	}
	chk( 'whoever sends both kinds gets one more budget of the same size', 10 === $count( 'checked.log' ), (string) $count( 'checked.log' ) );
	$ip = Site::single_ip();
	sh( [ 'bash', '-c', "seq 30 | xargs -P 30 -I{} curl -s -o /dev/null --resolve {$s->name}.lab.test:18099:127.0.0.1 -H 'X-Forwarded-For: {$ip}' -H 'Sec-Fetch-Site: cross-site' -H 'Cookie: wordpress_test_cookie=WP%20Cookie%20check' -d 'log=admin&pwd=wrong' '{$s->host}{$L}?{}'" ] );
	$r = $page( 'pw-admin', $ip, $cross );
	chk( 'a burst of parallel guesses ends in a refusal of ten minutes', str_contains( errors( $r ), 'try again in 10 minutes' ), brief( $r ) );
	chk( 'and leaves the login page open', $in( $page( 'pw-admin', $ip, $own ) ) );

	section( 'Password-reset mails' );
	$ip    = Site::single_ip();
	$reset = static fn( array $headers ) => $s->get( $L . '?action=lostpassword', [ ...$headers, '-d', 'user_login=admin' ], $ip );
	$s->mails();
	for ( $i = 0; $i < 7; $i++ ) {
		$reset( $cross );
	}
	$sent = count( $s->mails() );
	chk( 'another website can have five sent', 5 === $sent, (string) $sent );
	$reset( $own );
	chk( 'and the visitor can still ask for one', 1 === count( $s->mails() ) );

	section( 'Uninstall' );
	$refuse();
	$rows = static fn(): string => $s->wp( 'db', 'query', "SELECT COUNT(*) FROM wp_options WHERE option_name LIKE '%jpkcom\\_hide\\_login\\_foreign%' OR option_name LIKE '%jpkcom\\_hide\\_login\\_resets\\_foreign%'", '--skip-column-names' );
	chk( 'there is something to remove', (int) $rows() > 3, $rows() );
	check_debug_log( $s );
	$s->wp( 'plugin', 'uninstall', 'jpkcom-hide-login', '--deactivate' );
	chk( 'and it goes, even if the settings stay', '0' === $rows(), $rows() );
}

function test_subdir(): void {
	section( 'WordPress in a subdirectory' );
	$s = new Site( 'itsubdir', 'subdir' );
	$s->wp( 'jpkcom-hide-login', 'set-slug', SLUG );
	chk( 'the slug serves the login form', form( $s->get( '/blog/' . SLUG . '/' ) ) );
	chk( 'login works', 302 === $s->login( '/blog/' . SLUG . '/', 'admin', 'pw-admin', Site::ip() )['status'] );
	check_probes( $s, '/blog' );
	check_debug_log( $s );
}

function test_coredir(): void {
	section( 'Core in its own directory' );
	$s = new Site( 'itcoredir', 'coredir' );
	$s->wp( 'jpkcom-hide-login', 'set-slug', SLUG );
	chk( 'the slug serves the login form', form( $s->get( '/' . SLUG . '/' ) ) );
	$j = jar();
	chk( 'login works', 302 === $s->login( '/' . SLUG . '/', 'admin', 'pw-admin', Site::ip(), $j )['status'] );
	chk( 'dashboard opens', 200 === $s->get( '/wp/wp-admin/', [ '-b', $j ] )['status'] );
	check_probes( $s, '/wp' );
	check_probes( $s );
	check_debug_log( $s );
}

function test_ms(): void {
	section( 'Subdirectory multisite' );
	$s = new Site( 'itms', 'ms' );
	$s->mu( 'mails.php', MAIL_TRAP );
	$s->wp( 'jpkcom-hide-login', 'set-slug', SLUG, '--network' );
	$L = '/' . SLUG . '/';
	chk( 'main site serves the form', form( $s->get( $L ) ) );
	chk( 'subsite serves the form', form( $s->get( '/site2' . $L ) ) );
	$j = jar();
	$r = $s->login( '/site2' . $L, 'admin', 'pw-admin', Site::ip(), $j );
	chk( 'login on the subsite works', 302 === $r['status'] && str_contains( $r['location'], '/site2/wp-admin/' ), brief( $r ) );
	chk( 'network admin opens', 200 === $s->get( '/wp-admin/network/', [ '-b', $j ] )['status'] );
	chk( 'network settings page renders', str_contains( $s->get( '/wp-admin/network/settings.php?page=jpkcom-hide-login-network', [ '-b', $j ] )['body'], 'jpkcom_hide_login_network_slug' ) );
	check_probes( $s );
	check_probes( $s, '/site2' );

	foreach ( [ '', '2_' ] as $t ) {
		$s->wp( 'db', 'query', "UPDATE wp_{$t}options SET option_value = '60000' WHERE option_name = 'db_version'" );
	}
	$s->get( '/wp-admin/network/upgrade.php?action=upgrade', [ '-b', $j ] );
	$v = $s->wp( 'db', 'query', "SELECT option_value FROM wp_options WHERE option_name = 'db_version' UNION ALL SELECT option_value FROM wp_2_options WHERE option_name = 'db_version'", '--skip-column-names' );
	chk( '"Upgrade Network" reaches every site', ! str_contains( $v, '60000' ), $v );
	chk( 'but visitors still cannot open the network upgrade page', 404 === $s->get( '/wp-admin/network/upgrade.php' )['status'] );
	chk( 'the main site cannot take the path of another site', 0 !== $s->wp_status( 'jpkcom-hide-login', 'set-slug', 'site2' ) );

	section( 'Network-wide protection' );
	$ip = Site::ip();
	for ( $i = 0; $i < 5; $i++ ) {
		$s->login( $L, 'admin', 'wrong', $ip );
	}
	chk( 'a block on one site applies to the others', 200 === $s->login( '/site2' . $L, 'admin', 'pw-admin', $ip )['status'] );
	$s->wp( 'user', 'create', 'subadm', 'subadm@example.com', '--user_pass=pw-subadm', '--role=administrator', "--url={$s->host}/site2" );
	$j3 = jar();
	$s->login( '/site2' . $L, 'subadm', 'pw-subadm', Site::ip(), $j3 );
	$page = $s->get( '/site2/wp-admin/options-general.php?page=jpkcom-hide-login', [ '-b', $j3 ] );
	chk( 'a subsite admin sees no whitelist form', 200 === $page['status'] && ! str_contains( $page['body'], 'whitelist_ip' ) );
	$s->get( '/site2/wp-admin/admin-post.php', [ '-b', $j3, '-d', 'action=jpkcom_hide_login_add_whitelist&whitelist_ip=8.8.8.8' ] );
	chk( 'and cannot add an entry', ! str_contains( $s->wp( 'jpkcom-hide-login', 'whitelist', 'list' ), '8.8.8.8' ) );

	$s->mu( 'apppass.php', "add_filter( 'wp_is_application_passwords_available', '__return_true' );" );
	foreach ( [ 'admin' => 200, 'subadm' => 403 ] as $user => $status ) {
		$pw = $s->wp( 'user', 'application-password', 'create', $user, 'test', '--porcelain' );
		$r  = $s->get( '/site2/wp-json/wp-abilities/v1/abilities/jpkcom-hide-login/get-status/run', [ '-u', "{$user}:{$pw}" ], Site::single_ip() );
		chk( "ability get-status on a subsite, {$user}: {$status}", $status === $r['status'] && ! leaks( $r ), brief( $r ) );
	}

	$ip   = Site::single_ip();
	$send = static fn( string $site, string $pw, array $headers ) => $s->get( $site . $L, [ ...$headers, '-H', 'Cookie: wordpress_test_cookie=WP%20Cookie%20check', '-d', "log=admin&pwd={$pw}" ], $ip );
	for ( $i = 0; $i < 5; $i++ ) {
		$send( 0 === $i % 2 ? '' : '/site2', 'wrong', FOREIGN['HTTPS'] );
	}
	foreach ( [ '' => 'main site', '/site2' => 'subsite' ] as $site => $name ) {
		$r = $send( $site, 'pw-admin', FOREIGN['HTTPS'] );
		chk( "logins sent by other websites are counted across the network, {$name}", str_contains( errors( $r ), 'Too many failed login attempts' ), brief( $r ) );
		chk( "but the visitor can log in, {$name}", 302 === $send( $site, 'pw-admin', [] )['status'] );
	}
	$where = $s->wp( 'db', 'query', "SELECT ( SELECT COUNT(*) FROM wp_sitemeta WHERE meta_key LIKE '%hide\\_login\\_foreign%' ) > 0, ( SELECT COUNT(*) FROM wp_options WHERE option_name LIKE '%hide\\_login\\_foreign%' ), ( SELECT COUNT(*) FROM wp_2_options WHERE option_name LIKE '%hide\\_login\\_foreign%' )", '--skip-column-names' );
	chk( 'and stored in one place', "1\t0\t0" === $where, $where );
	$s->wp( 'jpkcom-hide-login', 'blocked', 'remove', $ip );
	chk( 'where unblocking finds it', 302 === $send( '/site2', 'pw-admin', FOREIGN['HTTPS'] )['status'] );

	section( 'Signup' );
	$s->wp( 'network', 'meta', 'update', '1', 'registration', 'user' );
	$g = $s->get( $L . '?action=signup' );
	chk( 'signup page is one HTML document', 200 === $g['status'] && 1 === substr_count( $g['body'], '<html' ), brief( $g ) );
	preg_match( '#<form id="setupform"[^>]*action="([^"]+)"#', $g['body'], $a );
	preg_match_all( '#<input[^>]*type=[\'"]hidden[\'"][^>]*>#', strstr( $g['body'], 'setupform' ) ?: '', $h );
	$d = [ 'user_name' => 'neuling', 'user_email' => 'neuling@example.com', 'signup_for' => 'user' ];
	foreach ( $h[0] as $i ) {
		if ( preg_match( '#name=[\'"]([^\'"]+)#', $i, $n ) && preg_match( '#value=[\'"]([^\'"]*)#', $i, $v ) ) {
			$d[ $n[1] ] = $v[1];
		}
	}
	$p = substr( html_entity_decode( $a[1] ?? '' ), strlen( $s->host ) ) ?: '/';
	$n = static fn() => (int) $s->wp( 'db', 'query', "SELECT COUNT(*) FROM wp_signups WHERE user_login LIKE 'neuling%'", '--skip-column-names' );
	$s->get( $p, [ '-d', http_build_query( $d ) ] );
	chk( 'signup can be submitted', 1 === $n(), $p );
	unset( $d['_signup_form'] );
	$s->get( $p, [ '-d', http_build_query( [ 'user_name' => 'neulingb', 'user_email' => 'b@example.com' ] + $d ) ] );
	chk( 'but not without its nonce', 1 === $n() );

	section( 'Sites with their own slug' );
	$s->wp( 'site', 'option', 'delete', 'jpkcom_hide_login_network_slug' );
	$s->wp( 'jpkcom-hide-login', 'set-slug', SLUG );
	$s->wp( 'jpkcom-hide-login', 'set-slug', 'seitezwei', "--url={$s->host}/site2" );
	$g = $s->get( '/site2/seitezwei/?action=lostpassword' );
	preg_match( '#id="lostpasswordform"[^>]*action="([^"]+)"#', $g['body'], $a );
	$s->mails();
	$p = substr( html_entity_decode( $a[1] ?? '' ), strlen( $s->host ) ) ?: '/';
	$r = $s->get( $p, [ '-d', 'user_login=subadm' ], Site::ip() );
	$m = $s->mails()[0]['message'] ?? '';
	preg_match( '#http\S*key=\S*#', $m, $u );
	chk( 'lost password works on a site with its own slug', 302 === $r['status'] && 302 === $s->get( substr( $u[0] ?? '/', strlen( $s->host ) ) )['status'], $p . ' ' . $m );
	$s->mails();
	$s->eval( "wpmu_welcome_notification( 2, 1, 'x', 'Site2' );" );
	$m = $s->mails()[0]['message'] ?? '';
	chk( 'the welcome mail names the masked URL', str_contains( $m, '/site2/seitezwei/' ) && ! str_contains( $m, 'wp-login.php' ), $m );
	chk( 'wp_login_url() follows switch_to_blog()', $s->host . '/site2/seitezwei/' === $s->eval( 'switch_to_blog( 2 ); echo wp_login_url();' ) );

	section( 'JPKCOM_HIDE_LOGIN_BLOCK_REST_REDIRECT in a network' );
	$s->mu( 'restgate.php', "add_action( 'rest_api_init', fn() => register_rest_route( 'it/v1', '/to/(?P<id>\\d+)', [ 'permission_callback' => '__return_true', 'callback' => function ( \$q ) { switch_to_blog( (int) \$q['id'] ); \$u = wp_login_url(); restore_current_blog(); wp_safe_redirect( \$u ); exit; } ] ) );" );
	$to = static fn( string $site, int $id ) => $s->get( "{$site}/wp-json/it/v1/to/{$id}" );
	chk( 'off: a site redirects to the login of another', str_contains( $to( '', 2 )['location'], 'seitezwei' ) );
	$s->wp( 'config', 'set', 'JPKCOM_HIDE_LOGIN_BLOCK_REST_REDIRECT', 'true', '--raw' );
	foreach ( [ '' => 'main site', '/site2' => 'subsite' ] as $site => $name ) {
		foreach ( [ 1 => SLUG, 2 => 'seitezwei' ] as $id => $slug ) {
			$r = $to( $site, $id );
			chk( "on: {$name} to site {$id}", 401 === $r['status'] && ! leaks( $r, $slug ), brief( $r ) );
		}
	}
	$s->wp( 'config', 'delete', 'JPKCOM_HIDE_LOGIN_BLOCK_REST_REDIRECT' );
	check_debug_log( $s );
}

foreach ( array_slice( $argv, 1 ) ?: [ 'single', 'switches', 'foreign', 'subdir', 'coredir', 'ms' ] as $layout ) {
	( 'test_' . $layout )();
}

printf( "\n  %d passed, %d failed\n", $GLOBALS['ok'], count( $GLOBALS['bad'] ) );
foreach ( $GLOBALS['bad'] as $b ) {
	echo "    - {$b}\n";
}
exit( $GLOBALS['bad'] ? 1 : 0 );
