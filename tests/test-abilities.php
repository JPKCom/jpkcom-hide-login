<?php
/**
 * Tests for the Abilities API integration.
 *
 * The one promise that matters: the answer contains neither the login slug, nor
 * the login URL, nor any address - not even inside the description of a problem,
 * although the texts of the settings page name whitelist entries and the address
 * of the visitor. Besides that the registration shape (the pitfalls of the input
 * schema), permission, the error boundary and the switch in wp-config.php.
 *
 * Runs itself once per mode, since constants and classes cannot be undone:
 * 'base' (no WP_Ability), '71' and '72' (WP_Ability without and with
 * get_required_capabilities()), 'cli' (under WP_CLI), 'unmasked'
 * (JPKCOM_HIDE_LOGIN_DISABLE), 'off', 'offtext' and 'nonsense' (values of
 * JPKCOM_HIDE_LOGIN_ABILITIES).
 *
 * Run with:
 *     php tests/test-abilities.php
 *
 * @package JPKCom_Hide_Login
 * @since 1.4.0
 */

declare(strict_types=1);

$mode = $argv[1] ?? '';

if ( '' === $mode ) {
	$failed = 0;

	foreach ( [ 'base', '71', '72', 'cli', 'unmasked', 'off', 'offtext', 'nonsense' ] as $m ) {
		echo "\n=== {$m}\n";
		passthru( escapeshellarg( PHP_BINARY ) . ' -d memory_limit=256M ' . escapeshellarg( __FILE__ ) . ' ' . $m . ' 2>&1', $status );
		$failed += 0 === $status ? 0 : 1;
	}

	echo 0 === $failed ? "\n  all modes passed\n" : "\n  {$failed} mode(s) FAILED\n";
	exit( $failed > 0 ? 1 : 0 );
}

match ( $mode ) {
	'cli'      => define( 'WP_CLI', true ),
	'unmasked' => define( 'JPKCOM_HIDE_LOGIN_DISABLE', true ),
	'off'      => define( 'JPKCOM_HIDE_LOGIN_ABILITIES', false ),
	'offtext'  => define( 'JPKCOM_HIDE_LOGIN_ABILITIES', 'false' ),
	'nonsense' => define( 'JPKCOM_HIDE_LOGIN_ABILITIES', 'sometimes' ),
	default    => null,
};

if ( '71' === $mode ) {
	class WP_Ability {}
} elseif ( '72' === $mode ) {
	class WP_Ability {
		public function get_required_capabilities(): array { return []; }
	}
}

require_once __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/../includes/class-ip-manager.php';
require_once __DIR__ . '/../includes/class-health.php';
require_once __DIR__ . '/../includes/class-abilities.php';

const SECRET_SLUG = 'geheimtuer';
const NAME        = 'jpkcom-hide-login/get-status';

$GLOBALS['__abilities']  = [];
$GLOBALS['__categories'] = [];
function wp_register_ability( string $name, array $args ) { $GLOBALS['__abilities'][ $name ] = $args; return new stdClass(); }
function wp_register_ability_category( string $slug, array $args ) { $GLOBALS['__categories'][ $slug ] = $args; return new stdClass(); }
function wp_has_ability_category( string $slug ): bool { return isset( $GLOBALS['__categories'][ $slug ] ); }

/** Answers colliding_post(). */
$GLOBALS['wpdb'] = new class() {
	public string $posts = 'wp_posts';
	public ?string $id   = null;
	public bool $broken  = false;
	public function prepare( string $sql, mixed ...$args ): string { return $sql; }
	public function get_var( string $sql ): ?string {
		if ( $this->broken ) {
			throw new RuntimeException( 'secret detail ' . SECRET_SLUG );
		}
		return $this->id;
	}
};

$ipm       = new JPKCom_Hide_Login_IP_Manager();
$abilities = new JPKCom_Hide_Login_Abilities( $ipm, new JPKCom_Hide_Login_Health( $ipm ) );

/** Violations of the JSON Schema subset the plugin declares. */
function violations( mixed $value, array $schema, string $path = '$' ): array {
	$type = match ( true ) {
		is_bool( $value )                             => 'boolean',
		is_int( $value )                              => 'integer',
		is_string( $value )                           => 'string',
		is_array( $value ) && array_is_list( $value ) => 'array',
		is_array( $value )                            => 'object',
		default                                       => gettype( $value ),
	};

	if ( $type !== $schema['type'] ) {
		return [ "{$path}: {$type} instead of {$schema['type']}" ];
	}

	$found = isset( $schema['enum'] ) && ! in_array( $value, $schema['enum'], true ) ? [ "{$path}: not in enum" ] : [];

	if ( 'object' === $type ) {
		foreach ( array_diff( array_keys( $schema['properties'] ), array_keys( $value ) ) as $key ) {
			$found[] = "{$path}.{$key}: missing";
		}
		foreach ( $value as $key => $item ) {
			$found = [ ...$found, ...( isset( $schema['properties'][ $key ] ) ? violations( $item, $schema['properties'][ $key ], "{$path}.{$key}" ) : [ "{$path}.{$key}: not declared" ] ) ];
		}
	} elseif ( 'array' === $type ) {
		foreach ( $value as $i => $item ) {
			$found = [ ...$found, ...violations( $item, $schema['items'], "{$path}[{$i}]" ) ];
		}
	}

	return $found;
}

/** Register everything anew and return the arguments of the ability. */
function registered( JPKCom_Hide_Login_Abilities $abilities ): array {
	$GLOBALS['__abilities'] = $GLOBALS['__categories'] = [];
	$abilities->register_category();
	$abilities->register_abilities();
	return $GLOBALS['__abilities'][ NAME ] ?? [];
}

// ---------------------------------------------------------------------------
if ( in_array( $mode, [ 'off', 'offtext' ], true ) ) {
	section( 'Switched off by JPKCOM_HIDE_LOGIN_ABILITIES' );
	registered( $abilities );
	chk( 'nothing is registered', [] === $GLOBALS['__abilities'] && [] === $GLOBALS['__categories'] );
	exit( summary() );
}

if ( 'nonsense' === $mode ) {
	section( 'A value that is no boolean' );
	chk( 'is ignored', [] !== registered( $abilities ) );
	exit( summary() );
}

if ( in_array( $mode, [ '71', '72' ], true ) ) {
	section( 'required_capabilities' );
	reset_state();
	$declared = static fn(): ?array => registered( $abilities )['required_capabilities'] ?? null;
	$expected = static fn( string $cap ): ?array => '72' === $mode ? [ $cap ] : null;
	chk( 'default', $expected( 'manage_options' ) === $declared(), (string) json_encode( $declared() ) );
	add_filter( 'jpkcom_hide_login_ability_capability', static fn() => 'manage_security' );
	chk( 'follows the filter', $expected( 'manage_security' ) === $declared(), (string) json_encode( $declared() ) );
	// Core refuses the whole registration if the list holds a blank string.
	foreach ( [ '', '  ', null, [ 'read' ] ] as $bad ) {
		add_filter( 'jpkcom_hide_login_ability_capability', static fn() => $bad );
		chk( 'falls back for ' . json_encode( $bad ), $expected( 'manage_options' ) === $declared(), (string) json_encode( $declared() ) );
	}
	exit( summary() );
}

if ( 'cli' === $mode ) {
	section( 'Under WP-CLI there is no visitor to judge' );
	// A proxy that would be reported for a web request, see below.
	reset_state( [ 'REMOTE_ADDR' => '10.0.0.7' ], [ 'jpkcom_hide_login_slug' => SECRET_SLUG ] );
	$out = $abilities->get_status();
	chk( 'visitor_checked is false', false === $out['visitor_checked'] );
	chk( 'and no proxy is reported', [] === array_intersect( [ 'proxy', 'header', 'forwarded' ], array_column( $out['problems'], 'id' ) ) );
	exit( summary() );
}

/** As much as possible is wrong at once. */
function troubled( JPKCom_Hide_Login_IP_Manager $ipm, array $server, string $slug = SECRET_SLUG ): void {
	reset_state( $server, [
		'jpkcom_hide_login_slug'         => $slug,
		'jpkcom_hide_login_selftest'     => [ 'slug' => $slug, 'result' => 'failed', 'time' => time() ],
		'jpkcom_hide_login_ip_whitelist' => [ '0.0.0.0/0', '11.0.0.0/7', '14.0.0.0/7', '198.51.100.77' ],
		'comment_registration'           => 1,
	] );
	$GLOBALS['wpdb']->id = '12';
	$ipm->block_ip( '203.0.113.50', 600 );
	$ipm->block_ip( '203.0.113.51', 600 );
}

$secrets = [ SECRET_SLUG, 'example.test', '0.0.0.0', '11.0.0', '14.0.0', '198.51.100', '203.0.113', '10.0.0.7', '8.8.4.4', '8.8.8.8' ];
$clean   = static fn( array $out ): bool => [] === array_filter( $secrets, static fn( string $s ): bool => str_contains( (string) json_encode( $out, JSON_UNESCAPED_SLASHES ), $s ) );

if ( 'unmasked' === $mode ) {
	section( 'Masking switched off by JPKCOM_HIDE_LOGIN_DISABLE' );
	troubled( $ipm, [ 'REMOTE_ADDR' => '10.0.0.7' ] );
	$out = $abilities->get_status();
	$ids = array_column( $out['problems'], 'id' );
	chk( 'mask_active is false', false === $out['mask_active'] );
	chk( 'the reason is named', in_array( 'disabled', $ids, true ) );
	chk( 'and does not hide the problems of the protection', [] === array_diff( [ 'whitelist_all', 'whitelist_broad', 'proxy' ], $ids ), implode( ',', $ids ) );
	chk( 'no secret in the answer', $clean( $out ) );
	chk( 'matches the output schema', [] === violations( $out, registered( $abilities )['output_schema'] ) );
	exit( summary() );
}

// ---------------------------------------------------------------------------
section( 'Registration' );
reset_state();
$args = registered( $abilities );
$in   = $args['input_schema'] ?? [];
chk( 'one ability, get-status', [ NAME ] === array_keys( $GLOBALS['__abilities'] ) );
chk( 'in the category it shares with the other JPKCom plugins', [ 'jpkcom-site' ] === array_keys( $GLOBALS['__categories'] ) && 'jpkcom-site' === ( $args['category'] ?? '' ) );
$GLOBALS['__categories'] = [ 'jpkcom-site' => 'first' ];
$abilities->register_category();
chk( 'a category that exists is left alone', [ 'jpkcom-site' => 'first' ] === $GLOBALS['__categories'] );
chk( 'input: no properties key (an empty object is a fatal error in core, [] no valid schema)', 'object' === $in['type'] && ! array_key_exists( 'properties', $in ) );
chk( 'input: unknown keys are refused', false === $in['additionalProperties'] );
chk( 'input: the default is an empty object', '{}' === json_encode( $in['default'] ) );
chk( 'read-only', [ 'readonly' => true, 'destructive' => false, 'idempotent' => true ] === $args['meta']['annotations'] );
chk( 'offered over REST and MCP', true === $args['meta']['show_in_rest'] && true === $args['meta']['mcp']['public'] );
chk( 'no required_capabilities without support for them', ! array_key_exists( 'required_capabilities', $args ) );
add_filter( 'jpkcom_hide_login_ability_meta', static fn( array $m ) => [ 'show_in_rest' => false ] + $m );
chk( 'the meta filter can withdraw it', false === registered( $abilities )['meta']['show_in_rest'] );
add_filter( 'jpkcom_hide_login_ability_meta', static fn() => 'nonsense' );
chk( 'a meta filter that returns nonsense is ignored', true === registered( $abilities )['meta']['annotations']['readonly'] );

section( 'Permission' );
reset_state();
$GLOBALS['__caps'] = [ 'read', 'edit_posts', 'edit_others_posts' ];
chk( 'an editor may not', false === ( $args['permission_callback'] )() );
$GLOBALS['__caps'] = [ 'manage_options' ];
chk( 'an administrator may', true === ( $args['permission_callback'] )( null ) );
add_filter( 'jpkcom_hide_login_ability_capability', static fn() => 'manage_security' );
chk( 'the filter narrows it', false === ( $args['permission_callback'] )() );

section( 'Answer' );
// Not from a range for examples: the plugin takes those for a proxy.
reset_state( [ 'REMOTE_ADDR' => '8.8.8.8' ], [ 'jpkcom_hide_login_slug' => SECRET_SLUG ] );
$out = ( $args['execute_callback'] )( new stdClass() );
chk( 'nothing wrong: no problems', [] === $out['problems'], (string) json_encode( $out ) );
chk( 'the mask is on, the self-test has not run', true === $out['mask_active'] && 'none' === $out['self_test'] );
chk( 'the visitor was judged', true === $out['visitor_checked'] );
chk( 'default settings', [ 'max_attempts' => 5, 'attempt_window' => 900, 'block_duration' => 600, 'escalation' => true, 'limit_reset_mails' => true, 'xmlrpc_app_passwords_only' => false, 'notify' => false, 'blocked_response' => 'message', 'delete_data' => false ] === $out['settings'], (string) json_encode( $out['settings'] ) );
chk( 'every setting is declared and answered', array_keys( JPKCom_Hide_Login_Settings::DEFAULTS ) === array_keys( $out['settings'] ) && array_keys( $out['settings'] ) === array_keys( $args['output_schema']['properties']['settings']['properties'] ) );
chk( 'matches the output schema', [] === violations( $out, $args['output_schema'] ), implode( '; ', violations( $out, $args['output_schema'] ) ) );
chk( 'the validator notices a wrong type and an undeclared key', 2 === count( violations( [ 'a' => 'x', 'b' => 1 ], [ 'type' => 'object', 'properties' => [ 'a' => [ 'type' => 'integer' ] ] ] ) ) );

foreach ( [ 'ok', 'failed', 'unknown' ] as $result ) {
	$GLOBALS['__options']['jpkcom_hide_login_selftest'] = [ 'slug' => SECRET_SLUG, 'result' => $result, 'time' => time() ];
	chk( "self-test {$result}", $result === $abilities->get_status()['self_test'] );
}

section( 'Neither slug nor addresses, whatever is wrong' );

$seen = [];

foreach ( [
	'direct'                 => [ 'REMOTE_ADDR' => '8.8.8.8' ],
	'undeclared proxy'       => [ 'REMOTE_ADDR' => '10.0.0.7', 'HTTP_X_FORWARDED_FOR' => '8.8.4.4' ],
	'another address stated' => [ 'REMOTE_ADDR' => '8.8.8.8', 'HTTP_X_FORWARDED_FOR' => '8.8.4.4' ],
	'mute trusted proxy'     => [ 'REMOTE_ADDR' => '10.0.0.7' ],
] as $case => $server ) {
	troubled( $ipm, $server );

	if ( 'mute trusted proxy' === $case ) {
		add_filter( 'jpkcom_hide_login_trusted_proxies', static fn() => [ '10.0.0.7' ] );
	}

	$raw  = ( new JPKCom_Hide_Login_Health( $ipm ) )->get_problems();
	$out  = $abilities->get_status();
	$json = (string) json_encode( $out, JSON_UNESCAPED_SLASHES );
	$ids  = array_column( $out['problems'], 'id' );
	$seen = [ ...$seen, ...$ids ];

	chk( "{$case}: no secret in the answer", $clean( $out ), $json );
	chk( "{$case}: every problem once, with its level", array_column( $raw, 'level', 'id' ) === array_column( $out['problems'], 'level', 'id' ) && $ids === array_unique( $ids ), $json );
	chk( "{$case}: matches the output schema", [] === violations( $out, $args['output_schema'] ), implode( '; ', violations( $out, $args['output_schema'] ) ) );
	chk( "{$case}: counts", 4 === $out['whitelisted'] && 2 === $out['blocked'] );
}

// Proves that the check above can fail at all.
troubled( $ipm, [ 'REMOTE_ADDR' => '8.8.8.8', 'HTTP_X_FORWARDED_FOR' => '8.8.4.4' ] );
$texts = implode( ' ', array_column( ( new JPKCom_Hide_Login_Health( $ipm ) )->get_problems(), 'text' ) );
chk( 'the texts of the settings page do contain such addresses', str_contains( $texts, '11.0.0.0/7' ) && str_contains( $texts, '8.8.8.8' ) );

troubled( $ipm, [ 'REMOTE_ADDR' => '8.8.8.8' ], 'jpkcom-login' );
$out  = $abilities->get_status();
$seen = [ ...$seen, ...array_column( $out['problems'], 'id' ) ];
chk( 'the default slug is reported, but not spelled out', in_array( 'default_slug', $seen, true ) && ! str_contains( (string) json_encode( $out ), 'jpkcom-login' ) );

section( 'Every problem the plugin knows has a description' );
$source = (string) file_get_contents( __DIR__ . '/../includes/class-health.php' );
preg_match_all( "/(?:\\\$add\\( |'id'\\s*=> )'([a-z_]+)'/", $source, $m );
$known = array_values( array_unique( $m[1] ) );
sort( $known );
chk( 'the search finds them', [ 'collision', 'comments', 'default_slug', 'disabled', 'forwarded', 'header', 'proxy', 'selftest', 'whitelist_all', 'whitelist_broad' ] === $known, implode( ',', $known ) );
chk( 'the cases above caused all of them; "disabled" has a mode of its own', [ 'disabled' ] === array_values( array_diff( $known, $seen ) ), implode( ',', array_unique( $seen ) ) );
$fallback = JPKCom_Hide_Login_Abilities::describe( 'something_new' );
chk( 'an unknown one is not dropped but points to the settings page', str_contains( $fallback, 'settings page' ) );
foreach ( $known as $id ) {
	chk( $id, ! in_array( JPKCom_Hide_Login_Abilities::describe( $id ), [ '', $fallback ], true ) );
}

section( 'Nothing is written' );
troubled( $ipm, [ 'REMOTE_ADDR' => '203.0.113.9' ] );
$before = serialize( [ $GLOBALS['__options'], $GLOBALS['__transients'], $GLOBALS['__cron'], $GLOBALS['__mails'] ] );
$abilities->get_status();
chk( 'options, transients, cron and mails are untouched', serialize( [ $GLOBALS['__options'], $GLOBALS['__transients'], $GLOBALS['__cron'], $GLOBALS['__mails'] ] ) === $before );

section( 'An error while reading' );
$GLOBALS['wpdb']->broken = true;
$out = $abilities->get_status();
chk( 'becomes a WP_Error with status 500', $out instanceof WP_Error && 'jpkcom_hide_login_status_failed' === $out->get_error_code() && 500 === $out->data['status'] );
chk( 'that does not repeat the message of the exception', $out instanceof WP_Error && ! str_contains( $out->get_error_message(), 'secret' ) );

exit( summary() );
