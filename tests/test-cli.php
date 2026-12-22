<?php
/**
 * WP-CLI subcommands that report a no-op as a failure, or a no-op as a change.
 *
 * Found while comparing every subcommand under WP-CLI 3.0.1 and 2.12 on
 * WordPress 7.2-RC6 (both versions behave identically; the faults are older):
 *
 * - `blocked clear` with nothing blocked ended with "Error: Failed to clear
 *   blocked IPs." and exit 1, because clear_all_blocks() returned
 *   delete_transient(), which is false when the transient does not exist. A
 *   script or cron job that clears the list failed whenever there was nothing
 *   to clear.
 * - `whitelist add` on an address already on the list said "added", and
 *   `whitelist remove` on one that is not said "Failed to remove", as if
 *   something had gone wrong.
 *
 * Red against 1.2.13 (the bootstrap's delete_transient() now answers like
 * core's: false when there was nothing to delete).
 *
 * Run with:
 *     php tests/test-cli.php
 *
 * @package JPKCom_Hide_Login
 * @since 1.2.14
 */

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

/** Ends a command like WP_CLI::error() does (it exits; here it throws). */
final class CliHalt extends Exception {}

final class WP_CLI {
	/** @var list<string> */
	public static array $log = [];
	public static function success( $m ): void { self::$log[] = 'success: ' . $m; }
	public static function line( $m = '' ): void { self::$log[] = 'line: ' . $m; }
	public static function log( $m ): void { self::$log[] = 'line: ' . $m; }
	public static function warning( $m ): void { self::$log[] = 'warning: ' . $m; }
	public static function error( $m, $exit = true ): void {
		self::$log[] = 'error: ' . $m;
		if ( $exit ) {
			throw new CliHalt( (string) $m );
		}
	}
}

require_once __DIR__ . '/../includes/class-ip-manager.php';
require_once __DIR__ . '/../includes/class-login-protection.php';
require_once __DIR__ . '/../includes/class-health.php';
require_once __DIR__ . '/../includes/class-wp-cli.php';

$ipm = new JPKCom_Hide_Login_IP_Manager();
$cli = new JPKCom_Hide_Login_WP_CLI( $ipm, new JPKCom_Hide_Login_Login_Protection( $ipm ), new JPKCom_Hide_Login_Health( $ipm ) );

/** Run one subcommand, return its log and whether it ended with an error. */
function run_cli( callable $fn ): array {
	WP_CLI::$log = [];
	$halted      = false;
	try {
		$fn();
	} catch ( CliHalt $e ) {
		$halted = true;
	}
	return [ WP_CLI::$log, $halted ];
}

section( 'IP manager: clear_all_blocks()' );
$GLOBALS['__transients'] = [];
chk( 'nothing blocked: clearing succeeds', true === $ipm->clear_all_blocks() );
$ipm->block_ip( '203.0.113.9', 60 );
chk( 'one block: clearing succeeds', true === $ipm->clear_all_blocks() );
chk( 'one block: the list is gone afterwards', [] === $ipm->get_blocked_ips() );

section( 'wp jpkcom-hide-login blocked clear' );
$GLOBALS['__transients'] = [];
[ $log, $halted ] = run_cli( static fn() => $cli->blocked( [ 'clear' ] ) );
chk( 'nothing blocked: exit 0', ! $halted, json_encode( $log ) );
chk( 'nothing blocked: says so', 1 === count( $log ) && str_starts_with( $log[0], 'success: ' ) && str_contains( $log[0], 'No IPs' ), json_encode( $log ) );
// Logins sent by other websites and application passwords are refused without an entry in the list.
chk( 'nothing blocked: does not claim that there was nothing to lift', ! str_contains( $log[0], 'Nothing to clear' ) && str_contains( $log[0], 'not listed' ), json_encode( $log ) );
$ipm->block_ip( '203.0.113.9', 60 );
[ $log, $halted ] = run_cli( static fn() => $cli->blocked( [ 'clear' ] ) );
chk( 'one block: exit 0, cleared', ! $halted && [ 'success: All blocked IPs have been cleared.' ] === $log, json_encode( $log ) );

section( 'wp jpkcom-hide-login whitelist add / remove' );
$GLOBALS['__options'] = [];
[ $log, $halted ] = run_cli( static fn() => $cli->whitelist( [ 'add', '203.0.113.9' ] ) );
chk( 'add: added', ! $halted && [ 'success: IP address added to whitelist: 203.0.113.9' ] === $log, json_encode( $log ) );
[ $log, $halted ] = run_cli( static fn() => $cli->whitelist( [ 'add', '203.0.113.9' ] ) );
chk( 'add again: exit 0, says it is already there', ! $halted && 1 === count( $log ) && str_contains( $log[0], 'already' ), json_encode( $log ) );
chk( 'add again: listed once', [ '203.0.113.9' ] === $ipm->get_whitelist() );
[ $log, $halted ] = run_cli( static fn() => $cli->whitelist( [ 'add', 'not-an-ip' ] ) );
chk( 'add invalid: error', $halted, json_encode( $log ) );
[ $log, $halted ] = run_cli( static fn() => $cli->whitelist( [ 'remove', '203.0.113.9' ] ) );
chk( 'remove: removed', ! $halted && [ 'success: IP address removed from whitelist: 203.0.113.9' ] === $log, json_encode( $log ) );
[ $log, $halted ] = run_cli( static fn() => $cli->whitelist( [ 'remove', '203.0.113.9' ] ) );
chk( 'remove absent: error that names the cause', $halted && str_contains( implode( ' ', $log ), 'not on the whitelist' ), json_encode( $log ) );

[ $log, $halted ] = run_cli( static fn() => $cli->whitelist( [ 'add', '0.0.0.0/0' ] ) );
chk( 'add a range that covers everything: refused', $halted && [] === $ipm->get_whitelist(), json_encode( $log ) );

section( 'wp jpkcom-hide-login blocked remove' );
reset_state();
$ipm->block_ip( '203.0.113.9', 60 );
$ipm->block_ip( '198.51.100.4', 60 );
[ $log, $halted ] = run_cli( static fn() => $cli->blocked( [ 'remove', '203.0.113.9' ] ) );
chk( 'remove: only that address', ! $halted && ! $ipm->is_ip_blocked( '203.0.113.9' ) && $ipm->is_ip_blocked( '198.51.100.4' ), json_encode( $log ) );
[ $log, $halted ] = run_cli( static fn() => $cli->blocked( [ 'remove', '203.0.113.9' ] ) );
chk( 'remove again: exit 0, says so', ! $halted && str_contains( $log[0], 'was not blocked' ), json_encode( $log ) );
[ $log, $halted ] = run_cli( static fn() => $cli->blocked( [ 'remove' ] ) );
chk( 'remove without address: error', $halted );

section( 'wp jpkcom-hide-login protection' );
reset_state();
[ $log, $halted ] = run_cli( static fn() => $cli->protection( [ 'max-attempts', '10' ] ) );
chk( 'set a number', ! $halted && 10 === JPKCom_Hide_Login_Settings::get( 'max_attempts' ), json_encode( $log ) );
foreach ( [ [ 'max-attempts', '0' ], [ 'max-attempts', '101' ], [ 'max-attempts', 'x' ], [ 'attempt-window', '86401' ], [ 'notify', '2' ], [ 'blocked-response', 'x' ], [ 'unknown', '1' ] ] as $args ) {
	[ $log, $halted ] = run_cli( static fn() => $cli->protection( $args ) );
	chk( 'refuses ' . implode( ' ', $args ), $halted && 10 === JPKCom_Hide_Login_Settings::get( 'max_attempts' ), json_encode( $log ) );
}
[ $log, $halted ] = run_cli( static fn() => $cli->protection( [ 'blocked-response', 'theme' ] ) );
chk( 'set the answer for blocked requests', ! $halted && 'theme' === JPKCom_Hide_Login_Settings::get( 'blocked_response' ), json_encode( $log ) );
[ $log, $halted ] = run_cli( static fn() => $cli->protection( [ 'notify', '0' ] ) );
chk( 'set a switch to what it already is: exit 0', ! $halted, json_encode( $log ) );

exit( summary() );
