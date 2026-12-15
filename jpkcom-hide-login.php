<?php
/*
Plugin Name: JPKCom Hide Login
Plugin URI: https://github.com/JPKCom/jpkcom-hide-login
Description: Rename wp-login.php to a custom slug, with brute force protection and IP whitelist management.
Version: 1.3.0
Author: Jean Pierre Kolb <jpk@jpkc.com>
Author URI: https://www.jpkc.com/
Contributors: JPKCom
Tags: Login, Security, Brute Force Protection
Requires at least: 6.9
Tested up to: 7.2
Requires PHP: 8.3
Network: true
Stable tag: 1.3.0
License: GPL-2.0-or-later
License URI: https://www.gnu.org/licenses/gpl-2.0.html
Text Domain: jpkcom-hide-login
Domain Path: /languages
Update URI: https://github.com/JPKCom/jpkcom-hide-login
*/

declare(strict_types=1);

if ( ! defined( 'ABSPATH' ) ) {
	exit; // Prevent direct access.
}

/**
 * Plugin Constants
 */
if ( ! defined( 'JPKCOM_HIDE_LOGIN_VERSION' ) ) {
	define( 'JPKCOM_HIDE_LOGIN_VERSION', '1.3.0' );
}

if ( ! defined( 'JPKCOM_HIDE_LOGIN_OPTION' ) ) {
	define( 'JPKCOM_HIDE_LOGIN_OPTION', 'jpkcom_hide_login_slug' );
}

if ( ! defined( 'JPKCOM_HIDE_LOGIN_DEFAULT_SLUG' ) ) {
	define( 'JPKCOM_HIDE_LOGIN_DEFAULT_SLUG', 'jpkcom-login' );
}

if ( ! defined( 'JPKCOM_HIDE_LOGIN_NETWORK_OPTION' ) ) {
	define( 'JPKCOM_HIDE_LOGIN_NETWORK_OPTION', 'jpkcom_hide_login_network_slug' );
}

if ( ! defined( 'JPKCOM_HIDE_LOGIN_BASENAME' ) ) {
	define( 'JPKCOM_HIDE_LOGIN_BASENAME', plugin_basename( __FILE__ ) );
}

if ( ! defined( 'JPKCOM_HIDE_LOGIN_PLUGIN_PATH' ) ) {
	define( 'JPKCOM_HIDE_LOGIN_PLUGIN_PATH', plugin_dir_path( __FILE__ ) );
}

if ( ! defined( 'JPKCOM_HIDE_LOGIN_PLUGIN_URL' ) ) {
	define( 'JPKCOM_HIDE_LOGIN_PLUGIN_URL', plugin_dir_url( __FILE__ ) );
}

/**
 * Minimum environment, mirroring the `Requires PHP` / `Requires at least`
 * plugin headers.
 *
 * Kept as constants so the runtime check and the headers cannot drift apart
 * again: up to 1.2.6 the header demanded WordPress 6.9 while the runtime check
 * still let 6.8 through.
 *
 * @since 1.2.7
 */
if ( ! defined( 'JPKCOM_HIDE_LOGIN_MIN_PHP' ) ) {
	define( 'JPKCOM_HIDE_LOGIN_MIN_PHP', '8.3' );
}

if ( ! defined( 'JPKCOM_HIDE_LOGIN_MIN_WP' ) ) {
	define( 'JPKCOM_HIDE_LOGIN_MIN_WP', '6.9' );
}

/**
 * Verbose request tracing.
 *
 * Deliberately its own switch rather than WP_DEBUG. The mask runs on `init` for
 * *every* request, and tying its tracing to WP_DEBUG wrote roughly ten lines per
 * request - including the request URI and the full $_GET of every login attempt
 * - into the error log of every development and staging site. Enable explicitly
 * with `define( 'JPKCOM_HIDE_LOGIN_DEBUG', true );` when diagnosing the mask.
 *
 * @since 1.2.7
 */
if ( ! defined( 'JPKCOM_HIDE_LOGIN_DEBUG' ) ) {
	define( 'JPKCOM_HIDE_LOGIN_DEBUG', false );
}

/**
 * Write a diagnostic message of this plugin's own code to the PHP error log.
 *
 * Two levels, because they answer different questions:
 *
 * - `trace` is the per-request chatter of the login mask and needs
 *   `JPKCOM_HIDE_LOGIN_DEBUG`. It is far too loud for `WP_DEBUG`, which every
 *   development site has switched on.
 * - `error` is something that actually went wrong and follows `WP_DEBUG`, so
 *   it surfaces where a developer looks.
 *
 * Funnelling the plugin's calls through here keeps its `error_log()` sniff
 * exemption in one place. The bundled updater does not use this helper: it is
 * the unmodified JPKCom family copy and logs on its own (since 1.2.13).
 *
 * @since 1.2.7
 *
 * @param string $message Message to log, without the plugin prefix.
 * @param string $level   Either 'trace' or 'error'.
 *
 * @return void
 */
function jpkcom_hide_login_log( string $message, string $level = 'trace' ): void {
	$enabled = 'error' === $level
		? ( defined( 'WP_DEBUG' ) && WP_DEBUG )
		: JPKCOM_HIDE_LOGIN_DEBUG;

	if ( ! $enabled ) {
		return;
	}

	// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Deliberate, gated diagnostic output.
	error_log( '[JPKCom Hide Login] ' . $message );
}

/**
 * Requirements Check
 *
 * Deactivate plugin if requirements are not met.
 */
add_action( 'admin_init', static function (): void {
	global $wp_version;

	if ( version_compare( PHP_VERSION, JPKCOM_HIDE_LOGIN_MIN_PHP, '<' ) ) {
		deactivate_plugins( JPKCOM_HIDE_LOGIN_BASENAME );
		wp_die(
			esc_html(
				sprintf(
					/* translators: %s: Minimum required PHP version */
					__( 'JPKCom Hide Login requires PHP %s or higher.', 'jpkcom-hide-login' ),
					JPKCOM_HIDE_LOGIN_MIN_PHP
				)
			),
			esc_html__( 'Plugin Deactivated', 'jpkcom-hide-login' ),
			[ 'back_link' => true ]
		);
	}

	if ( version_compare( $wp_version, JPKCOM_HIDE_LOGIN_MIN_WP, '<' ) ) {
		deactivate_plugins( JPKCOM_HIDE_LOGIN_BASENAME );
		wp_die(
			esc_html(
				sprintf(
					/* translators: %s: Minimum required WordPress version */
					__( 'JPKCom Hide Login requires WordPress %s or higher.', 'jpkcom-hide-login' ),
					JPKCOM_HIDE_LOGIN_MIN_WP
				)
			),
			esc_html__( 'Plugin Deactivated', 'jpkcom-hide-login' ),
			[ 'back_link' => true ]
		);
	}
} );

/**
 * Translations.
 *
 * No load_plugin_textdomain() call: since WordPress 6.7 the textdomain registry
 * picks the plugin's own /languages directory up from the `Domain Path` header
 * and loads it just in time, and the plugin requires 6.9. Calling it manually
 * only pins loading to `plugins_loaded`, which is what triggers the
 * "translation loading was triggered too early" notice elsewhere.
 *
 * @since 1.2.7
 */

/**
 * Plugin Activation Hook
 *
 * Shows the notice with the login URL again; the cleanup event is scheduled on
 * the next admin page, see below.
 */
register_activation_hook( __FILE__, static function (): void {
	delete_option( 'jpkcom_hide_login_notice_shown' );
	delete_site_option( 'jpkcom_hide_login_network_notice_shown' );

	if ( ! wp_next_scheduled( 'jpkcom_hide_login_cleanup_attempts' ) ) {
		wp_schedule_event( time(), 'daily', 'jpkcom_hide_login_cleanup_attempts' );
	}
} );

/**
 * Plugin Deactivation Hook
 *
 * Clear the scheduled cleanup cron event, on every site after network
 * deactivation.
 */
register_deactivation_hook( __FILE__, static function ( mixed $network_wide = false ): void {
	if ( ! is_multisite() || ! $network_wide ) {
		wp_clear_scheduled_hook( 'jpkcom_hide_login_cleanup_attempts' );
		return;
	}

	foreach ( get_sites( [ 'fields' => 'ids', 'number' => 0 ] ) as $site_id ) {
		switch_to_blog( (int) $site_id );
		wp_clear_scheduled_hook( 'jpkcom_hide_login_cleanup_attempts' );
		restore_current_blog();
	}
} );

/**
 * Ensure cleanup cron is scheduled (in case it was cleared).
 *
 * On Multisite the data is network-wide, so the main site cleans up for all.
 */
add_action( 'admin_init', static function (): void {
	if ( is_main_site() && ! wp_next_scheduled( 'jpkcom_hide_login_cleanup_attempts' ) ) {
		wp_schedule_event( time(), 'daily', 'jpkcom_hide_login_cleanup_attempts' );
	}
} );

/**
 * Initialize Plugin Updater
 */
add_action( 'init', static function (): void {
	$updater_file = JPKCOM_HIDE_LOGIN_PLUGIN_PATH . 'includes/class-plugin-updater.php';

	if ( file_exists( $updater_file ) ) {
		require_once $updater_file;

		if ( class_exists( 'JPKComHideLoginGitUpdate\\JPKComGitPluginUpdater' ) ) {
			new \JPKComHideLoginGitUpdate\JPKComGitPluginUpdater(
				plugin_file: __FILE__,
				current_version: JPKCOM_HIDE_LOGIN_VERSION,
				manifest_url: 'https://jpkcom.github.io/jpkcom-hide-login/plugin_jpkcom-hide-login.json'
			);
		}
	}
}, 5 );

/**
 * Load Plugin Classes
 */
require_once JPKCOM_HIDE_LOGIN_PLUGIN_PATH . 'includes/class-settings.php';
require_once JPKCOM_HIDE_LOGIN_PLUGIN_PATH . 'includes/class-slug.php';
require_once JPKCOM_HIDE_LOGIN_PLUGIN_PATH . 'includes/class-ip-manager.php';
require_once JPKCOM_HIDE_LOGIN_PLUGIN_PATH . 'includes/class-login-protection.php';
require_once JPKCOM_HIDE_LOGIN_PLUGIN_PATH . 'includes/class-health.php';
require_once JPKCOM_HIDE_LOGIN_PLUGIN_PATH . 'includes/class-mask-login.php';
require_once JPKCOM_HIDE_LOGIN_PLUGIN_PATH . 'includes/class-admin-settings.php';

/**
 * Bootstrap Plugin
 */
add_action( 'plugins_loaded', static function (): void {
	JPKCom_Hide_Login_Settings::prime();
	JPKCom_Hide_Login_Settings::migrate();

	$ip_manager       = new JPKCom_Hide_Login_IP_Manager();
	$login_protection = new JPKCom_Hide_Login_Login_Protection( $ip_manager );
	$health           = new JPKCom_Hide_Login_Health( $ip_manager );

	$login_protection->init_hooks();
	$health->init_hooks();

	// JPKCOM_HIDE_LOGIN_DISABLE is the emergency exit: wp-login.php is back, the
	// brute force protection stays.
	if ( ! JPKCom_Hide_Login_Health::is_mask_disabled() ) {
		( new JPKCom_Hide_Login_Mask_Login( $ip_manager ) )->init_hooks();
	}

	if ( is_admin() ) {
		( new JPKCom_Hide_Login_Admin_Settings( $ip_manager, $login_protection, $health ) )->init_hooks();
	}

	// Register WP-CLI commands if available.
	if ( defined( 'WP_CLI' ) && WP_CLI ) {
		require_once JPKCOM_HIDE_LOGIN_PLUGIN_PATH . 'includes/class-wp-cli.php';
		\WP_CLI::add_command( 'jpkcom-hide-login', new JPKCom_Hide_Login_WP_CLI( $ip_manager, $login_protection, $health ) );
	}
}, 10 );

/**
 * Get the configured login slug.
 *
 * Priority: JPKCOM_HIDE_LOGIN_SLUG, network-wide slug (Multisite), slug of the
 * site, JPKCOM_HIDE_LOGIN_DEFAULT_SLUG.
 *
 * @return string Sanitized slug (no leading/trailing slashes).
 */
function jpkcom_hide_login_get_slug(): string {
	return JPKCom_Hide_Login_Slug::current();
}
