<?php
/**
 * Uninstall routine.
 *
 * Temporary data and cron events always go. Slug, whitelist and settings stay
 * unless the owner asked for their removal: updating a plugin by deleting and
 * uploading it is common, and the site would silently fall back to the default
 * slug.
 *
 * Runs without the plugin being loaded, so nothing of it is available here.
 *
 * @package JPKCom_Hide_Login
 * @since 1.3.0
 */

declare(strict_types=1);

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

( static function (): void {
	global $wpdb;

	$multisite = is_multisite();
	$delete    = 1 === (int) ( $multisite ? get_site_option( 'jpkcom_hide_login_delete_data' ) : get_option( 'jpkcom_hide_login_delete_data' ) );

	// phpcs:disable WordPress.DB.DirectDatabaseQuery
	$clean_site = static function () use ( $wpdb, $delete ): void {
		wp_clear_scheduled_hook( 'jpkcom_hide_login_cleanup_attempts' );

		$names = $wpdb->get_col(
			$wpdb->prepare(
				"SELECT option_name FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s",
				$wpdb->esc_like( '_transient_jpkcom_hide_login_' ) . '%',
				$wpdb->esc_like( '_transient_timeout_jpkcom_hide_login_' ) . '%',
				$wpdb->esc_like( 'jpkcom_hide_login_' ) . '%'
			)
		);

		foreach ( $names as $name ) {
			if ( $delete || str_starts_with( $name, '_transient_' ) ) {
				delete_option( $name );
			}
		}

		if ( $delete && defined( 'JPKCOM_HIDE_LOGIN_OPTION' ) ) {
			delete_option( constant( 'JPKCOM_HIDE_LOGIN_OPTION' ) );
		}
	};

	if ( ! $multisite ) {
		$clean_site();
		return;
	}

	foreach ( get_sites( [ 'fields' => 'ids', 'number' => 0 ] ) as $id ) {
		switch_to_blog( (int) $id );
		$clean_site();
		restore_current_blog();
	}

	$names = $wpdb->get_col(
		$wpdb->prepare(
			"SELECT meta_key FROM {$wpdb->sitemeta} WHERE meta_key LIKE %s OR meta_key LIKE %s OR meta_key LIKE %s",
			$wpdb->esc_like( '_site_transient_jpkcom_hide_login_' ) . '%',
			$wpdb->esc_like( '_site_transient_timeout_jpkcom_hide_login_' ) . '%',
			$wpdb->esc_like( 'jpkcom_hide_login_' ) . '%'
		)
	);
	// phpcs:enable WordPress.DB.DirectDatabaseQuery

	foreach ( array_unique( $names ) as $name ) {
		if ( $delete || str_starts_with( $name, '_site_transient_' ) ) {
			delete_site_option( $name );
		}
	}
} )();
