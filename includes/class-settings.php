<?php
/**
 * Settings Class
 *
 * One place for the plugin's options and short-lived data, so every consumer -
 * settings page, network page, WP-CLI, login protection - reads and writes the
 * same thing.
 *
 * @package JPKCom_Hide_Login
 * @since 1.3.0
 */

declare(strict_types=1);

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class JPKCom_Hide_Login_Settings
 *
 * On Multisite everything except the per-site slug is stored network-wide: user
 * accounts are shared by all sites, so a counter or a whitelist per site could
 * be sidestepped by trying the next site, and a subsite administrator could
 * switch the protection off for network administrators.
 */
final class JPKCom_Hide_Login_Settings {

	/**
	 * Prefix of every option and transient of this plugin.
	 */
	public const PREFIX = 'jpkcom_hide_login_';

	/**
	 * Default values, keyed without the prefix.
	 */
	public const DEFAULTS = [
		'max_attempts'              => 5,
		'attempt_window'            => 900,
		'block_duration'            => 600,
		'escalation'                => 1,
		'limit_reset_mails'         => 1,
		'xmlrpc_app_passwords_only' => 0,
		'notify'                    => 0,
		'blocked_response'          => 'message',
		'delete_data'               => 0,
	];

	/**
	 * Allowed ranges of the numeric settings.
	 */
	public const RANGES = [
		'max_attempts'   => [ 1, 100 ],
		'attempt_window' => [ 1, DAY_IN_SECONDS ],
		'block_duration' => [ 1, DAY_IN_SECONDS ],
	];

	/**
	 * Possible answers to a blocked request.
	 */
	public const RESPONSES = [ 'message', 'theme', 'home' ];

	/**
	 * Load the options of a normal request with one query instead of one each.
	 *
	 * @return void
	 */
	public static function prime(): void {
		$names = array_map( static fn( string $key ): string => self::PREFIX . $key, array_keys( self::DEFAULTS ) );
		$names = [ ...$names, self::PREFIX . 'ip_whitelist', self::PREFIX . 'version', self::PREFIX . 'block_generation' ];
		$site  = [ JPKCOM_HIDE_LOGIN_OPTION, self::PREFIX . 'selftest' ];

		if ( is_multisite() ) {
			wp_prime_network_option_caches( null, [ ...$names, JPKCOM_HIDE_LOGIN_NETWORK_OPTION ] );
			wp_prime_option_caches( $site );
		} else {
			wp_prime_option_caches( [ ...$names, ...$site ] );
		}
	}

	/**
	 * Read a setting.
	 *
	 * @param string $key Key from DEFAULTS.
	 *
	 * @return int|string Valid value; the default if nothing usable is stored.
	 */
	public static function get( string $key ): int|string {
		$default = self::DEFAULTS[ $key ];
		$value   = self::read( $key, $default );

		return self::is_valid( $key, $value ) ? ( is_int( $default ) ? (int) $value : (string) $value ) : $default;
	}

	/**
	 * Whether a value is acceptable for a setting.
	 *
	 * @param string $key   Key from DEFAULTS.
	 * @param mixed  $value Value to check.
	 *
	 * @return bool
	 */
	public static function is_valid( string $key, mixed $value ): bool {
		if ( 'blocked_response' === $key ) {
			return in_array( $value, self::RESPONSES, true );
		}

		if ( ! is_numeric( $value ) ) {
			return false;
		}

		[ $min, $max ] = self::RANGES[ $key ] ?? [ 0, 1 ];

		return (int) $value >= $min && (int) $value <= $max;
	}

	/**
	 * Read a raw plugin option, network-wide on Multisite.
	 *
	 * @param string $name    Option name without prefix.
	 * @param mixed  $default Default value.
	 *
	 * @return mixed
	 */
	public static function read( string $name, mixed $default = false ): mixed {
		return is_multisite() ? get_site_option( self::PREFIX . $name, $default ) : get_option( self::PREFIX . $name, $default );
	}

	/**
	 * Write a raw plugin option, network-wide on Multisite.
	 *
	 * @param string $name  Option name without prefix.
	 * @param mixed  $value Value to store.
	 *
	 * @return bool False only if the value could not be stored.
	 */
	public static function write( string $name, mixed $value ): bool {
		$done = is_multisite() ? update_site_option( self::PREFIX . $name, $value ) : update_option( self::PREFIX . $name, $value );

		// update_option() also answers false when nothing had to change.
		return $done || self::read( $name ) == $value; // phpcs:ignore Universal.Operators.StrictComparisons.LooseEqual -- Stored scalars come back as strings.
	}

	/**
	 * Read short-lived data, network-wide on Multisite.
	 *
	 * Straight from the database, or from a persistent object cache: core, and
	 * some of these caches, remember for the rest of the request that an entry
	 * did not exist. Of many parallel guesses each would then miss the block that
	 * another one has just caused.
	 *
	 * @param string $name Transient name without prefix.
	 *
	 * @return mixed False if there is none.
	 */
	public static function get_temp( string $name ): mixed {
		if ( wp_using_ext_object_cache() ) {
			wp_cache_get( self::PREFIX . $name, is_multisite() ? 'site-transient' : 'transient', true );
		} else {
			$multi  = is_multisite();
			$group  = $multi ? 'site-options' : 'options';
			$prefix = $multi ? get_current_network_id() . ':' : '';
			$names  = [ ( $multi ? '_site_transient_' : '_transient_' ) . self::PREFIX . $name, ( $multi ? '_site_transient_timeout_' : '_transient_timeout_' ) . self::PREFIX . $name ];
			$absent = wp_cache_get( $prefix . 'notoptions', $group );

			foreach ( $names as $option ) {
				wp_cache_delete( $prefix . $option, $group );
			}

			if ( is_array( $absent ) && [] !== array_intersect_key( $absent, array_flip( $names ) ) ) {
				wp_cache_set( $prefix . 'notoptions', array_diff_key( $absent, array_flip( $names ) ), $group );
			}
		}

		return is_multisite() ? get_site_transient( self::PREFIX . $name ) : get_transient( self::PREFIX . $name );
	}

	/**
	 * Store short-lived data, network-wide on Multisite.
	 *
	 * @param string $name  Transient name without prefix.
	 * @param mixed  $value Value to store.
	 * @param int    $ttl   Lifetime in seconds.
	 *
	 * @return bool
	 */
	public static function set_temp( string $name, mixed $value, int $ttl ): bool {
		return is_multisite() ? set_site_transient( self::PREFIX . $name, $value, $ttl ) : set_transient( self::PREFIX . $name, $value, $ttl );
	}

	/**
	 * Delete short-lived data.
	 *
	 * @param string $name Transient name without prefix.
	 *
	 * @return void
	 */
	public static function delete_temp( string $name ): void {
		is_multisite() ? delete_site_transient( self::PREFIX . $name ) : delete_transient( self::PREFIX . $name );
	}

	/**
	 * Capability for everything that is not the slug of a single site.
	 *
	 * @return string
	 */
	public static function capability(): string {
		return is_multisite() ? 'manage_network_options' : 'manage_options';
	}

	/**
	 * Bring stored data of an older version up to date, once.
	 *
	 * @return void
	 */
	public static function migrate(): void {
		if ( wp_installing() || JPKCOM_HIDE_LOGIN_VERSION === self::read( 'version' ) ) {
			return;
		}

		if ( version_compare( (string) self::read( 'version', '0' ), '1.3.0', '<' ) ) {
			// Until 1.2.x all blocks lived in this one transient.
			delete_transient( self::PREFIX . 'blocked_ips' );

			// Settings were stored per site until 1.2.x. Those of the main site
			// become the network's. Whitelists of other sites are not merged: an
			// entry made by a subsite administrator would suddenly exempt an
			// address everywhere. The network settings page lists them instead.
			if ( is_multisite() ) {
				foreach ( [ 'max_attempts', 'attempt_window', 'block_duration', 'ip_whitelist' ] as $name ) {
					$old = get_blog_option( get_main_site_id(), self::PREFIX . $name, null );

					if ( null !== $old && false === get_site_option( self::PREFIX . $name ) ) {
						update_site_option( self::PREFIX . $name, $old );
					}
				}
			}
		}

		self::write( 'version', JPKCOM_HIDE_LOGIN_VERSION );
	}

	/**
	 * Whitelist entries that sites of a network stored themselves before 1.3.0
	 * and that are not part of the network whitelist.
	 *
	 * @return array<string, string[]> Entry => URLs of the sites that had it.
	 */
	public static function legacy_whitelists(): array {
		if ( ! is_multisite() ) {
			return [];
		}

		$current = (array) self::read( 'ip_whitelist', [] );
		$found   = [];

		foreach ( get_sites( [ 'fields' => 'ids', 'number' => 200, 'site__not_in' => [ get_main_site_id() ] ] ) as $id ) {
			foreach ( (array) get_blog_option( (int) $id, self::PREFIX . 'ip_whitelist', [] ) as $entry ) {
				if ( is_string( $entry ) && ! in_array( $entry, $current, true ) ) {
					$found[ $entry ][] = get_home_url( (int) $id );
				}
			}
		}

		return $found;
	}

	/**
	 * Whether a switch in wp-config.php is on.
	 *
	 * A quoted 'false' is off, although it is true for PHP.
	 *
	 * @since 1.5.0
	 *
	 * @param string $constant Name of the constant.
	 *
	 * @return bool False if the constant is not defined.
	 */
	public static function is_switched_on( string $constant ): bool {
		return defined( $constant ) && filter_var( constant( $constant ), FILTER_VALIDATE_BOOLEAN );
	}
}
