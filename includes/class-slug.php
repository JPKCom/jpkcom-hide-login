<?php
/**
 * Slug Class
 *
 * Which slug applies, whether a new one is acceptable, and what the login URL
 * looks like. Settings page, network page, WP-CLI and the mask all ask here.
 *
 * @package JPKCom_Hide_Login
 * @since 1.3.0
 */

declare(strict_types=1);

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class JPKCom_Hide_Login_Slug
 */
final class JPKCom_Hide_Login_Slug {

	/**
	 * Whether the visitor has opened the login page as `/?slug`.
	 *
	 * Whoever does that may have a reason, so the forms of the page must not lead
	 * to `/slug/`. Set by the mask.
	 *
	 * @var bool
	 */
	public static bool $query_request = false;

	/**
	 * Login URLs built during this request, in both forms and without scheme.
	 *
	 * @since 1.5.0
	 *
	 * @var array<string, true>
	 */
	private static array $issued = [];

	/**
	 * The slug in effect on the current site and where it comes from.
	 *
	 * Deliberately lenient: an unsuitable slug that is already in use keeps
	 * working. Only validate() refuses, and only when a slug is saved.
	 *
	 * @return array{0: string, 1: string} Slug and 'constant', 'network', 'site' or 'default'.
	 */
	public static function resolve(): array {
		if ( defined( 'JPKCOM_HIDE_LOGIN_SLUG' ) ) {
			$slug = sanitize_title_with_dashes( (string) constant( 'JPKCOM_HIDE_LOGIN_SLUG' ) );

			if ( '' !== $slug ) {
				return [ $slug, 'constant' ];
			}
		}

		if ( is_multisite() ) {
			$slug = sanitize_title_with_dashes( (string) get_site_option( JPKCOM_HIDE_LOGIN_NETWORK_OPTION, '' ) );

			if ( '' !== $slug ) {
				return [ $slug, 'network' ];
			}
		}

		$slug = sanitize_title_with_dashes( (string) get_option( JPKCOM_HIDE_LOGIN_OPTION, '' ) );

		if ( '' !== $slug ) {
			return [ $slug, 'site' ];
		}

		// Also a constant the owner may have set, as '/My-Login/' or as a number.
		$slug = sanitize_title_with_dashes( (string) JPKCOM_HIDE_LOGIN_DEFAULT_SLUG );

		return [ '' !== $slug ? $slug : 'jpkcom-login', 'default' ];
	}

	/**
	 * The slug in effect on the current site.
	 *
	 * @return string
	 */
	public static function current(): string {
		return self::resolve()[0];
	}

	/**
	 * The masked login URL, or the original one while the masking is switched off.
	 *
	 * @param int|null    $blog_id Site, default the current one.
	 * @param string|null $scheme  Scheme as in home_url().
	 * @param string      $query   Query string to append, already encoded.
	 *
	 * @return string
	 */
	public static function login_url( ?int $blog_id = null, ?string $scheme = null, string $query = '' ): string {
		$switch = null !== $blog_id && is_multisite() && get_current_blog_id() !== $blog_id;

		if ( $switch ) {
			switch_to_blog( $blog_id );
		}

		if ( JPKCom_Hide_Login_Health::is_mask_disabled() ) {
			$url = site_url( 'wp-login.php', $scheme ?? 'login' );
		} else {
			$slug = self::current();
			$url  = self::home_url( self::uses_query_form() ? '/?' . $slug : '/' . $slug . '/', $scheme );

			// Both forms: the page always answers at both, whichever is printed.
			foreach ( [ '/' . $slug, '/?' . $slug ] as $form ) {
				self::$issued[ rawurldecode( (string) preg_replace( '#^[a-z][a-z0-9+.-]*:#i', '', self::home_url( $form, $scheme ) ) ) ] = true;
			}
		}

		if ( $switch ) {
			restore_current_blog();
		}

		return '' === $query ? $url : $url . ( str_contains( $url, '?' ) ? '&' : '?' ) . $query;
	}

	/**
	 * Whether a URL is a login URL or carries one in its query.
	 *
	 * Goes by the URLs built during this request, so it also knows those of other
	 * sites of a network, each as `/slug/` and as `/?slug`.
	 *
	 * @since 1.5.0
	 *
	 * @param string $location URL or path.
	 *
	 * @return bool
	 */
	public static function is_named_in( string $location ): bool {
		self::login_url();

		// Twice: a redirect target may itself contain one.
		$location = rawurldecode( rawurldecode( $location ) );

		foreach ( array_keys( self::$issued ) as $url ) {
			$path = (string) preg_replace( '#^//[^/]*#', '', $url );

			if ( 1 === preg_match( '#(?:' . preg_quote( $url, '#' ) . '|^' . preg_quote( $path, '#' ) . ')(?![\w-])#i', $location ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * URL below the home URL of the current site, without additions to its path.
	 *
	 * Multilingual plugins may filter home_url() and put a language directory in
	 * front, where the login page does not answer. The host stays as filtered:
	 * the login cookies have to be set for the one the visitor uses.
	 *
	 * @param string      $path   Path with leading slash.
	 * @param string|null $scheme Scheme as in home_url().
	 *
	 * @return string
	 */
	public static function home_url( string $path, ?string $scheme = null ): string {
		$base = trim( (string) wp_parse_url( (string) get_option( 'home' ), PHP_URL_PATH ), '/' );
		$root = 1 === preg_match( '~^(?:[a-z][a-z0-9+.-]*:)?//[^/?#]+~i', home_url( '/', $scheme ), $m ) ? $m[0] : '';

		return $root . ( '' === $base ? '' : '/' . $base ) . $path;
	}

	/**
	 * Whether the login URL is `/?slug` instead of `/slug/`.
	 *
	 * Without pretty permalinks the web server never hands `/slug/` to WordPress,
	 * and neither does it when the rewrite rules are missing; the self-test finds
	 * out about the latter. Up to 1.2.14 both locked everybody out.
	 *
	 * @return bool
	 */
	public static function uses_query_form(): bool {
		if ( self::$query_request ) {
			return true;
		}

		$structure = (string) get_option( 'permalink_structure', '' );

		if ( '' === $structure || str_starts_with( $structure, '/index.php' ) ) {
			return true;
		}

		$test = get_option( 'jpkcom_hide_login_selftest' );

		return is_array( $test ) && 'failed' === ( $test['result'] ?? '' ) && self::current() === ( $test['slug'] ?? '' );
	}

	/**
	 * Turn user input into a slug that will work, or say why it cannot.
	 *
	 * @param string $input   User input.
	 * @param bool   $network Whether the slug is meant for the whole network.
	 *
	 * @return string|\WP_Error
	 */
	public static function validate( string $input, bool $network = false ): string|\WP_Error {
		global $wp_rewrite;

		$input = trim( $input );

		// sanitize_title() transliterates, so "für-kunden" becomes "fuer-kunden".
		// Scripts it cannot transliterate stay percent-encoded and are refused.
		$slug = sanitize_title( $input );

		if ( 1 !== preg_match( '/^[a-z0-9][a-z0-9_-]*$/', $slug ) ) {
			return new \WP_Error( 'invalid_slug', __( 'Please use letters, digits, hyphens and underscores for the slug.', 'jpkcom-hide-login' ) );
		}

		$reserved = [ 'login', 'admin', 'dashboard', 'xmlrpc', 'sitemap', 'robots', 'favicon', 'index', 'embed', 'trackback', 'feed', 'category', 'tag', rest_get_url_prefix() ];

		if ( $wp_rewrite instanceof \WP_Rewrite ) {
			$reserved = [ ...$reserved, ...$wp_rewrite->feeds, $wp_rewrite->author_base, $wp_rewrite->search_base, $wp_rewrite->comments_base, $wp_rewrite->pagination_base, $wp_rewrite->comments_pagination_base ];
		}

		foreach ( [ 'category_base', 'tag_base' ] as $base ) {
			$reserved[] = trim( (string) get_option( $base, '' ), '/' );
		}

		foreach ( [ ...get_post_types( [ 'public' => true ], 'objects' ), ...get_taxonomies( [ 'public' => true ], 'objects' ) ] as $type ) {
			$reserved[] = is_array( $type->rewrite ) ? trim( (string) ( $type->rewrite['slug'] ?? '' ), '/' ) : '';
			$reserved[] = is_string( $type->has_archive ?? null ) ? $type->has_archive : '';
		}

		// Digits alone are year archives or post IDs; wp-* is WordPress' own.
		if ( in_array( $slug, $reserved, true ) || str_starts_with( $slug, 'wp-' ) || str_contains( strtolower( $input ), '.php' ) || ctype_digit( $slug )
			|| file_exists( ABSPATH . $slug ) || file_exists( self::home_dir() . $slug ) ) {
			return new \WP_Error( 'reserved_slug', __( 'The slug you have provided cannot be used. Please try a different one.', 'jpkcom-hide-login' ) );
		}

		if ( is_multisite() && ( $network || is_main_site() ) && ! is_subdomain_install() && get_sites( [ 'path' => get_network()->path . $slug . '/', 'count' => true ] ) > 0 ) {
			return new \WP_Error( 'slug_exists', __( 'A site of this network already uses this path. Please choose a different slug.', 'jpkcom-hide-login' ) );
		}

		if ( null !== self::colliding_post( $slug ) ) {
			return new \WP_Error( 'slug_exists', __( 'A page or post already exists with this URL. Please choose a different slug.', 'jpkcom-hide-login' ) );
		}

		return $slug;
	}

	/**
	 * ID of a page or post that has the same URL as a slug.
	 *
	 * @param string $slug Slug to look for.
	 *
	 * @return int|null
	 */
	public static function colliding_post( string $slug ): ?int {
		global $wpdb;

		// A direct query on purpose: WP_Query would run its whole pipeline just to
		// answer whether one post_name is taken, and this runs only on save.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$id = $wpdb->get_var(
			$wpdb->prepare(
				"SELECT ID FROM {$wpdb->posts} WHERE post_name = %s AND post_parent = 0 AND post_status IN ('publish', 'future', 'private', 'draft', 'pending') AND post_type IN ('post', 'page') LIMIT 1",
				$slug
			)
		);

		return null === $id ? null : (int) $id;
	}

	/**
	 * Directory that home_url() points to; differs from ABSPATH when core has its
	 * own directory.
	 *
	 * @return string Path with trailing slash.
	 */
	private static function home_dir(): string {
		$home = trim( (string) wp_parse_url( (string) get_option( 'home' ), PHP_URL_PATH ), '/' );
		$site = trim( (string) wp_parse_url( (string) get_option( 'siteurl' ), PHP_URL_PATH ), '/' );
		$sub  = trim( str_starts_with( $site, $home ) ? substr( $site, strlen( $home ) ) : '', '/' );
		$root = rtrim( ABSPATH, '/' );

		return ( '' !== $sub && str_ends_with( $root, '/' . $sub ) ? substr( $root, 0, -strlen( $sub ) - 1 ) : $root ) . '/';
	}
}
