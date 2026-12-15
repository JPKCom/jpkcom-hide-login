<?php
/**
 * IP Manager Class
 *
 * Handles IP whitelist, blocklist, and IP-based access control.
 *
 * @package JPKCom_Hide_Login
 * @since 1.0.0
 */

declare(strict_types=1);

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class JPKCom_Hide_Login_IP_Manager
 *
 * Manages IP addresses for whitelist and temporary blocklist.
 */
class JPKCom_Hide_Login_IP_Manager {

	/**
	 * First twelve bytes of an IPv4-mapped IPv6 address (::ffff:a.b.c.d).
	 *
	 * @var string
	 */
	private const V4_MAPPED = "\0\0\0\0\0\0\0\0\0\0\xff\xff";

	/**
	 * First twelve bytes of 64:ff9b::a.b.c.d, as which an IPv6-only server may
	 * see IPv4 visitors (NAT64). They would otherwise all share one /64.
	 *
	 * @var string
	 */
	private const V4_TRANSLATED = "\0\x64\xff\x9b\0\0\0\0\0\0\0\0";

	/**
	 * Addresses of Cloudflare, see https://www.cloudflare.com/ips/.
	 *
	 * Only to be lenient where one of them is not declared as a proxy and so
	 * stands for many visitors. Nobody can fake the address of a connection,
	 * unlike the header. An outdated list would cost nothing but this leniency.
	 *
	 * @var string[]
	 */
	private const CLOUDFLARE = [
		'173.245.48.0/20',
		'103.21.244.0/22',
		'103.22.200.0/22',
		'103.31.4.0/22',
		'141.101.64.0/18',
		'108.162.192.0/18',
		'190.93.240.0/20',
		'188.114.96.0/20',
		'197.234.240.0/22',
		'198.41.128.0/17',
		'162.158.0.0/15',
		'104.16.0.0/13',
		'104.24.0.0/14',
		'172.64.0.0/13',
		'131.0.72.0/22',
		'2400:cb00::/32',
		'2606:4700::/32',
		'2803:f800::/32',
		'2405:b500::/32',
		'2405:8100::/32',
		'2a06:98c0::/29',
		'2c0f:f248::/32',
	];

	/**
	 * How many blocks the admin list remembers. The blocks themselves are
	 * independent of the list and not limited.
	 *
	 * @var int
	 */
	private const INDEX_LIMIT = 1000;

	/**
	 * Get the current visitor's IP address.
	 *
	 * Only `REMOTE_ADDR` is authoritative. Forwarding headers are plain request
	 * headers that any client can set, so one is consulted *only* when the
	 * request actually reaches us from a declared trusted proxy - and then exactly
	 * the one header that proxy is known to write (see get_client_ip_header()).
	 *
	 * Up to 1.2.4 the headers were read unconditionally. Up to 1.2.14 a trusted
	 * proxy made several headers believable, CF-Connecting-IP first; a proxy that
	 * is not Cloudflare passes that header on from the client unchanged, so
	 * `CF-Connecting-IP: 127.0.0.1` switched the protection off.
	 *
	 * @since 1.2.5 Proxy headers require a trusted proxy.
	 * @since 1.3.0 Exactly one header is believed; addresses are normalised.
	 *
	 * @return string IP address or 'unknown' if not available.
	 */
	public function get_current_ip(): string {
		$remote = $this->get_remote_address();

		if ( ! $this->is_from_trusted_proxy() ) {
			return '' !== $remote ? $remote : 'unknown';
		}

		$header = $this->get_client_ip_header();
		$value  = $this->get_header( $header );

		// The proxy names the visitor, but in a header nobody has declared. Its own
		// address stands for all visitors then, so nobody may be blocked for it.
		// The settings page says what to do. Without any such header somebody from
		// the trusted range talks to us directly. Where the owner has named the
		// header, only somebody who avoids the usual way in can lack it.
		if ( '' === $value && 0 === strcasecmp( 'X-Forwarded-For', $header ) && [] !== $this->get_forwarding_headers() ) {
			return 'unknown';
		}

		// The chain is client, proxy1, proxy2 ... - only the entries appended by
		// our own trusted proxies can be believed. Walk from the right and stop at
		// the first address that is not itself a trusted proxy; the left-hand
		// entries are attacker-supplied.
		foreach ( array_reverse( explode( ',', $value ) ) as $candidate ) {
			$candidate = $this->normalize_ip( $candidate );

			if ( '' === $candidate ) {
				break;
			}

			if ( ! $this->is_ip_in_list( $candidate, $this->get_trusted_proxies() ) ) {
				return $candidate;
			}
		}

		return '' !== $remote ? $remote : 'unknown';
	}

	/**
	 * Name of the header a trusted proxy states the visitor address in.
	 *
	 * Default `X-Forwarded-For`. Set another one only if *every* trusted proxy
	 * overwrites it, e.g. `define( 'JPKCOM_HIDE_LOGIN_CLIENT_IP_HEADER', 'X-Real-IP' );`
	 *
	 * @since 1.3.0
	 *
	 * @return string
	 */
	public function get_client_ip_header(): string {
		$header = defined( 'JPKCOM_HIDE_LOGIN_CLIENT_IP_HEADER' ) ? constant( 'JPKCOM_HIDE_LOGIN_CLIENT_IP_HEADER' ) : 'X-Forwarded-For';

		/**
		 * Filters the header a trusted proxy states the visitor address in.
		 *
		 * @since 1.3.0
		 *
		 * @param string $header Header name, e.g. 'X-Forwarded-For' or 'CF-Connecting-IP'.
		 */
		$header = apply_filters( 'jpkcom_hide_login_client_ip_header', $header );

		return is_string( $header ) && 1 === preg_match( '/^[A-Za-z0-9-]+$/', $header ) ? $header : 'X-Forwarded-For';
	}

	/**
	 * Address the web server saw, normalised.
	 *
	 * @return string Empty if there is no usable one.
	 */
	public function get_remote_address(): string {
		return isset( $_SERVER['REMOTE_ADDR'] ) ? $this->normalize_ip( sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) ) : '';
	}

	/**
	 * Whether the request reached us from a declared trusted proxy.
	 *
	 * @since 1.3.0
	 *
	 * @return bool
	 */
	public function is_from_trusted_proxy(): bool {
		$trusted = $this->get_trusted_proxies();
		$remote  = $this->get_remote_address();

		return '' === $remote ? in_array( 'unix:', $trusted, true ) : $this->is_ip_in_list( $remote, $trusted );
	}

	/**
	 * Names of forwarding headers the request carries.
	 *
	 * @since 1.3.0
	 *
	 * @return string[]
	 */
	public function get_forwarding_headers(): array {
		return array_values(
			array_filter(
				[ 'X-Forwarded-For', 'Forwarded', 'X-Real-IP', 'CF-Connecting-IP' ],
				static fn( string $name ): bool => ! empty( $_SERVER[ 'HTTP_' . strtoupper( str_replace( '-', '_', $name ) ) ] )
			)
		);
	}

	/**
	 * A forwarding header as it was sent.
	 *
	 * Not sanitize_text_field(): that empties or cuts a text with a stray `<!--`
	 * or an invalid byte. A visitor could send one, the proxy would append the
	 * real address, and we would no longer see it. normalize_ip() lets nothing
	 * but addresses through.
	 *
	 * @since 1.3.0
	 *
	 * @param string $name Header name.
	 *
	 * @return string
	 */
	private function get_header( string $name ): string {
		$value = $_SERVER[ 'HTTP_' . strtoupper( str_replace( '-', '_', $name ) ) ] ?? ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- See above.

		return is_string( $value ) ? (string) wp_unslash( $value ) : '';
	}

	/**
	 * Addresses a forwarding header states. Anybody can send these headers, so
	 * this serves to recognise a wrong configuration, not a visitor.
	 *
	 * @since 1.3.0
	 *
	 * @param string $name Header name.
	 *
	 * @return string[] Normalised addresses.
	 */
	public function get_stated_addresses( string $name ): array {
		return array_values( array_filter( array_map( [ $this, 'normalize_ip' ], explode( ',', $this->get_header( $name ) ) ) ) );
	}

	/**
	 * Whether a header says that the address is an undeclared proxy with a public
	 * address, such as a server of Cloudflare, and not the visitor.
	 *
	 * CF-Connecting-IP decides if it is there. Where the web server has already
	 * restored the visitor address, the header states the very same one.
	 *
	 * @since 1.3.0
	 *
	 * @param string $ip IP address from get_current_ip().
	 *
	 * @return bool
	 */
	public function hides_other_visitor( string $ip ): bool {
		// The visitor may have sent the header. An undeclared Cloudflare server in
		// front of the declared proxy is recognised by is_shared_address().
		if ( $this->is_from_trusted_proxy() ) {
			return false;
		}

		$cloudflare = $this->get_stated_addresses( 'CF-Connecting-IP' );

		if ( [] !== $cloudflare ) {
			return $cloudflare[0] !== $ip;
		}

		$real = $this->get_stated_addresses( 'X-Real-IP' );

		return [] !== $real && ! in_array( $ip, [ ...$real, ...$this->get_stated_addresses( 'X-Forwarded-For' ) ], true );
	}

	/**
	 * Bring an address into its one canonical spelling.
	 *
	 * `2001:DB8:0::1` and `2001:db8::1` are the same address, and so are
	 * `::ffff:192.0.2.1` and `192.0.2.1`. Comparing the text, as before 1.3.0,
	 * accepted such whitelist entries but never matched them. A port, as some
	 * proxies append it, is dropped.
	 *
	 * @since 1.3.0
	 *
	 * @param string $ip Address, optionally `ip:port` or `[ip]:port`.
	 *
	 * @return string Empty if it is not an address.
	 */
	public function normalize_ip( string $ip ): string {
		$ip = trim( $ip, " \t\"" );

		if ( 1 === preg_match( '/^\[([0-9a-f:.]+)\](?::\d+)?$/i', $ip, $m ) || 1 === preg_match( '/^(\d+\.\d+\.\d+\.\d+):\d+$/', $ip, $m ) ) {
			$ip = $m[1];
		}

		if ( false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return '';
		}

		$bin = (string) inet_pton( $ip );

		if ( 16 === strlen( $bin ) && ( str_starts_with( $bin, self::V4_MAPPED ) || str_starts_with( $bin, self::V4_TRANSLATED ) ) ) {
			$bin = substr( $bin, 12 );
		}

		return (string) inet_ntop( $bin );
	}

	/**
	 * What an address is counted and blocked as.
	 *
	 * A single IPv6 subscriber has at least a /64, that is 2^64 addresses, so
	 * counting single addresses never blocked anyone who rotated them.
	 *
	 * @since 1.3.0
	 *
	 * @param string $ip IP address, or a key returned by this method.
	 *
	 * @return string IPv4 address or IPv6 /64 range.
	 */
	public function get_client_key( string $ip ): string {
		$ip = $this->normalize_ip( (string) preg_replace( '#/64$#', '', trim( $ip ) ) );

		if ( ! str_contains( $ip, ':' ) ) {
			return $ip;
		}

		return inet_ntop( substr( (string) inet_pton( $ip ), 0, 8 ) . str_repeat( "\0", 8 ) ) . '/64';
	}

	/**
	 * Get the list of proxies whose forwarding headers may be believed.
	 *
	 * Empty by default: without an explicit declaration no proxy header is
	 * trusted, which is the safe behaviour for a site that is reached directly.
	 *
	 * Configure via `define( 'JPKCOM_HIDE_LOGIN_TRUSTED_PROXIES', '173.245.48.0/20, 2400:cb00::/32' );`
	 * or the `jpkcom_hide_login_trusted_proxies` filter. Entries may be single
	 * addresses or CIDR ranges, IPv4 or IPv6. `unix:` stands for a proxy that
	 * connects through a Unix socket, where PHP gets no usable REMOTE_ADDR.
	 *
	 * @since 1.2.5
	 *
	 * @return array List of IP addresses / CIDR ranges.
	 */
	public function get_trusted_proxies(): array {
		$proxies = [];

		if ( defined( 'JPKCOM_HIDE_LOGIN_TRUSTED_PROXIES' ) ) {
			$configured = constant( 'JPKCOM_HIDE_LOGIN_TRUSTED_PROXIES' );

			if ( is_string( $configured ) ) {
				$configured = explode( ',', $configured );
			}

			if ( is_array( $configured ) ) {
				$proxies = $configured;
			}
		}

		/**
		 * Filters the proxies whose forwarding headers are trusted.
		 *
		 * @since 1.2.5
		 *
		 * @param array $proxies List of IP addresses / CIDR ranges.
		 */
		$proxies = apply_filters( 'jpkcom_hide_login_trusted_proxies', $proxies );

		if ( ! is_array( $proxies ) ) {
			return [];
		}

		$clean = [];

		foreach ( $proxies as $entry ) {
			$entry = trim( (string) $entry );

			if ( 'unix:' === $entry || ( '' !== $entry && $this->validate_ip_or_range( $entry ) ) ) {
				$clean[] = $entry;
			}
		}

		return $clean;
	}

	/**
	 * Whether an address is not a public one.
	 *
	 * If every request appears to come from a loopback, private, link-local or
	 * CGNAT address, the site is sitting behind something - a reverse proxy, a
	 * CDN, a container router - and `REMOTE_ADDR` is that hop, not the visitor.
	 * All visitors then share one address, and five failed logins from anywhere
	 * lock out everybody. The cure is to declare the proxy via
	 * `JPKCOM_HIDE_LOGIN_TRUSTED_PROXIES`.
	 *
	 * @since 1.2.7
	 * @since 1.3.0 Also recognises 100.64.0.0/10 and other non-global ranges.
	 *
	 * @param string $ip IP address to classify.
	 *
	 * @return bool True if the address cannot be a public visitor address.
	 */
	public function looks_like_proxy_address( string $ip ): bool {
		return false !== filter_var( $ip, FILTER_VALIDATE_IP )
			&& false === filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_GLOBAL_RANGE );
	}

	/**
	 * Whether an address probably stands for many visitors: that of a proxy in a
	 * private network or of a Cloudflare server.
	 *
	 * @since 1.3.0
	 *
	 * @param string $ip IP address from get_current_ip().
	 *
	 * @return bool
	 */
	public function is_shared_address( string $ip ): bool {
		return $this->looks_like_proxy_address( $ip ) || $this->is_ip_in_list( $ip, self::CLOUDFLARE );
	}

	/**
	 * Whether an address is this server itself.
	 *
	 * @param string $ip Normalised IP address.
	 *
	 * @return bool
	 */
	private function is_own_address( string $ip ): bool {
		$server = isset( $_SERVER['SERVER_ADDR'] ) ? $this->normalize_ip( sanitize_text_field( wp_unslash( $_SERVER['SERVER_ADDR'] ) ) ) : '';

		return in_array( $ip, array_filter( [ '127.0.0.1', '::1', $server ] ), true );
	}

	/**
	 * Whether failures of an address can be held against it.
	 *
	 * Not if there is no address, and not if the server's own address stands in
	 * for all visitors because an undeclared proxy runs on the same machine:
	 * counting there would lock out everybody at once. An owner who has withdrawn
	 * the trust in the own address wants its failures counted, whatever headers
	 * a neighbour on the same server sends along.
	 *
	 * @since 1.3.0
	 *
	 * @param string $ip IP address from get_current_ip().
	 *
	 * @return bool
	 */
	public function is_attributable( string $ip ): bool {
		$ip = $this->normalize_ip( $ip );

		if ( '' === $ip || ! $this->is_own_address( $ip ) ) {
			return '' !== $ip;
		}

		return ! $this->trusts_localhost() && ! $this->is_from_trusted_proxy();
	}

	/**
	 * Check if an IP address is whitelisted.
	 *
	 * @param string $ip IP address to check.
	 *
	 * @return bool True if whitelisted, false otherwise.
	 */
	public function is_ip_whitelisted( string $ip ): bool {
		$ip = $this->normalize_ip( $ip );

		return '' !== $ip && ( $this->is_built_in_whitelisted( $ip ) || $this->is_ip_in_list( $ip, $this->get_whitelist() ) );
	}

	/**
	 * Whether the server's own address is exempt for this request.
	 *
	 * Meant for someone on the machine itself, e.g. through an SSH tunnel. It
	 * does not apply to a request that went through a proxy: behind one on the
	 * same machine every visitor of the internet arrives from 127.0.0.1.
	 *
	 * @since 1.3.0
	 *
	 * @param string $ip Normalised IP address.
	 *
	 * @return bool
	 */
	private function is_built_in_whitelisted( string $ip ): bool {
		return $this->is_own_address( $ip ) && $ip === $this->get_remote_address() && ! $this->is_from_trusted_proxy() && [] === $this->get_forwarding_headers() && $this->trusts_localhost();
	}

	/**
	 * Whether the owner leaves direct requests from the server itself alone.
	 *
	 * @since 1.3.0
	 *
	 * @return bool
	 */
	private function trusts_localhost(): bool {
		$trust = ! defined( 'JPKCOM_HIDE_LOGIN_TRUST_LOCALHOST' ) || (bool) constant( 'JPKCOM_HIDE_LOGIN_TRUST_LOCALHOST' );

		/**
		 * Filters whether requests from the server itself are whitelisted.
		 *
		 * @since 1.3.0
		 *
		 * @param bool $trust Default true, or JPKCOM_HIDE_LOGIN_TRUST_LOCALHOST.
		 */
		return (bool) apply_filters( 'jpkcom_hide_login_trust_localhost', $trust );
	}

	/**
	 * Transient name of one block.
	 *
	 * Every block has its own entry, so parallel blocks cannot overwrite each
	 * other and a short one cannot end a longer one. The generation makes
	 * "clear all" work with a persistent object cache, where entries cannot be
	 * listed.
	 *
	 * @param string $key Client key.
	 *
	 * @return string
	 */
	private function block_name( string $key ): string {
		return 'block_' . (int) JPKCom_Hide_Login_Settings::read( 'block_generation', 0 ) . '_' . $this->hash_ip( $key );
	}

	/**
	 * Get the active block of an address.
	 *
	 * @since 1.3.0
	 *
	 * @param string $ip IP address.
	 *
	 * @return array{ip: string, blocked_at: int, expiry: int, level: int}|null
	 */
	public function get_block( string $ip ): ?array {
		$key = $this->get_client_key( $ip );

		if ( '' === $key ) {
			return null;
		}

		$block = JPKCom_Hide_Login_Settings::get_temp( $this->block_name( $key ) );

		return is_array( $block ) && (int) ( $block['expiry'] ?? 0 ) > time() ? $block : null;
	}

	/**
	 * Check if an IP address is blocked.
	 *
	 * @param string $ip IP address to check.
	 *
	 * @return bool True if blocked, false otherwise.
	 */
	public function is_ip_blocked( string $ip ): bool {
		return null !== $this->get_block( $ip );
	}

	/**
	 * Block an IP address temporarily.
	 *
	 * @param string $ip       IP address to block.
	 * @param int    $duration Duration in seconds (default 600 = 10 minutes).
	 * @param int    $level    How many blocks this address had lately, this one included.
	 *
	 * @return bool True on success, false on failure.
	 */
	public function block_ip( string $ip, int $duration = 600, int $level = 1 ): bool {
		$key = $this->get_client_key( $ip );

		if ( '' === $key ) {
			return false;
		}

		$block = [
			'ip'         => $key, // Plain, so that the admin screen can show it.
			'blocked_at' => time(),
			'expiry'     => time() + $duration,
			'level'      => $level,
		];

		if ( ! JPKCom_Hide_Login_Settings::set_temp( $this->block_name( $key ), $block, $duration ) ) {
			return false;
		}

		// Only for display: a lost update here loses a line, not a block.
		$index                          = $this->get_blocked_ips();
		$index[ $this->hash_ip( $key ) ] = $block;
		$this->save_index( array_slice( $index, -self::INDEX_LIMIT, null, true ) );

		return true;
	}

	/**
	 * Unblock an IP address.
	 *
	 * @param string $ip IP address, or IPv6 /64 range as listed.
	 *
	 * @return bool True if it was blocked.
	 */
	public function unblock_ip( string $ip ): bool {
		$key     = $this->get_client_key( $ip );
		$blocked = null !== $this->get_block( $ip );

		if ( '' === $key ) {
			return false;
		}

		JPKCom_Hide_Login_Settings::delete_temp( $this->block_name( $key ) );

		$index = $this->get_blocked_ips();
		unset( $index[ $this->hash_ip( $key ) ] );
		$this->save_index( $index );

		return $blocked;
	}

	/**
	 * Clear all blocked IPs.
	 *
	 * @return bool True on success, false on failure.
	 */
	public function clear_all_blocks(): bool {
		$generation = (int) JPKCom_Hide_Login_Settings::read( 'block_generation', 0 );

		foreach ( array_keys( $this->get_blocked_ips() ) as $hash ) {
			JPKCom_Hide_Login_Settings::delete_temp( 'block_' . $generation . '_' . $hash );
		}

		$this->save_index( [] );

		// Invalidates blocks the index does not know.
		return JPKCom_Hide_Login_Settings::write( 'block_generation', $generation + 1 );
	}

	/**
	 * Get the list of blocked IPs.
	 *
	 * @return array<string, array> Blocks with metadata, the latest last.
	 */
	public function get_blocked_ips(): array {
		$index = JPKCom_Hide_Login_Settings::get_temp( 'block_index' );

		return array_filter( is_array( $index ) ? $index : [], static fn( $block ): bool => (int) ( $block['expiry'] ?? 0 ) > time() );
	}

	/**
	 * Drop expired blocks from the list, which lives as long as its longest block.
	 *
	 * @since 1.3.1
	 *
	 * @return void
	 */
	public function prune_index(): void {
		$stored  = JPKCom_Hide_Login_Settings::get_temp( 'block_index' );
		$current = $this->get_blocked_ips();

		if ( is_array( $stored ) && count( $stored ) !== count( $current ) ) {
			$this->save_index( $current );
		}
	}

	/**
	 * Store the list of blocked IPs.
	 *
	 * @param array $index Blocks by hash.
	 *
	 * @return void
	 */
	private function save_index( array $index ): void {
		if ( [] === $index ) {
			JPKCom_Hide_Login_Settings::delete_temp( 'block_index' );
			return;
		}

		JPKCom_Hide_Login_Settings::set_temp( 'block_index', $index, max( 1, max( array_column( $index, 'expiry' ) ) - time() ) );
	}

	/**
	 * Get the whitelist of IP addresses.
	 *
	 * @return array Array of whitelisted IP addresses and ranges.
	 */
	public function get_whitelist(): array {
		$whitelist = JPKCom_Hide_Login_Settings::read( 'ip_whitelist', [] );

		return is_array( $whitelist ) ? array_values( array_filter( $whitelist, 'is_string' ) ) : [];
	}

	/**
	 * Get the notes to the whitelist entries.
	 *
	 * @since 1.3.0
	 *
	 * @return array<string, string> Entry => note.
	 */
	public function get_whitelist_notes(): array {
		$notes = JPKCom_Hide_Login_Settings::read( 'whitelist_notes', [] );

		return is_array( $notes ) ? $notes : [];
	}

	/**
	 * The stored spelling of a whitelist entry, if it is on the list.
	 *
	 * @since 1.3.0
	 *
	 * @param string $entry IP address or CIDR range in any spelling.
	 *
	 * @return string|null
	 */
	public function find_whitelist_entry( string $entry ): ?string {
		$wanted = $this->normalize_entry( $entry );

		foreach ( $this->get_whitelist() as $stored ) {
			if ( $stored === $entry || $this->normalize_entry( $stored ) === $wanted ) {
				return $stored;
			}
		}

		return null;
	}

	/**
	 * Canonical spelling of an address or range.
	 *
	 * @param string $entry IP address or CIDR range.
	 *
	 * @return string
	 */
	private function normalize_entry( string $entry ): string {
		$parts = explode( '/', trim( $entry ), 2 );
		$ip    = $this->normalize_ip( $parts[0] );

		if ( '' === $ip ) {
			return trim( $entry );
		}

		if ( ! isset( $parts[1] ) ) {
			return $ip;
		}

		$bits = (int) trim( $parts[1] );

		// ::ffff:a.b.c.d/96+n is the IPv4 range a.b.c.d/n.
		if ( str_contains( $parts[0], ':' ) && ! str_contains( $ip, ':' ) ) {
			if ( $bits < 96 ) {
				return trim( $entry );
			}
			$bits -= 96;
		}

		return $ip . '/' . $bits;
	}

	/**
	 * Add an IP address or range to the whitelist.
	 *
	 * A range that covers every address is refused: it would switch the whole
	 * plugin off without saying so.
	 *
	 * @param string $ip   IP address or CIDR range to whitelist.
	 * @param string $note Optional reminder what the entry is for.
	 *
	 * @return bool True on success, false on failure.
	 */
	public function add_to_whitelist( string $ip, string $note = '' ): bool {
		$ip = trim( $ip );

		if ( '' === $ip || ! $this->validate_ip_or_range( $ip ) || $this->covers_everything( $ip ) ) {
			return false;
		}

		$stored = $this->find_whitelist_entry( $ip );

		if ( null === $stored ) {
			$stored = $this->normalize_entry( $ip );

			if ( ! JPKCom_Hide_Login_Settings::write( 'ip_whitelist', [ ...$this->get_whitelist(), $stored ] ) ) {
				return false;
			}
		}

		if ( '' !== $note ) {
			JPKCom_Hide_Login_Settings::write( 'whitelist_notes', [ $stored => $note ] + $this->get_whitelist_notes() );
		}

		return true;
	}

	/**
	 * Remove an IP address or range from the whitelist.
	 *
	 * @param string $ip IP address or CIDR range to remove, in any spelling.
	 *
	 * @return bool True on success, false on failure.
	 */
	public function remove_from_whitelist( string $ip ): bool {
		$stored = $this->find_whitelist_entry( $ip );

		if ( null === $stored ) {
			return false;
		}

		$notes = $this->get_whitelist_notes();

		if ( isset( $notes[ $stored ] ) ) {
			unset( $notes[ $stored ] );
			JPKCom_Hide_Login_Settings::write( 'whitelist_notes', $notes );
		}

		return JPKCom_Hide_Login_Settings::write( 'ip_whitelist', array_values( array_diff( $this->get_whitelist(), [ $stored ] ) ) );
	}

	/**
	 * Whether a range has the prefix length 0 and so matches every address.
	 *
	 * @since 1.3.0
	 *
	 * @param string $entry IP address or CIDR range.
	 *
	 * @return bool
	 */
	public function covers_everything( string $entry ): bool {
		return $this->validate_ip_or_range( $entry ) && str_ends_with( $this->normalize_entry( $entry ), '/0' );
	}

	/**
	 * Whether a range is so large that it is more likely a typing error.
	 *
	 * @since 1.3.0
	 *
	 * @param string $entry IP address or CIDR range.
	 *
	 * @return bool
	 */
	public function is_broad_range( string $entry ): bool {
		$parts = explode( '/', $this->normalize_entry( $entry ), 2 );

		return isset( $parts[1] ) && (int) $parts[1] < ( str_contains( $parts[0], ':' ) ? 32 : 8 );
	}

	/**
	 * Check if an IP is in a list (supports CIDR ranges).
	 *
	 * Both sides are normalised here rather than only on save, so entries that
	 * are already stored in another spelling match as well.
	 *
	 * @param string $ip   Normalised IP address to check.
	 * @param array  $list List of IPs and CIDR ranges.
	 *
	 * @return bool True if IP is in list, false otherwise.
	 */
	private function is_ip_in_list( string $ip, array $list ): bool {
		foreach ( $list as $entry ) {
			$entry = trim( $entry );

			if ( str_contains( $entry, '/' ) ? $this->ip_in_range( $ip, $entry ) : $ip === $this->normalize_ip( $entry ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Check if an IP is within a CIDR range.
	 *
	 * @param string $ip    IP address to check.
	 * @param string $range CIDR range (e.g., "192.168.1.0/24").
	 *
	 * @return bool True if IP is in range, false otherwise.
	 */
	private function ip_in_range( string $ip, string $range ): bool {
		if ( ! str_contains( $range, '/' ) ) {
			return false;
		}

		list( $subnet, $mask ) = explode( '/', $range, 2 );

		$mask = trim( $mask );

		if ( '' === $mask || ! ctype_digit( $mask ) ) {
			return false;
		}

		// inet_pton handles both families and yields a fixed-width binary string:
		// 4 bytes for IPv4, 16 for IPv6. The previous ip2long() implementation
		// returned false for every IPv6 address, so IPv6 CIDR entries silently
		// never matched even though the admin UI accepted them.
		$ip_bin     = @inet_pton( $ip );
		$subnet_bin = @inet_pton( trim( $subnet ) );

		// A range written as ::ffff:a.b.c.d/96+n is the IPv4 range a.b.c.d/n;
		// addresses arrive here already converted by normalize_ip().
		if ( false !== $subnet_bin && 16 === strlen( $subnet_bin ) && (int) $mask >= 96 && ( str_starts_with( $subnet_bin, self::V4_MAPPED ) || str_starts_with( $subnet_bin, self::V4_TRANSLATED ) ) ) {
			$subnet_bin = substr( $subnet_bin, 12 );
			$mask       = (string) ( (int) $mask - 96 );
		}

		if ( false === $ip_bin || false === $subnet_bin ) {
			return false;
		}

		// Never compare an IPv4 address against an IPv6 range or vice versa.
		if ( strlen( $ip_bin ) !== strlen( $subnet_bin ) ) {
			return false;
		}

		$bits = (int) $mask;
		$max  = strlen( $ip_bin ) * 8;

		if ( $bits > $max ) {
			return false;
		}

		if ( 0 === $bits ) {
			return true; // ::/0 and 0.0.0.0/0 match everything.
		}

		$full_bytes = intdiv( $bits, 8 );
		$rest_bits  = $bits % 8;

		if ( $full_bytes > 0 && substr( $ip_bin, 0, $full_bytes ) !== substr( $subnet_bin, 0, $full_bytes ) ) {
			return false;
		}

		if ( 0 === $rest_bits ) {
			return true;
		}

		$byte_mask = chr( ( 0xFF << ( 8 - $rest_bits ) ) & 0xFF );

		return ( $ip_bin[ $full_bytes ] & $byte_mask ) === ( $subnet_bin[ $full_bytes ] & $byte_mask );
	}

	/**
	 * Validate IP address or CIDR range.
	 *
	 * @param string $ip IP address or CIDR range.
	 *
	 * @return bool True if valid, false otherwise.
	 */
	private function validate_ip_or_range( string $ip ): bool {
		// Check for CIDR range.
		if ( str_contains( $ip, '/' ) ) {
			list( $subnet, $mask ) = explode( '/', $ip, 2 );

			$subnet = trim( $subnet );
			$mask   = trim( $mask );

			if ( ! filter_var( $subnet, FILTER_VALIDATE_IP ) ) {
				return false;
			}

			if ( '' === $mask || ! ctype_digit( $mask ) ) {
				return false;
			}

			// The prefix ceiling depends on the family: /32 is a single host in
			// IPv4 but a very large block in IPv6. Accepting up to /32 for both,
			// as before, let the UI store IPv6 ranges that could never match.
			$is_v6    = false !== filter_var( $subnet, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 );
			$max_bits = $is_v6 ? 128 : 32;
			$mask_int = (int) $mask;

			return $mask_int >= 0 && $mask_int <= $max_bits;
		}

		// Validate single IP.
		return false !== filter_var( $ip, FILTER_VALIDATE_IP );
	}

	/**
	 * Derive a stable, non-guessable key for an IP address.
	 *
	 * Note what this does and does not achieve: a block stores the plain address
	 * alongside the key so the admin screen can display it, so this is not
	 * anonymisation. What the site salt does buy is that the key cannot be
	 * recomputed without it - a plain `md5( $ip )` is reversible for IPv4 by
	 * walking all 2^32 addresses in seconds.
	 *
	 * @since 1.2.5 Salted HMAC instead of a bare MD5.
	 *
	 * @param string $key Client key, see get_client_key().
	 *
	 * @return string Keyed hash.
	 */
	public function hash_ip( string $key ): string {
		return hash_hmac( 'sha256', $key, wp_salt( 'auth' ) );
	}
}
