<?php
/**
 * Abilities Class
 *
 * One read-only ability for the WordPress Abilities API,
 * `jpkcom-hide-login/get-status`: whether the masking and the brute force
 * protection work on this site, for AI agents and other clients.
 *
 * The answer never contains the login slug, the login URL or an address. It
 * leaves the site - an MCP client hands it to the provider of its model - and
 * secrets have no place there. That is why problems come with a description of
 * their own: the texts of the settings page name whitelist entries and the
 * address of the visitor.
 *
 * Labels and descriptions stay English in every language, as in all JPKCom
 * plugins: agents read them, and their wording is the function.
 *
 * @package JPKCom_Hide_Login
 * @since 1.4.0
 */

declare(strict_types=1);

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class JPKCom_Hide_Login_Abilities
 */
final class JPKCom_Hide_Login_Abilities {

	/**
	 * Name of the ability.
	 */
	public const STATUS = 'jpkcom-hide-login/get-status';

	/**
	 * Category, shared with the other JPKCom plugins.
	 */
	public const CATEGORY = 'jpkcom-site';

	/**
	 * IP Manager instance.
	 *
	 * @var JPKCom_Hide_Login_IP_Manager
	 */
	private JPKCom_Hide_Login_IP_Manager $ip_manager;

	/**
	 * Health instance.
	 *
	 * @var JPKCom_Hide_Login_Health
	 */
	private JPKCom_Hide_Login_Health $health;

	/**
	 * Constructor.
	 *
	 * @param JPKCom_Hide_Login_IP_Manager $ip_manager IP Manager instance.
	 * @param JPKCom_Hide_Login_Health     $health     Health instance.
	 */
	public function __construct( JPKCom_Hide_Login_IP_Manager $ip_manager, JPKCom_Hide_Login_Health $health ) {
		$this->ip_manager = $ip_manager;
		$this->health     = $health;
	}

	/**
	 * Initialize hooks.
	 *
	 * @return void
	 */
	public function init_hooks(): void {
		add_action( 'wp_abilities_api_categories_init', [ $this, 'register_category' ] );
		add_action( 'wp_abilities_api_init', [ $this, 'register_abilities' ] );
	}

	/**
	 * Whether the ability is offered; JPKCOM_HIDE_LOGIN_ABILITIES can withdraw it.
	 *
	 * 'false' and 'off' count as well, as they are common in wp-config.php. A
	 * value that is no boolean is ignored.
	 *
	 * @return bool
	 */
	private static function is_enabled(): bool {
		return ! defined( 'JPKCOM_HIDE_LOGIN_ABILITIES' )
			|| false !== filter_var( constant( 'JPKCOM_HIDE_LOGIN_ABILITIES' ), FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE );
	}

	/**
	 * Register the category, unless another JPKCom plugin already has.
	 *
	 * @return void
	 */
	public function register_category(): void {
		if ( ! self::is_enabled() || wp_has_ability_category( self::CATEGORY ) ) {
			return;
		}

		wp_register_ability_category(
			self::CATEGORY,
			[
				'label'       => __( 'JPKCom Site', 'jpkcom-hide-login' ),
				'description' => __( 'Read-only access to how the JPKCom plugins configure this site.', 'jpkcom-hide-login' ),
			]
		);
	}

	/**
	 * Register the ability.
	 *
	 * @return void
	 */
	public function register_abilities(): void {
		if ( ! self::is_enabled() ) {
			return;
		}

		$args = [
			'label'               => __( 'Get the status of the login protection', 'jpkcom-hide-login' ),
			'description'         => __( 'Returns whether JPKCom Hide Login hides the WordPress login page and limits failed logins on this site: whether the masking is active, the result of the last self-test of the login URL, the settings of the brute force protection, how many addresses are whitelisted and blocked, and the problems the plugin has found. Read this before advising on login security or looking for the reason why somebody cannot log in. It deliberately contains neither the login URL nor any IP address; the owner of the site finds them on the settings page of the plugin or with WP-CLI. On Multisite everything except the self-test and the masking problems applies to the whole network.', 'jpkcom-hide-login' ),
			'category'            => self::CATEGORY,
			'input_schema'        => [
				'type'                 => 'object',
				// Core uses this only if there is no input at all.
				'default'              => (object) [],
				// No 'properties': an empty object is a fatal error in core as soon as
				// somebody sends a key, even anonymously, and [] is no valid schema.
				'additionalProperties' => false,
			],
			'output_schema'       => self::output_schema(),
			'execute_callback'    => [ $this, 'get_status' ],
			'permission_callback' => [ $this, 'can_run' ],
			'meta'                => self::meta(),
		];

		// WordPress 7.2 checks these itself and tells clients about them. Older
		// versions complain about a property they do not know.
		if ( class_exists( 'WP_Ability' ) && method_exists( 'WP_Ability', 'get_required_capabilities' ) ) {
			$args['required_capabilities'] = [ self::capability() ];
		}

		wp_register_ability( self::STATUS, $args );
	}

	/**
	 * Capability needed to run the ability.
	 *
	 * @return string
	 */
	private static function capability(): string {
		$default = JPKCom_Hide_Login_Settings::capability();

		/**
		 * Filters the capability needed to run an ability of this plugin.
		 *
		 * @since 1.4.0
		 *
		 * @param string $capability Default 'manage_options', on Multisite
		 *                           'manage_network_options'.
		 * @param string $ability    Name of the ability.
		 */
		$capability = apply_filters( 'jpkcom_hide_login_ability_capability', $default, self::STATUS );

		return is_string( $capability ) && '' !== trim( $capability ) ? $capability : $default;
	}

	/**
	 * Where the ability is offered and what it does to the site.
	 *
	 * @return array<string, mixed>
	 */
	private static function meta(): array {
		$meta = [
			'show_in_rest' => true,
			'public'       => true,
			'mcp'          => [ 'public' => true ],
			'annotations'  => [
				'readonly'    => true,
				'destructive' => false,
				'idempotent'  => true,
			],
		];

		/**
		 * Filters where an ability of this plugin is offered, e.g. to withdraw it
		 * from MCP clients only.
		 *
		 * @since 1.4.0
		 *
		 * @param array  $meta    Meta data for wp_register_ability().
		 * @param string $ability Name of the ability.
		 */
		$filtered = apply_filters( 'jpkcom_hide_login_ability_meta', $meta, self::STATUS );

		return is_array( $filtered ) ? $filtered : $meta;
	}

	/**
	 * Whether the current user may run the ability.
	 *
	 * @param mixed $input Input, unused.
	 *
	 * @return bool
	 */
	public function can_run( mixed $input = null ): bool {
		return current_user_can( self::capability() );
	}

	/**
	 * Answer of the ability.
	 *
	 * @param mixed $input Input, unused.
	 *
	 * @return array<string, mixed>|\WP_Error
	 */
	public function get_status( mixed $input = null ): array|\WP_Error {
		// WordPress 6.9 does not catch exceptions of an ability itself.
		try {
			$self_test = JPKCom_Hide_Login_Health::self_test_result();

			return [
				'mask_active'     => ! JPKCom_Hide_Login_Health::is_mask_disabled(),
				'self_test'       => in_array( $self_test, [ 'ok', 'failed', 'unknown' ], true ) ? $self_test : 'none',
				'settings'        => self::settings(),
				'whitelisted'     => count( $this->ip_manager->get_whitelist() ),
				'blocked'         => count( $this->ip_manager->get_blocked_ips() ),
				'visitor_checked' => JPKCom_Hide_Login_Health::judges_visitor(),
				'problems'        => $this->problems(),
			];
		} catch ( \Throwable $e ) {
			jpkcom_hide_login_log( 'Ability ' . self::STATUS . ' failed: ' . $e->getMessage(), 'error' );

			return new \WP_Error(
				'jpkcom_hide_login_status_failed',
				__( 'The status of the login protection could not be read. The reason is a condition on the site, not the request, so repeating it unchanged will not help.', 'jpkcom-hide-login' ),
				[ 'status' => 500 ]
			);
		}
	}

	/**
	 * The settings, switches as booleans.
	 *
	 * @return array<string, int|string|bool>
	 */
	private static function settings(): array {
		$settings = [];

		foreach ( JPKCom_Hide_Login_Settings::DEFAULTS as $key => $default ) {
			$value            = JPKCom_Hide_Login_Settings::get( $key );
			$settings[ $key ] = is_string( $default ) || isset( JPKCom_Hide_Login_Settings::RANGES[ $key ] ) ? $value : 1 === $value;
		}

		return $settings;
	}

	/**
	 * The problems the settings page shows, without its texts.
	 *
	 * @return array<int, array{id: string, level: string, description: string}>
	 */
	private function problems(): array {
		$found = [];

		foreach ( $this->health->get_problems() as $problem ) {
			// Several whitelist entries may have the same problem; without naming
			// them the rows would be identical.
			$found[ $problem['id'] ] = [
				'id'          => $problem['id'],
				'level'       => $problem['level'],
				'description' => self::describe( $problem['id'] ),
			];
		}

		return array_values( $found );
	}

	/**
	 * What a problem means, without naming slug, URL or addresses.
	 *
	 * @param string $id ID from JPKCom_Hide_Login_Health::get_problems().
	 *
	 * @return string
	 */
	public static function describe( string $id ): string {
		return match ( $id ) {
			'disabled'        => __( 'The masking is switched off by the constant JPKCOM_HIDE_LOGIN_DISABLE in wp-config.php, so wp-login.php is open to everybody. The brute force protection still works.', 'jpkcom-hide-login' ),
			'selftest'        => __( 'See self_test. "failed": the web server does not pass the short login URL on to WordPress, probably because rewrite rules are missing; the plugin uses a form of the URL that works without them, and saving the permalink settings usually repairs the rules. "unknown": the server could not request the login URL itself, which is common and says nothing about visitors, unless the constant JPKCOM_HIDE_LOGIN_SERVE_LATE is set: then another plugin, for example one for maintenance, may be answering in place of the login page, for visitors too. The owner should open it in a private window before logging out.', 'jpkcom-hide-login' ),
			'default_slug'    => __( 'The login URL still uses the default slug of the plugin, which is public knowledge. The owner should choose one of their own.', 'jpkcom-hide-login' ),
			'collision'       => __( 'A page or post has the same URL as the login page and cannot be opened. One of the two has to change.', 'jpkcom-hide-login' ),
			'comments'        => __( 'Only logged-in users may comment. WordPress therefore links to the login page below every post, which tells every visitor its URL.', 'jpkcom-hide-login' ),
			'whitelist_all'   => __( 'At least one whitelist entry covers all IPv4 or all IPv6 addresses. Visitors with such an address are never blocked and can open wp-login.php directly, even while mask_active is true: for them the plugin protects nothing.', 'jpkcom-hide-login' ),
			'whitelist_broad' => __( 'At least one whitelist entry covers a very large range of addresses, which are never blocked and can open wp-login.php directly. The owner should check whether that is intended.', 'jpkcom-hide-login' ),
			'header'          => __( 'A trusted proxy is declared, but the address of the visitor cannot be told from this request: the proxy does not send it in the expected header, or there is a second proxy in front of it. At level "error" failed logins are not counted at all; at level "warning" all visitors share one address, so a few wrong passwords lock out everybody. See JPKCOM_HIDE_LOGIN_CLIENT_IP_HEADER and JPKCOM_HIDE_LOGIN_TRUSTED_PROXIES in the README of the plugin.', 'jpkcom-hide-login' ),
			'proxy'           => __( 'The site seems to be reached through a reverse proxy, a CDN or a container router that is not declared as trusted. This is judged only by the address this request came from: if whoever runs the ability does so from the server itself or from its private network, it says nothing about other visitors, and nothing has to be done. Otherwise, at level "error" failed logins are not counted at all, and at level "warning" all visitors share one address, so a few wrong passwords lock out everybody; the proxy then has to be declared with the constant JPKCOM_HIDE_LOGIN_TRUSTED_PROXIES in wp-config.php.', 'jpkcom-hide-login' ),
			'forwarded'       => __( 'A question, not a fault: this request names another address in the header X-Forwarded-For. If a proxy or CDN in front of the site has added it, that proxy has to be declared with the constant JPKCOM_HIDE_LOGIN_TRUSTED_PROXIES in wp-config.php. If it comes from the network of whoever runs this ability, everything is fine.', 'jpkcom-hide-login' ),
			default           => __( 'A problem without a description here. The settings page of the plugin explains it.', 'jpkcom-hide-login' ),
		};
	}

	/**
	 * Shape of the answer.
	 *
	 * Problem IDs are not listed as an enum: core rejects the whole answer if it
	 * does not match, so one forgotten ID would hide all the others.
	 *
	 * @return array<string, mixed>
	 */
	private static function output_schema(): array {
		return [
			'type'       => 'object',
			'properties' => [
				'mask_active'     => [
					'type'        => 'boolean',
					'description' => __( 'Whether the masking of wp-login.php and wp-admin is switched on. False only if JPKCOM_HIDE_LOGIN_DISABLE is set. Whitelisted addresses can open wp-login.php in any case.', 'jpkcom-hide-login' ),
				],
				'self_test'       => [
					'type'        => 'string',
					'enum'        => [ 'ok', 'failed', 'unknown', 'none' ],
					'description' => __( 'Last stored result of requesting the login URL from the server itself; this ability does not run the test. "none": not tested yet; the test runs when an administrator opens a page in wp-admin, but not while mask_active is false. "ok": the login URL answers. For "failed" and "unknown" see the problem "selftest", which is not reported while mask_active is false.', 'jpkcom-hide-login' ),
				],
				'settings'        => [
					'type'       => 'object',
					'properties' => [
						'max_attempts'              => [
							'type'        => 'integer',
							'description' => __( 'Failed logins from one address until it is blocked. For an account that is being attacked from many addresses, the second failure already blocks an address; that state is not reported as a problem.', 'jpkcom-hide-login' ),
						],
						'attempt_window'            => [
							'type'        => 'integer',
							'description' => __( 'Seconds in which these failures are counted. If the default is unchanged, only 60 seconds apply to addresses that probably stand for many visitors.', 'jpkcom-hide-login' ),
						],
						'block_duration'            => [
							'type'        => 'integer',
							'description' => __( 'Seconds the first block of an address lasts.', 'jpkcom-hide-login' ),
						],
						'escalation'                => [
							'type'        => 'boolean',
							'description' => __( 'Whether repeated blocks last longer: an hour, then a day.', 'jpkcom-hide-login' ),
						],
						'limit_reset_mails'         => [
							'type'        => 'boolean',
							'description' => __( 'Whether the number of password reset mails is limited.', 'jpkcom-hide-login' ),
						],
						'xmlrpc_app_passwords_only' => [
							'type'        => 'boolean',
							'description' => __( 'Whether XML-RPC accepts only application passwords.', 'jpkcom-hide-login' ),
						],
						'notify'                    => [
							'type'        => 'boolean',
							'description' => __( 'Whether the administrator gets a mail about attacks.', 'jpkcom-hide-login' ),
						],
						'blocked_response'          => [
							'type'        => 'string',
							'enum'        => JPKCom_Hide_Login_Settings::RESPONSES,
							'description' => __( 'What visitors see at the hidden addresses: a plain 404 message, the 404 page of the theme, or a redirect to the home page.', 'jpkcom-hide-login' ),
						],
						'delete_data'               => [
							'type'        => 'boolean',
							'description' => __( 'Whether deleting the plugin also deletes its settings.', 'jpkcom-hide-login' ),
						],
					],
				],
				'whitelisted'     => [
					'type'        => 'integer',
					'description' => __( 'Number of whitelist entries, i.e. addresses and ranges that are never blocked and can open wp-login.php directly.', 'jpkcom-hide-login' ),
				],
				'blocked'         => [
					'type'        => 'integer',
					'description' => __( 'Number of addresses blocked at the moment; at most the latest 1000 are known.', 'jpkcom-hide-login' ),
				],
				'visitor_checked' => [
					'type'        => 'boolean',
					'description' => __( 'Whether this request was checked for an undeclared or misconfigured proxy (problems "proxy", "header" and "forwarded"). The result is about the address of whoever runs the ability. False under WP-CLI and cron, where there is no visitor: the absence of these problems then means nothing.', 'jpkcom-hide-login' ),
				],
				'problems'        => [
					'type'        => 'array',
					'description' => __( 'Everything the plugin has found wrong or worth knowing; empty if there is nothing.', 'jpkcom-hide-login' ),
					'items'       => [
						'type'       => 'object',
						'properties' => [
							'id'          => [ 'type' => 'string' ],
							'level'       => [
								'type'        => 'string',
								'enum'        => [ 'error', 'warning', 'info' ],
								'description' => __( 'error: the protection does not work. warning: should be fixed. info: worth knowing.', 'jpkcom-hide-login' ),
							],
							'description' => [ 'type' => 'string' ],
						],
					],
				],
			],
		];
	}
}
