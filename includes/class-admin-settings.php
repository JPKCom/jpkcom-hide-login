<?php
/**
 * Admin Settings Class
 *
 * Handles the settings page of a site, the settings page of a network, their
 * forms and all admin notices.
 *
 * @package JPKCom_Hide_Login
 * @since 1.0.0
 */

declare(strict_types=1);

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class JPKCom_Hide_Login_Admin_Settings
 *
 * On a single site one page holds everything. On Multisite the page of a site
 * holds its slug, and the network page everything that applies to all sites.
 */
class JPKCom_Hide_Login_Admin_Settings {

	/**
	 * Slug of the settings page of a site.
	 *
	 * @var string
	 */
	private const PAGE = 'jpkcom-hide-login';

	/**
	 * Slug of the settings page of a network.
	 *
	 * @var string
	 */
	private const NETWORK_PAGE = 'jpkcom-hide-login-network';

	/**
	 * Name of the nonce field.
	 *
	 * @var string
	 */
	private const NONCE = 'jpkcom_hide_login_nonce';

	/**
	 * IP Manager instance.
	 *
	 * @var JPKCom_Hide_Login_IP_Manager
	 */
	private JPKCom_Hide_Login_IP_Manager $ip_manager;

	/**
	 * Login Protection instance.
	 *
	 * @var JPKCom_Hide_Login_Login_Protection
	 */
	private JPKCom_Hide_Login_Login_Protection $login_protection;

	/**
	 * Health instance.
	 *
	 * @var JPKCom_Hide_Login_Health
	 */
	private JPKCom_Hide_Login_Health $health;

	/**
	 * Constructor.
	 *
	 * @param JPKCom_Hide_Login_IP_Manager       $ip_manager       IP Manager instance.
	 * @param JPKCom_Hide_Login_Login_Protection $login_protection Login Protection instance.
	 * @param JPKCom_Hide_Login_Health           $health           Health instance.
	 */
	public function __construct(
		JPKCom_Hide_Login_IP_Manager $ip_manager,
		JPKCom_Hide_Login_Login_Protection $login_protection,
		JPKCom_Hide_Login_Health $health
	) {
		$this->ip_manager       = $ip_manager;
		$this->login_protection = $login_protection;
		$this->health           = $health;
	}

	/**
	 * Initialize hooks for admin settings.
	 *
	 * @return void
	 */
	public function init_hooks(): void {
		add_action( 'admin_menu', [ $this, 'add_settings_page' ] );
		add_action( 'network_admin_menu', [ $this, 'add_network_page' ] );
		add_action( 'admin_init', [ $this, 'register_settings' ] );
		add_action( 'admin_init', [ $this, 'add_privacy_text' ] );
		add_action( 'admin_notices', [ $this, 'show_notices' ] );
		add_action( 'network_admin_notices', [ $this, 'show_notices' ] );

		foreach ( [ 'clear_blocks', 'unblock', 'add_whitelist', 'remove_whitelist', 'save_protection', 'save_network_slug', 'mail_url' ] as $action ) {
			add_action( 'admin_post_jpkcom_hide_login_' . $action, [ $this, 'handle_' . $action ] );
		}
	}

	/**
	 * Add settings page to WordPress admin.
	 *
	 * @return void
	 */
	public function add_settings_page(): void {
		add_options_page(
			__( 'JPKCom Hide Login Settings', 'jpkcom-hide-login' ),
			__( 'Hide Login', 'jpkcom-hide-login' ),
			'manage_options',
			self::PAGE,
			[ $this, 'render_settings_page' ]
		);
	}

	/**
	 * Add settings page to the network admin.
	 *
	 * @return void
	 */
	public function add_network_page(): void {
		add_submenu_page(
			'settings.php',
			__( 'JPKCom Hide Login (Network)', 'jpkcom-hide-login' ),
			__( 'Hide Login (Network)', 'jpkcom-hide-login' ),
			'manage_network_options',
			self::NETWORK_PAGE,
			[ $this, 'render_network_page' ]
		);
	}

	/**
	 * Register the slug of a site with the Settings API.
	 *
	 * @return void
	 */
	public function register_settings(): void {
		register_setting(
			'jpkcom_hide_login_settings',
			JPKCOM_HIDE_LOGIN_OPTION,
			[
				'type'              => 'string',
				'sanitize_callback' => [ $this, 'sanitize_slug' ],
				'show_in_rest'      => false,
			]
		);
	}

	/**
	 * Check the slug of a site before it is stored.
	 *
	 * @param mixed $value Input value.
	 *
	 * @return string The new slug, or the stored one if the input is unsuitable.
	 */
	public function sanitize_slug( mixed $value ): string {
		$stored = (string) get_option( JPKCOM_HIDE_LOGIN_OPTION, '' );
		$value  = is_string( $value ) ? trim( $value ) : '';

		// Unchanged: stays, even if it would be refused as a new slug today.
		if ( '' === $value || $value === $stored || rawurldecode( $stored ) === $value ) {
			return $stored;
		}

		$slug = JPKCom_Hide_Login_Slug::validate( $value );

		if ( is_wp_error( $slug ) ) {
			add_settings_error( JPKCOM_HIDE_LOGIN_OPTION, $slug->get_error_code(), $slug->get_error_message(), 'error' );
			return $stored;
		}

		return $slug;
	}

	/**
	 * Suggest a text for the privacy policy of the site.
	 *
	 * @since 1.3.0
	 *
	 * @return void
	 */
	public function add_privacy_text(): void {
		wp_add_privacy_policy_content(
			'JPKCom Hide Login',
			wp_kses_post(
				'<p>' . __( 'To protect this website against attacks we count failed logins. For this purpose a salted hash of your IP address is stored for a short time. After several failed logins your IP address is blocked for logins for a limited time, at most 24 hours by default, and stored in plain text during that time. The legal basis is our legitimate interest in the security of the website.', 'jpkcom-hide-login' ) . '</p>'
			)
		);
	}

	/**
	 * Render the settings page of a site.
	 *
	 * @return void
	 */
	public function render_settings_page(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		echo '<div class="wrap">';
		printf( '<h1>%s</h1>', esc_html( get_admin_page_title() ) );

		$this->render_problems();
		$this->render_slug_form();

		if ( ! is_multisite() ) {
			$this->render_protection();
		} elseif ( current_user_can( JPKCom_Hide_Login_Settings::capability() ) ) {
			printf(
				'<p><a href="%s">%s</a></p>',
				esc_url( network_admin_url( 'settings.php?page=' . self::NETWORK_PAGE ) ),
				esc_html__( 'Brute force protection, blocked addresses and the whitelist apply to the whole network and are managed there.', 'jpkcom-hide-login' )
			);
		} else {
			printf( '<p>%s</p>', esc_html__( 'Brute force protection is managed by the network administrator.', 'jpkcom-hide-login' ) );
		}

		echo '</div>';
	}

	/**
	 * Render the settings page of a network.
	 *
	 * @return void
	 */
	public function render_network_page(): void {
		if ( ! current_user_can( 'manage_network_options' ) ) {
			return;
		}

		$id       = JPKCOM_HIDE_LOGIN_NETWORK_OPTION;
		$constant = 'constant' === JPKCom_Hide_Login_Slug::resolve()[1];
		?>
		<div class="wrap">
			<h1><?php esc_html_e( 'JPKCom Hide Login — Network Settings', 'jpkcom-hide-login' ); ?></h1>
			<?php $this->render_problems(); ?>

			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<?php $this->form_fields( 'save_network_slug' ); ?>
				<table class="form-table" role="presentation">
					<tr>
						<th scope="row"><label for="<?php echo esc_attr( $id ); ?>"><?php esc_html_e( 'Network-wide login slug', 'jpkcom-hide-login' ); ?></label></th>
						<td>
							<input name="<?php echo esc_attr( $id ); ?>" type="text" id="<?php echo esc_attr( $id ); ?>" value="<?php echo esc_attr( rawurldecode( (string) get_site_option( $id, '' ) ) ); ?>" class="regular-text" aria-describedby="<?php echo esc_attr( $id ); ?>-help" <?php disabled( $constant ); ?> />
							<p class="description" id="<?php echo esc_attr( $id ); ?>-help">
								<?php
								echo $constant
									? esc_html__( 'The slug is set by JPKCOM_HIDE_LOGIN_SLUG in wp-config.php.', 'jpkcom-hide-login' )
									: esc_html__( 'Set a network-wide login slug. Leave empty to let each site use its own slug.', 'jpkcom-hide-login' );
								?>
							</p>
							<?php $this->render_login_url(); ?>
						</td>
					</tr>
				</table>
				<?php
				if ( ! $constant ) {
					submit_button( __( 'Save Network Settings', 'jpkcom-hide-login' ), 'primary', 'save-network-slug' );
				}
				?>
			</form>
			<?php
			$this->render_mail_button();
			$this->render_protection();
			$this->render_legacy_whitelists();
			?>
		</div>
		<?php
	}

	/**
	 * Show what the owner should know about the configuration.
	 *
	 * @return void
	 */
	private function render_problems(): void {
		foreach ( $this->health->get_problems() as $problem ) {
			$this->print_notice( $problem['level'], $problem['text'], true );
		}

		if ( 'proxy' !== ( $this->health->client_problem()['id'] ?? '' ) ) {
			return;
		}

		$remote = $this->ip_manager->get_remote_address();

		// One of many servers; naming only this one would help for a few minutes.
		if ( [] !== $this->ip_manager->get_stated_addresses( 'CF-Connecting-IP' ) && ! $this->ip_manager->looks_like_proxy_address( $remote ) ) {
			printf(
				'<p>%s</p>',
				sprintf(
					/* translators: 1: Constant name, 2: Link to the list of addresses */
					esc_html__( 'This looks like Cloudflare. Please enter all address ranges of %2$s in wp-config.php as the constant %1$s.', 'jpkcom-hide-login' ),
					'<code>JPKCOM_HIDE_LOGIN_TRUSTED_PROXIES</code>',
					'<a href="https://www.cloudflare.com/ips/">cloudflare.com/ips</a>'
				)
			);
			return;
		}

		printf(
			'<p>%1$s</p><p><code>define( \'JPKCOM_HIDE_LOGIN_TRUSTED_PROXIES\', \'%2$s\' );</code></p><p class="description">%3$s</p>',
			esc_html__( 'Declare the proxy in wp-config.php so its forwarded headers may be believed:', 'jpkcom-hide-login' ),
			esc_html( '' !== $remote ? $remote : 'unix:' ),
			esc_html__( 'Single addresses or CIDR ranges, comma separated, IPv4 and IPv6. Only list proxies you control — anything named here is allowed to state the visitor address. The jpkcom_hide_login_trusted_proxies filter does the same thing in PHP.', 'jpkcom-hide-login' )
		);
	}

	/**
	 * Show the login URL that is in effect.
	 *
	 * @return void
	 */
	private function render_login_url(): void {
		printf(
			'<p class="description">%s</p>',
			sprintf(
				/* translators: %s: Full custom login URL */
				esc_html__( 'Your current login URL: %s', 'jpkcom-hide-login' ),
				'<code>' . esc_html( JPKCom_Hide_Login_Slug::login_url() ) . '</code>'
			)
		);
	}

	/**
	 * Render the form for the slug of a site.
	 *
	 * @return void
	 */
	private function render_slug_form(): void {
		$id                = JPKCOM_HIDE_LOGIN_OPTION;
		[ $slug, $source ] = JPKCom_Hide_Login_Slug::resolve();
		$locked            = in_array( $source, [ 'constant', 'network' ], true );
		?>
		<form method="post" action="options.php">
			<?php
			$this->hidden( 'option_page', 'jpkcom_hide_login_settings' );
			$this->hidden( 'action', 'update' );
			$this->hidden( '_wpnonce', wp_create_nonce( 'jpkcom_hide_login_settings-options' ) );
			wp_referer_field();
			?>
			<table class="form-table" role="presentation">
				<tr>
					<th scope="row"><label for="<?php echo esc_attr( $id ); ?>"><?php esc_html_e( 'Custom Login URL Slug', 'jpkcom-hide-login' ); ?></label></th>
					<td>
						<input name="<?php echo esc_attr( $id ); ?>" type="text" id="<?php echo esc_attr( $id ); ?>" value="<?php echo esc_attr( rawurldecode( $slug ) ); ?>" class="regular-text" aria-describedby="<?php echo esc_attr( $id ); ?>-help" required <?php disabled( $locked ); ?> />
						<p class="description" id="<?php echo esc_attr( $id ); ?>-help">
							<?php
							if ( 'constant' === $source ) {
								esc_html_e( 'The slug is set by JPKCOM_HIDE_LOGIN_SLUG in wp-config.php.', 'jpkcom-hide-login' );
							} elseif ( 'network' === $source ) {
								esc_html_e( 'The slug is set for the whole network. The slug of this site applies again when the network-wide one is removed.', 'jpkcom-hide-login' );
							} else {
								printf(
									/* translators: %s: Random slug */
									esc_html__( 'Letters, digits, hyphens and underscores. Hard to guess is best, for example: %s', 'jpkcom-hide-login' ),
									'<code>' . esc_html( strtolower( wp_generate_password( 12, false ) ) ) . '</code>'
								);
							}
							?>
						</p>
						<?php $this->render_login_url(); ?>
					</td>
				</tr>
			</table>
			<?php
			if ( ! $locked ) {
				submit_button( __( 'Save Changes', 'jpkcom-hide-login' ), 'primary', 'save-slug' );
			}
			?>
		</form>
		<?php
		$this->render_mail_button();
	}

	/**
	 * Render the button that mails the login URL.
	 *
	 * @return void
	 */
	private function render_mail_button(): void {
		?>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
			<?php $this->form_fields( 'mail_url' ); ?>
			<p>
				<button type="submit" class="button"><?php esc_html_e( 'E-mail the login URL to me', 'jpkcom-hide-login' ); ?></button>
			</p>
		</form>
		<?php
	}

	/**
	 * Render settings, status, blocked addresses and whitelist.
	 *
	 * @return void
	 */
	private function render_protection(): void {
		$s = static fn( string $key ): int|string => JPKCom_Hide_Login_Settings::get( $key );

		$numbers = [
			'max_attempts'   => [ __( 'Maximum Login Attempts', 'jpkcom-hide-login' ), __( 'Number of failed login attempts before an IP is blocked (1-100). Default: 5', 'jpkcom-hide-login' ) ],
			'attempt_window' => [ __( 'Attempt Window (seconds)', 'jpkcom-hide-login' ), __( 'Time window for counting failed attempts in seconds (1-86400). Default: 900 (15 minutes)', 'jpkcom-hide-login' ) ],
			'block_duration' => [ __( 'Block Duration (seconds)', 'jpkcom-hide-login' ), __( 'How long to block an IP after max attempts in seconds (1-86400). Default: 600 (10 minutes)', 'jpkcom-hide-login' ) ],
		];
		$switches = [
			'escalation'                => [ __( 'Repeat offenders', 'jpkcom-hide-login' ), __( 'Block longer each time: the second block within a day lasts at least an hour, every further one a day', 'jpkcom-hide-login' ) ],
			'limit_reset_mails'         => [ __( 'Password reset', 'jpkcom-hide-login' ), __( 'Allow at most 5 password reset mails within 15 minutes per address', 'jpkcom-hide-login' ) ],
			'xmlrpc_app_passwords_only' => [ __( 'XML-RPC', 'jpkcom-hide-login' ), __( 'Accept only application passwords, not the password of the account. XML-RPC does not need the login URL, so hiding it does not help there', 'jpkcom-hide-login' ) ],
			'notify'                    => [ __( 'Notification', 'jpkcom-hide-login' ), __( 'E-mail the administrator when an address is blocked repeatedly or an account is attacked from many addresses, at most once an hour', 'jpkcom-hide-login' ) ],
			'delete_data'               => [ __( 'Uninstall', 'jpkcom-hide-login' ), __( 'Delete all settings, including slug and whitelist, when the plugin is deleted', 'jpkcom-hide-login' ) ],
		];
		$responses = [
			'message' => __( 'Short "Page not found" message (fastest)', 'jpkcom-hide-login' ),
			'theme'   => __( '404 page of the theme, as for any unknown address', 'jpkcom-hide-login' ),
			'home'    => __( 'Redirect to the home page', 'jpkcom-hide-login' ),
		];
		?>
		<hr>
		<h2><?php esc_html_e( 'Brute Force Protection Settings', 'jpkcom-hide-login' ); ?></h2>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
			<?php $this->form_fields( 'save_protection' ); ?>
			<table class="form-table" role="presentation">
				<?php foreach ( $numbers as $key => [ $label, $help ] ) : ?>
					<tr>
						<th scope="row"><label for="jhl-<?php echo esc_attr( $key ); ?>"><?php echo esc_html( $label ); ?></label></th>
						<td>
							<input name="<?php echo esc_attr( $key ); ?>" type="number" id="jhl-<?php echo esc_attr( $key ); ?>" value="<?php echo esc_attr( (string) $s( $key ) ); ?>" class="small-text" min="<?php echo esc_attr( (string) JPKCom_Hide_Login_Settings::RANGES[ $key ][0] ); ?>" max="<?php echo esc_attr( (string) JPKCom_Hide_Login_Settings::RANGES[ $key ][1] ); ?>" aria-describedby="jhl-<?php echo esc_attr( $key ); ?>-help" required />
							<p class="description" id="jhl-<?php echo esc_attr( $key ); ?>-help"><?php echo esc_html( $help ); ?></p>
						</td>
					</tr>
				<?php endforeach; ?>
				<tr>
					<th scope="row"><label for="jhl-blocked_response"><?php esc_html_e( 'Answer for blocked requests', 'jpkcom-hide-login' ); ?></label></th>
					<td>
						<select name="blocked_response" id="jhl-blocked_response" aria-describedby="jhl-blocked_response-help">
							<?php foreach ( $responses as $value => $label ) : ?>
								<option value="<?php echo esc_attr( $value ); ?>" <?php selected( $s( 'blocked_response' ), $value ); ?>><?php echo esc_html( $label ); ?></option>
							<?php endforeach; ?>
						</select>
						<p class="description" id="jhl-blocked_response-help"><?php esc_html_e( 'What visitors get at wp-login.php and wp-admin.', 'jpkcom-hide-login' ); ?></p>
					</td>
				</tr>
				<?php foreach ( $switches as $key => [ $label, $help ] ) : ?>
					<tr>
						<th scope="row"><?php echo esc_html( $label ); ?></th>
						<td>
							<label for="jhl-<?php echo esc_attr( $key ); ?>">
								<input name="<?php echo esc_attr( $key ); ?>" type="checkbox" id="jhl-<?php echo esc_attr( $key ); ?>" value="1" <?php checked( 1, $s( $key ) ); ?> />
								<?php echo esc_html( $help ); ?>
							</label>
						</td>
					</tr>
				<?php endforeach; ?>
			</table>
			<?php submit_button( __( 'Save Protection Settings', 'jpkcom-hide-login' ), 'primary', 'save-protection' ); ?>
		</form>

		<hr>
		<h2><?php esc_html_e( 'Brute Force Protection Status', 'jpkcom-hide-login' ); ?></h2>
		<?php
		$this->render_status();
		$this->render_blocked();
		$this->render_whitelist();
	}

	/**
	 * Show whether the protection works, not merely how it is configured.
	 *
	 * @return void
	 */
	private function render_status(): void {
		$client = $this->health->client_problem();
		$open   = [] !== array_filter( $this->ip_manager->get_whitelist(), [ $this->ip_manager, 'covers_everything' ] );
		$off    = $open || ( null !== $client && $client['off'] );

		if ( $off || null !== $client ) {
			printf(
				'<p><span class="dashicons dashicons-warning" style="color:#d63638" aria-hidden="true"></span> <strong>%s</strong></p>',
				$off
					? esc_html__( 'Not effective: failed logins are not blocked, see the message at the top of this page.', 'jpkcom-hide-login' )
					: esc_html__( 'Active, but all visitors share one address, see the message at the top of this page.', 'jpkcom-hide-login' )
			);
			return;
		}

		printf(
			'<p><span class="dashicons dashicons-yes-alt" style="color:#008a20" aria-hidden="true"></span> %s</p>',
			esc_html(
				sprintf(
					/* translators: 1: Maximum login attempts, 2: Block duration in minutes */
					__( 'Active - IPs are blocked for %2$d minutes after %1$d failed login attempts', 'jpkcom-hide-login' ),
					$this->login_protection->get_max_attempts(),
					(int) ceil( $this->login_protection->get_block_duration() / MINUTE_IN_SECONDS )
				)
			)
		);
	}

	/**
	 * Render the list of blocked addresses.
	 *
	 * @return void
	 */
	private function render_blocked(): void {
		$blocked = $this->ip_manager->get_blocked_ips();
		$format  = get_option( 'date_format' ) . ' ' . get_option( 'time_format' );

		printf( '<h3>%s</h3>', esc_html__( 'Currently Blocked IPs', 'jpkcom-hide-login' ) );

		if ( [] === $blocked ) {
			printf( '<p>%s</p>', esc_html__( 'No IPs are currently blocked.', 'jpkcom-hide-login' ) );
			$this->render_clear_button();
			return;
		}
		?>
		<table class="wp-list-table widefat fixed striped">
			<caption class="screen-reader-text"><?php esc_html_e( 'Currently Blocked IPs', 'jpkcom-hide-login' ); ?></caption>
			<thead>
				<tr>
					<th scope="col"><?php esc_html_e( 'IP Address', 'jpkcom-hide-login' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Blocked At', 'jpkcom-hide-login' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Expires At', 'jpkcom-hide-login' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Time Remaining', 'jpkcom-hide-login' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Actions', 'jpkcom-hide-login' ); ?></th>
				</tr>
			</thead>
			<tbody>
				<?php foreach ( $blocked as $data ) : ?>
					<tr>
						<td><code><?php echo esc_html( (string) $data['ip'] ); ?></code></td>
						<td><?php echo esc_html( (string) wp_date( $format, (int) $data['blocked_at'] ) ); ?></td>
						<td><?php echo esc_html( (string) wp_date( $format, (int) $data['expiry'] ) ); ?></td>
						<td><?php echo esc_html( human_time_diff( time(), (int) $data['expiry'] ) ); ?></td>
						<td><?php $this->render_row_button( 'unblock', (string) $data['ip'], __( 'Unblock', 'jpkcom-hide-login' ) ); ?></td>
					</tr>
				<?php endforeach; ?>
			</tbody>
		</table>
		<?php
		$this->render_clear_button();
	}

	/**
	 * Render the button that lifts everything, whether an address is listed or not.
	 *
	 * Logins sent by other websites and application passwords are refused without
	 * an entry in the list, so an empty list does not mean that there is nothing.
	 *
	 * @since 1.5.1
	 *
	 * @return void
	 */
	private function render_clear_button(): void {
		?>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
			<?php $this->form_fields( 'clear_blocks' ); ?>
			<p><button type="submit" class="button"><?php esc_html_e( 'Clear All Blocked IPs', 'jpkcom-hide-login' ); ?></button></p>
			<p class="description"><?php esc_html_e( 'This also lifts refusals that are not listed: of logins sent by other websites, and of application passwords.', 'jpkcom-hide-login' ); ?></p>
		</form>
		<?php
	}

	/**
	 * Render the whitelist and its forms.
	 *
	 * @return void
	 */
	private function render_whitelist(): void {
		$ip          = $this->ip_manager->get_current_ip();
		$whitelisted = $this->ip_manager->is_ip_whitelisted( $ip );
		$proxies     = $this->ip_manager->get_trusted_proxies();
		$whitelist   = $this->ip_manager->get_whitelist();
		$notes       = $this->ip_manager->get_whitelist_notes();
		?>
		<hr>
		<h2><?php esc_html_e( 'IP Whitelist', 'jpkcom-hide-login' ); ?></h2>
		<p><?php esc_html_e( 'Whitelisted IP addresses will never be blocked by brute force protection and can open wp-login.php directly. Supports CIDR notation (e.g., 192.168.1.0/24).', 'jpkcom-hide-login' ); ?></p>
		<p>
			<?php esc_html_e( 'Your Current IP', 'jpkcom-hide-login' ); ?>: <code><?php echo esc_html( $ip ); ?></code>
			<?php
			if ( $whitelisted ) {
				printf( '(%s)', esc_html__( 'Whitelisted', 'jpkcom-hide-login' ) );
			}
			?>
		</p>
		<?php
		if ( ! $whitelisted && null === $this->health->client_problem() ) {
			?>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<?php
				$this->form_fields( 'add_whitelist' );
				$this->hidden( 'whitelist_ip', $ip );
				?>
				<p><button type="submit" class="button"><?php esc_html_e( 'Add my current IP', 'jpkcom-hide-login' ); ?></button></p>
			</form>
			<?php
		}

		if ( [] !== $proxies ) {
			printf(
				'<p class="description">%s</p>',
				sprintf(
					/* translators: 1: Comma separated list of trusted proxy addresses or ranges, 2: Header name */
					esc_html__( 'Trusted proxies: %1$s, header: %2$s', 'jpkcom-hide-login' ),
					'<code>' . esc_html( implode( ', ', $proxies ) ) . '</code>',
					'<code>' . esc_html( $this->ip_manager->get_client_ip_header() ) . '</code>'
				)
			);
		}
		?>
		<h3><?php esc_html_e( 'Add IP to Whitelist', 'jpkcom-hide-login' ); ?></h3>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
			<?php $this->form_fields( 'add_whitelist' ); ?>
			<table class="form-table" role="presentation">
				<tr>
					<th scope="row"><label for="whitelist_ip"><?php esc_html_e( 'IP Address or CIDR Range', 'jpkcom-hide-login' ); ?></label></th>
					<td>
						<input name="whitelist_ip" type="text" id="whitelist_ip" class="regular-text" aria-describedby="whitelist_ip-help" required />
						<p class="description" id="whitelist_ip-help"><?php esc_html_e( 'A single IP address or a CIDR range, for example 192.168.1.1 or 192.168.1.0/24.', 'jpkcom-hide-login' ); ?></p>
					</td>
				</tr>
				<tr>
					<th scope="row"><label for="whitelist_note"><?php esc_html_e( 'Note (optional)', 'jpkcom-hide-login' ); ?></label></th>
					<td><input name="whitelist_note" type="text" id="whitelist_note" class="regular-text" maxlength="100" /></td>
				</tr>
			</table>
			<?php submit_button( __( 'Add to Whitelist', 'jpkcom-hide-login' ), 'secondary', 'add-whitelist' ); ?>
		</form>

		<h3><?php esc_html_e( 'Current Whitelist', 'jpkcom-hide-login' ); ?></h3>
		<?php
		if ( [] === $whitelist ) {
			printf( '<p>%s</p>', esc_html__( 'No IPs are currently whitelisted.', 'jpkcom-hide-login' ) );
			return;
		}
		?>
		<table class="wp-list-table widefat fixed striped">
			<caption class="screen-reader-text"><?php esc_html_e( 'Current Whitelist', 'jpkcom-hide-login' ); ?></caption>
			<thead>
				<tr>
					<th scope="col"><?php esc_html_e( 'IP Address / Range', 'jpkcom-hide-login' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Note', 'jpkcom-hide-login' ); ?></th>
					<th scope="col"><?php esc_html_e( 'Actions', 'jpkcom-hide-login' ); ?></th>
				</tr>
			</thead>
			<tbody>
				<?php foreach ( $whitelist as $entry ) : ?>
					<tr>
						<td><code><?php echo esc_html( $entry ); ?></code></td>
						<td><?php echo esc_html( (string) ( $notes[ $entry ] ?? '' ) ); ?></td>
						<td><?php $this->render_row_button( 'remove_whitelist', $entry, __( 'Remove', 'jpkcom-hide-login' ) ); ?></td>
					</tr>
				<?php endforeach; ?>
			</tbody>
		</table>
		<?php
	}

	/**
	 * Show whitelist entries of sites that version 1.3.0 did not take over.
	 *
	 * @return void
	 */
	private function render_legacy_whitelists(): void {
		$entries = JPKCom_Hide_Login_Settings::legacy_whitelists();

		if ( [] === $entries ) {
			return;
		}

		printf(
			'<h3>%s</h3><p>%s</p><ul>',
			esc_html__( 'Former whitelists of individual sites', 'jpkcom-hide-login' ),
			esc_html__( 'These entries no longer apply, because the whitelist is now network-wide. Add those you still need.', 'jpkcom-hide-login' )
		);

		foreach ( $entries as $entry => $sites ) {
			printf( '<li><code>%s</code> (%s)</li>', esc_html( (string) $entry ), esc_html( implode( ', ', $sites ) ) );
		}

		echo '</ul>';
	}

	/**
	 * Render a form with one button for a table row.
	 *
	 * @param string $action Action without prefix.
	 * @param string $ip     Address of the row.
	 * @param string $label  Visible label.
	 *
	 * @return void
	 */
	private function render_row_button( string $action, string $ip, string $label ): void {
		printf( '<form method="post" action="%s">', esc_url( admin_url( 'admin-post.php' ) ) );
		$this->form_fields( $action );
		$this->hidden( 'whitelist_ip', $ip );
		printf( '<button type="submit" class="button button-small">%s<span class="screen-reader-text"> %s</span></button></form>', esc_html( $label ), esc_html( $ip ) );
	}

	/**
	 * Print action and nonce of a form.
	 *
	 * Not with wp_nonce_field(): it uses the field name as id, and several forms
	 * on one page would share it.
	 *
	 * @param string $action Action without prefix.
	 *
	 * @return void
	 */
	private function form_fields( string $action ): void {
		$this->hidden( 'action', 'jpkcom_hide_login_' . $action );
		$this->hidden( self::NONCE, wp_create_nonce( 'jpkcom_hide_login_' . $action ) );
		wp_referer_field();
	}

	/**
	 * Print a hidden field.
	 *
	 * @param string $name  Field name.
	 * @param string $value Value.
	 *
	 * @return void
	 */
	private function hidden( string $name, string $value ): void {
		printf( '<input type="hidden" name="%s" value="%s">', esc_attr( $name ), esc_attr( $value ) );
	}

	/**
	 * Check capability and nonce of a form.
	 *
	 * @param string $action     Action without prefix.
	 * @param string $capability Required capability, default that of the protection.
	 *
	 * @return void
	 */
	private function authorize( string $action, string $capability = '' ): void {
		if ( ! current_user_can( '' !== $capability ? $capability : JPKCom_Hide_Login_Settings::capability() ) ) {
			wp_die( esc_html__( 'Unauthorized access.', 'jpkcom-hide-login' ), '', [ 'response' => 403 ] );
		}

		check_admin_referer( 'jpkcom_hide_login_' . $action, self::NONCE );
	}

	/**
	 * Read a text field of a form that authorize() has checked.
	 *
	 * @param string $name Field name.
	 *
	 * @return string
	 */
	private function posted( string $name ): string {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- See authorize().
		return isset( $_POST[ $name ] ) && is_string( $_POST[ $name ] ) ? trim( sanitize_text_field( wp_unslash( $_POST[ $name ] ) ) ) : '';
	}

	/**
	 * Go back to the settings page and show a message there.
	 *
	 * @param string $type 'success', 'warning' or 'error'.
	 * @param string $text Message.
	 *
	 * @return never
	 */
	private function back( string $type, string $text ): never {
		JPKCom_Hide_Login_Settings::set_temp( 'message_' . get_current_user_id(), [ $type, $text ], MINUTE_IN_SECONDS );

		$page = is_multisite() && current_user_can( 'manage_network_options' )
			? network_admin_url( 'settings.php?page=' . self::NETWORK_PAGE )
			: admin_url( 'options-general.php?page=' . self::PAGE );

		$referer = wp_get_referer();

		wp_safe_redirect( false !== $referer ? $referer : $page );
		exit;
	}

	/**
	 * Handle clear all blocks request.
	 *
	 * @return void
	 */
	public function handle_clear_blocks(): void {
		$this->authorize( 'clear_blocks' );
		$this->ip_manager->clear_all_blocks();
		$this->back( 'success', __( 'All blocked IPs have been cleared successfully.', 'jpkcom-hide-login' ) );
	}

	/**
	 * Handle request to unblock one address.
	 *
	 * @since 1.3.0
	 *
	 * @return void
	 */
	public function handle_unblock(): void {
		$this->authorize( 'unblock' );
		$this->login_protection->unblock( $this->posted( 'whitelist_ip' ) );
		$this->back( 'success', __( 'The IP address is no longer blocked.', 'jpkcom-hide-login' ) );
	}

	/**
	 * Handle add to whitelist request.
	 *
	 * @return void
	 */
	public function handle_add_whitelist(): void {
		$this->authorize( 'add_whitelist' );

		$ip = $this->posted( 'whitelist_ip' );

		if ( '' === $ip ) {
			$this->back( 'error', __( 'Please enter an IP address.', 'jpkcom-hide-login' ) );
		}

		if ( $this->ip_manager->covers_everything( $ip ) ) {
			$this->back( 'error', __( 'This range covers every address and would switch the protection off.', 'jpkcom-hide-login' ) );
		}

		if ( ! $this->ip_manager->add_to_whitelist( $ip, $this->posted( 'whitelist_note' ) ) ) {
			$this->back( 'error', __( 'Invalid IP address or CIDR range.', 'jpkcom-hide-login' ) );
		}

		$this->back( 'success', __( 'IP address added to whitelist successfully.', 'jpkcom-hide-login' ) );
	}

	/**
	 * Handle remove from whitelist request.
	 *
	 * @return void
	 */
	public function handle_remove_whitelist(): void {
		$this->authorize( 'remove_whitelist' );
		$this->ip_manager->remove_from_whitelist( $this->posted( 'whitelist_ip' ) );
		$this->back( 'success', __( 'IP address removed from whitelist successfully.', 'jpkcom-hide-login' ) );
	}

	/**
	 * Handle the form with the protection settings.
	 *
	 * @since 1.3.0
	 *
	 * @return void
	 */
	public function handle_save_protection(): void {
		$this->authorize( 'save_protection' );

		$valid = true;

		foreach ( JPKCom_Hide_Login_Settings::DEFAULTS as $key => $default ) {
			$value = $this->posted( $key );

			if ( isset( JPKCom_Hide_Login_Settings::RANGES[ $key ] ) ) {
				$value = ctype_digit( $value ) ? (int) $value : -1;
			} elseif ( is_int( $default ) ) {
				$value = '1' === $value ? 1 : 0;
			}

			if ( ! JPKCom_Hide_Login_Settings::is_valid( $key, $value ) ) {
				$valid = false;
				continue;
			}

			// Addresses that stand for many visitors get a shorter window until the
			// owner chooses one. Saving another setting is no such choice.
			if ( 'attempt_window' === $key && $value === $default && null === JPKCom_Hide_Login_Settings::read( $key, null ) ) {
				continue;
			}

			JPKCom_Hide_Login_Settings::write( $key, $value );
		}

		if ( ! $valid ) {
			$this->back( 'error', __( 'A value is outside the allowed range and was not saved.', 'jpkcom-hide-login' ) );
		}

		$this->back( 'success', __( 'Settings saved.', 'jpkcom-hide-login' ) );
	}

	/**
	 * Handle the form with the slug of the network.
	 *
	 * @since 1.3.0
	 *
	 * @return void
	 */
	public function handle_save_network_slug(): void {
		$this->authorize( 'save_network_slug', 'manage_network_options' );

		$input  = $this->posted( JPKCOM_HIDE_LOGIN_NETWORK_OPTION );
		$stored = (string) get_site_option( JPKCOM_HIDE_LOGIN_NETWORK_OPTION, '' );

		if ( '' === $input ) {
			delete_site_option( JPKCOM_HIDE_LOGIN_NETWORK_OPTION );
			$this->back( 'success', __( 'Network slug removed. Sites will use their own settings.', 'jpkcom-hide-login' ) );
		}

		if ( rawurldecode( $stored ) !== $input ) {
			$slug = JPKCom_Hide_Login_Slug::validate( $input, true );

			if ( is_wp_error( $slug ) ) {
				$this->back( 'error', $slug->get_error_message() );
			}

			update_site_option( JPKCOM_HIDE_LOGIN_NETWORK_OPTION, $slug );
		}

		$this->back( 'success', __( 'Network slug updated.', 'jpkcom-hide-login' ) );
	}

	/**
	 * Mail the login URL to the current user.
	 *
	 * On request only: every mail is a place where the URL can leak.
	 *
	 * @since 1.3.0
	 *
	 * @return void
	 */
	public function handle_mail_url(): void {
		$this->authorize( 'mail_url', 'manage_options' );

		$sent = wp_mail(
			wp_get_current_user()->user_email,
			sprintf(
				/* translators: %s: Site name */
				__( '[%s] Your login URL', 'jpkcom-hide-login' ),
				wp_specialchars_decode( (string) get_option( 'blogname' ), ENT_QUOTES )
			),
			__( 'You can log in here:', 'jpkcom-hide-login' ) . "\n\n" . JPKCom_Hide_Login_Slug::login_url() . "\n"
		);

		if ( $sent ) {
			$this->back( 'success', __( 'The login URL has been sent to your e-mail address.', 'jpkcom-hide-login' ) );
		}

		$this->back( 'error', __( 'The e-mail could not be sent.', 'jpkcom-hide-login' ) );
	}

	/**
	 * Show the admin notices of the plugin.
	 *
	 * @return void
	 */
	public function show_notices(): void {
		global $pagenow;

		if ( ! current_user_can( is_network_admin() ? 'manage_network_options' : 'manage_options' ) ) {
			return;
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read only to decide where a notice is shown.
		$page     = isset( $_GET['page'] ) && is_string( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : '';
		$own_page = in_array( $page, [ self::PAGE, self::NETWORK_PAGE ], true );

		$this->show_activation_notice();

		if ( $own_page ) {
			$message = JPKCom_Hide_Login_Settings::get_temp( 'message_' . get_current_user_id() );

			if ( is_array( $message ) ) {
				JPKCom_Hide_Login_Settings::delete_temp( 'message_' . get_current_user_id() );
				$this->print_notice( (string) $message[0], (string) $message[1] );
			}

			return;
		}

		if ( 'index.php' !== $pagenow ) {
			return;
		}

		// On the dashboard only what needs action; the settings page has it all.
		foreach ( $this->health->get_problems() as $problem ) {
			if ( 'info' !== $problem['level'] ) {
				$this->print_notice( $problem['level'], 'JPKCom Hide Login: ' . $problem['text'] );
			}
		}

		$count = current_user_can( JPKCom_Hide_Login_Settings::capability() ) ? count( $this->ip_manager->get_blocked_ips() ) : 0;

		if ( $count > 0 ) {
			$this->print_notice(
				'info',
				'JPKCom Hide Login: ' . sprintf(
					/* translators: %d: Number of blocked IPs */
					_n( '%d IP is currently blocked due to multiple failed login attempts.', '%d IPs are currently blocked due to multiple failed login attempts.', $count, 'jpkcom-hide-login' ),
					$count
				)
			);
		}
	}

	/**
	 * Show the new login URL once after activation.
	 *
	 * Once per site and once in the network admin: a plugin is activated there for
	 * the whole network, where the notice of a site is not shown.
	 *
	 * @return void
	 */
	private function show_activation_notice(): void {
		$network = is_network_admin();
		$shown   = $network ? get_site_option( 'jpkcom_hide_login_network_notice_shown' ) : get_option( 'jpkcom_hide_login_notice_shown' );

		if ( $shown || JPKCom_Hide_Login_Health::is_mask_disabled() ) {
			return;
		}

		$url = JPKCom_Hide_Login_Slug::login_url();

		printf(
			'<div class="notice notice-success is-dismissible"><p><strong>%1$s</strong> <a href="%2$s">%3$s</a>%4$s</p></div>',
			esc_html__( 'JPKCom Hide Login activated! Your new login URL:', 'jpkcom-hide-login' ),
			esc_url( $url ),
			esc_html( $url ),
			'network' === JPKCom_Hide_Login_Slug::resolve()[1] ? ' ' . esc_html__( '(network-wide setting active)', 'jpkcom-hide-login' ) : ''
		);

		$network ? update_site_option( 'jpkcom_hide_login_network_notice_shown', 1 ) : update_option( 'jpkcom_hide_login_notice_shown', true );
	}

	/**
	 * Print a notice.
	 *
	 * @param string $type   'success', 'info', 'warning' or 'error'.
	 * @param string $text   Message, not escaped.
	 * @param bool   $inline Whether to leave it where it is printed.
	 *
	 * @return void
	 */
	private function print_notice( string $type, string $text, bool $inline = false ): void {
		printf( '<div class="notice notice-%s%s"><p>%s</p></div>', esc_attr( $type ), $inline ? ' inline' : ' is-dismissible', esc_html( $text ) );
	}
}
