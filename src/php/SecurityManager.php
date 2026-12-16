<?php

declare( strict_types=1 );

namespace EnterpriseAuth\Plugin;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Security Hardening Manager.
 *
 * Locks down legacy WordPress attack surface on every request.
 */
final class SecurityManager {

	private SsoAccountPolicy $sso_account_policy;

	public function __construct( ?SsoAccountPolicy $sso_account_policy = null ) {
		$this->sso_account_policy = $sso_account_policy ?? new SsoAccountPolicy();
	}

	public function init(): void {
		$this->disable_xmlrpc();
		$this->lockdown_rest_api();
		$this->restrict_application_passwords();
		$this->block_suspended_users();
		$this->enforce_suspended_active_sessions();
		$this->block_sso_password_login();
		$this->block_sso_password_reset();
		$this->block_sso_email_change();
	}

	// ── XML-RPC ─────────────────────────────────────────────────────────────

	/**
	 * Completely disable XML-RPC to prevent brute-force amplification
	 * and pingback DDoS attacks.
	 */
	private function disable_xmlrpc(): void {
		// Disable the XML-RPC server.
		add_filter( 'xmlrpc_enabled', '__return_false' );

		// Remove the XML-RPC methods to be extra safe.
		add_filter( 'xmlrpc_methods', static fn( array $_methods ): array => array() );

		// Remove X-Pingback header.
		add_filter(
			'wp_headers',
			static function ( array $headers ): array {
				unset( $headers['X-Pingback'] );
				return $headers;
			}
		);

		// Remove the RSD link that advertises XML-RPC.
		remove_action( 'wp_head', 'rsd_link' );
	}

	// ── REST API User-Enumeration Lockdown ──────────────────────────────────

	/**
	 * Block unauthenticated access to /wp/v2/users to prevent user enumeration.
	 * Only allow users with the `list_users` capability.
	 */
	private function lockdown_rest_api(): void {
		// Restrict the /wp/v2/users endpoint to users with `list_users`.
		add_filter(
			'rest_pre_dispatch',
			static function ( mixed $result, \WP_REST_Server $server, \WP_REST_Request $request ) {
				$route = $request->get_route();

				// Match /wp/v2/users and /wp/v2/users/<id>.
				if ( preg_match( '#^/wp/v2/users(?:/|$)#', $route ) ) {
					if ( ! current_user_can( 'list_users' ) ) {
						return new \WP_Error(
							'rest_forbidden',
							__( 'Access to the users endpoint is restricted.', 'enterprise-auth' ),
							array( 'status' => 403 )
						);
					}
				}

				return $result;
			},
			10,
			3
		);
	}

	// ── Application Passwords ───────────────────────────────────────────────

	/**
	 * Restrict Application Passwords to administrators only.
	 * Non-admins are denied the feature by default.
	 */
	private function restrict_application_passwords(): void {
		add_filter(
			'wp_is_application_passwords_available_for_user',
			static function ( bool $available, \WP_User $user ): bool {
				$settings              = SettingsController::read();
				$app_passwords_enabled = $settings['app_passwords'];

				if ( ! $app_passwords_enabled ) {
					// When globally disabled, only super-admins / administrators keep access.
					return user_can( $user, 'manage_options' );
				}

				return $available;
			},
			10,
			2
		);
	}

	// ── SCIM Suspension Login Block ─────────────────────────────────────────

	/**
	 * Block login for users suspended via SCIM deprovisioning.
	 *
	 * Hooks into the `authenticate` filter at a late priority so it runs
	 * after WordPress has resolved the user. If `is_scim_suspended` meta
	 * is strictly "true", the login is rejected for WordPress-managed
	 * authentication flows.
	 */
	private function block_suspended_users(): void {
		add_filter(
			'authenticate',
			static function ( $user, string $username ) {
				// Only act when WordPress has already resolved a valid user.
				if ( ! ( $user instanceof \WP_User ) ) {
					return $user;
				}

				$allowed = SessionCreationGuard::may_create_session( $user );

				return is_wp_error( $allowed ) ? $allowed : $user;
			},
			100,
			2
		);
	}

	/**
	 * End already-active sessions when SCIM suspension lands after login.
	 */
	private function enforce_suspended_active_sessions(): void {
		add_action(
			'init',
			static function (): void {
				if ( ! is_user_logged_in() ) {
					return;
				}

				$user = wp_get_current_user();
				if ( ! ( $user instanceof \WP_User ) || ! SessionCreationGuard::is_scim_suspended( $user->ID ) ) {
					return;
				}

				wp_logout();

				if ( ( defined( 'REST_REQUEST' ) && REST_REQUEST ) || wp_doing_ajax() || wp_doing_cron() ) {
					return;
				}

				wp_safe_redirect(
					add_query_arg(
						'ea_sso_error',
						rawurlencode( SessionCreationGuard::suspension_error()->get_error_message() ),
						wp_login_url()
					)
				);
				exit;
			},
			1
		);
	}

	// ── SSO-Only Account Lockdown ───────────────────────────────────────────

	/**
	 * Block local password login for SSO-bound users.
	 *
	 * Hooks at priority 20 (after wp_authenticate_username_password at 20)
	 * so the user object is resolved. Passkey and SSO logins bypass
	 * wp_authenticate entirely or go through separate flows.
	 */
	private function block_sso_password_login(): void {
		$policy = $this->sso_account_policy;

		add_filter(
			'authenticate',
			static function ( $user, string $username, string $password ) use ( $policy ) {
				if ( ! ( $user instanceof \WP_User ) ) {
					return $user;
				}

				// Only block when a password was submitted (local login attempt).
				if ( '' === $password ) {
					return $user;
				}

				if ( ! $policy->canUseLocalPasswordLogin( $user ) ) {
					return new \WP_Error(
						'sso_only_account',
						__( 'This account is managed by your organization. Please use Single Sign-On to log in.', 'enterprise-auth' )
					);
				}

				return $user;
			},
			25,
			3
		);
	}

	/**
	 * Block password reset (Lost Password) for SSO-bound users.
	 */
	private function block_sso_password_reset(): void {
		$policy = $this->sso_account_policy;

		add_filter(
			'allow_password_reset',
			static function ( bool $allow, int $user_id ) use ( $policy ) {
				$user = get_userdata( $user_id );
				if ( $user instanceof \WP_User && ! $policy->canResetPassword( $user ) ) {
					return false;
				}
				return $allow;
			},
			10,
			2
		);

		add_action(
			'lostpassword_post',
			static function ( \WP_Error $errors, $user_data ) use ( $policy ): void {
				if ( $errors->has_errors() || ! ( $user_data instanceof \WP_User ) ) {
					return;
				}

				if ( $policy->canResetPassword( $user_data ) ) {
					return;
				}

				$errors->add( 'invalidcombo', self::get_masked_password_reset_message() );
			},
			10,
			2
		);

		add_action(
			'validate_password_reset',
			static function ( \WP_Error $errors, $user ) use ( $policy ): void {
				if ( ! ( $user instanceof \WP_User ) ) {
					return;
				}

				if ( $policy->canResetPassword( $user ) ) {
					return;
				}

				self::clear_password_reset_key( $user->ID );
				self::clear_password_reset_cookie();

				if ( ! headers_sent() ) {
					wp_safe_redirect( site_url( 'wp-login.php?action=lostpassword&error=invalidkey' ) );
					exit;
				}

				// phpcs:ignore WordPress.WP.I18n.MissingArgDomain -- Reuse the WordPress core translation.
				$errors->add( 'invalid_key', __( 'Invalid key.' ) );
			},
			10,
			2
		);
	}

	/**
	 * Return the generic lost-password response used for SSO-managed accounts.
	 */
	private static function get_masked_password_reset_message(): string {
		// phpcs:ignore WordPress.WP.I18n.MissingArgDomain -- Reuse the WordPress core translation.
		return __( '<strong>Error:</strong> There is no account with that username or email address.' );
	}

	/**
	 * Clear the core password-reset cookie so reset links cannot be replayed.
	 */
	private static function clear_password_reset_cookie(): void {
		$cookie_path = wp_parse_url( network_site_url( 'wp-login.php', 'login' ), PHP_URL_PATH );

		if ( ! is_string( $cookie_path ) || '' === $cookie_path ) {
			$cookie_path = '/';
		}

		setcookie(
			'wp-resetpass-' . COOKIEHASH,
			' ',
			time() - YEAR_IN_SECONDS,
			$cookie_path,
			COOKIE_DOMAIN,
			is_ssl(),
			true
		);
	}

	/**
	 * Invalidate any stored password-reset token for an SSO-managed user.
	 */
	private static function clear_password_reset_key( int $user_id ): void {
		global $wpdb;

		$wpdb->update(
			$wpdb->users,
			array( 'user_activation_key' => '' ),
			array( 'ID' => $user_id ),
			array( '%s' ),
			array( '%d' )
		);

		clean_user_cache( $user_id );
	}

	// ── Email Change Protection ────────────────────────────────────────────

	/**
	 * Prevent SSO-managed users from changing their email address.
	 *
	 * Hooks into profile save validation and profile rendering to
	 * both enforce the restriction and communicate it in the UI.
	 */
	private function block_sso_email_change(): void {
		$policy = $this->sso_account_policy;

		// Block email changes during profile save.
		add_action(
			'user_profile_update_errors',
			static function ( \WP_Error $errors, bool $update, \stdClass $user ) use ( $policy ) {
				if ( ! $update || empty( $user->ID ) ) {
					return;
				}

				$existing = get_userdata( (int) $user->ID );
				if ( ! ( $existing instanceof \WP_User ) || $policy->canMutateProfile( $existing ) ) {
					return;
				}

				if ( $existing && isset( $user->user_email ) && $user->user_email !== $existing->user_email ) {
					$errors->add(
						'sso_email_locked',
						__( 'Your email address is managed by your Identity Provider and cannot be changed locally.', 'enterprise-auth' )
					);
					// Restore the original email so WP core doesn't persist the change.
					$user->user_email = $existing->user_email;
				}
			},
			10,
			3
		);

		// Make the email field read-only in the profile UI.
		$render_readonly = static function ( \WP_User $user ) use ( $policy ): void {
			if ( $policy->canMutateProfile( $user ) ) {
				return;
			}
			?>
			<script>
			( function() {
				var el = document.getElementById( 'email' );
				if ( el ) {
					el.setAttribute( 'readonly', 'readonly' );
					el.style.opacity = '0.7';
					var note = document.createElement( 'p' );
					note.className = 'description';
					note.textContent = 'This email address is managed by your Identity Provider.';
					el.parentNode.appendChild( note );
				}
			} )();
			</script>
			<?php
		};
		add_action( 'show_user_profile', $render_readonly );
		add_action( 'edit_user_profile', $render_readonly );
	}
}
