<?php

declare( strict_types=1 );

namespace EnterpriseAuth\Plugin {
	final class UserIdentityInspector {
		public function inspect( \WP_User $user ): array {
			return array(
				'identity_source'     => 'sso',
				'provider_name'       => '',
				'provider_id'         => '',
				'protocol'            => '',
				'idp_uid_masked'      => '',
				'issuer'              => '',
				'scim_external_id_masked' => '',
				'suspended_site'      => false,
				'suspended_network'   => false,
				'last_sso_login_at'   => 0,
				'session_expires_at'  => 0,
				'passkeys'            => array(),
			);
		}
	}
}

namespace {
	define( 'ABSPATH', __DIR__ . '/../../' );

	class WP_User {
		public int $ID = 42;
	}

	function __( string $text, string $domain = '' ): string {
		return 'Active' === $text ? '<script>alert(1)</script>' : $text;
	}

	function esc_html( string $text ): string {
		return htmlspecialchars( $text, ENT_QUOTES, 'UTF-8' );
	}

	function esc_html__( string $text, string $domain = '' ): string {
		return esc_html( __( $text, $domain ) );
	}

	function wp_kses_post( string $html ): string {
		$GLOBALS['ea_filtered_badges'][] = $html;
		return $html;
	}

	function is_multisite(): bool {
		return false;
	}

	function get_bloginfo( string $field ): string {
		return 'Test';
	}

	function home_url( string $path ): string {
		return 'https://example.test' . $path;
	}

	function get_current_user_id(): int {
		return 99;
	}

	require_once __DIR__ . '/../../src/php/UserAdminVisibility.php';

	$GLOBALS['ea_filtered_badges'] = array();
	ob_start();
	( new \EnterpriseAuth\Plugin\UserAdminVisibility( new \EnterpriseAuth\Plugin\UserIdentityInspector() ) )->render_profile_panel( new WP_User() );
	$output = ob_get_clean();

	if ( 4 !== count( $GLOBALS['ea_filtered_badges'] ) || str_contains( $output, '<script>' ) || ! str_contains( $output, '&lt;script&gt;alert(1)&lt;/script&gt;' ) ) {
		fwrite( STDERR, "FAIL: Profile badges must be filtered and escape their labels.\n" );
		exit( 1 );
	}

	echo "PASS: Profile badge output is filtered and labels are escaped.\n";
}
