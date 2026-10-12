<?php

declare( strict_types=1 );

namespace {
	define( 'ABSPATH', __DIR__ );
	$GLOBALS['ea_transients'] = array();
	$GLOBALS['ea_allow_lookup'] = false;

	class WP_User {
		public function __construct( public int $ID ) {}
	}

	class WP_REST_Request {
		public function __construct( private array $params = array() ) {}

		public function get_param( string $key ): mixed {
			return $this->params[ $key ] ?? null;
		}
	}

	class WP_REST_Response {
		public function __construct( public mixed $data, public int $status = 200 ) {}
	}

	function sanitize_text_field( string $value ): string {
		return trim( strip_tags( $value ) );
	}

	function sanitize_email( string $value ): string {
		return $value;
	}

	function is_email( string $value ): bool {
		return false !== filter_var( $value, FILTER_VALIDATE_EMAIL );
	}

	function is_multisite(): bool {
		return false;
	}

	function get_current_blog_id(): int {
		return 1;
	}

	function get_user_by( string $_field, string $email ): WP_User|false {
		if ( ! $GLOBALS['ea_allow_lookup'] ) {
			throw new RuntimeException( 'Public passkey challenges must not look up accounts.' );
		}
		return match ( $email ) {
			'local@mapped.test' => new WP_User( 42 ),
			'sso@mapped.test' => new WP_User( 43 ),
			default => false,
		};
	}

	function get_user_meta( int $user_id, string $_key, bool $_single ): string {
		return 43 === $user_id ? 'synthetic-idp' : '';
	}

	function wp_validate_redirect( string $url, string $fallback ): string {
		return str_starts_with( $url, 'https://example.test/' ) ? $url : $fallback;
	}

	function rest_url( string $path ): string {
		return 'https://example.test/wp-json/' . $path;
	}

	function add_query_arg( array $args, string $url ): string {
		return $url . '?' . http_build_query( $args );
	}

	function wp_json_encode( mixed $value ): string|false {
		return json_encode( $value );
	}

	function set_transient( string $key, mixed $value, int $ttl ): bool {
		$GLOBALS['ea_transients'][ $key ] = array( 'value' => $value, 'ttl' => $ttl );
		return true;
	}

	require_once __DIR__ . '/../../vendor/autoload.php';
}

namespace EnterpriseAuth\Plugin {
	class WebAuthnHelper {
		public static function generate_challenge(): string {
			return random_bytes( 32 );
		}

		public static function rp_id(): string {
			return 'example.test';
		}

		public static function serializer(): \Symfony\Component\Serializer\SerializerInterface {
			$manager = new \Webauthn\AttestationStatement\AttestationStatementSupportManager(
				array( new \Webauthn\AttestationStatement\NoneAttestationStatementSupport() )
			);
			return ( new \Webauthn\Denormalizer\WebauthnSerializerFactory( $manager ) )->create();
		}
	}

	class CurrentSiteIdpManager {
		public static function find_by_domain( string $domain ): ?array {
			return 'mapped.test' === $domain ? array( 'id' => 'synthetic-idp', 'protocol' => 'oidc' ) : null;
		}
	}
}

namespace {
	require_once __DIR__ . '/../../src/php/SiteMetaKeys.php';
	require_once __DIR__ . '/../../src/php/LoginRouteResolver.php';
	require_once __DIR__ . '/../../src/php/Controllers/PasskeyLoginController.php';

	$assert = static function ( bool $condition, string $message ): void {
		if ( ! $condition ) {
			fwrite( STDERR, "FAIL: {$message}\n" );
			exit( 1 );
		}
	};

	$controller = new EnterpriseAuth\Plugin\Controllers\PasskeyLoginController();
	$baseline = null;
	$sessions = array();
	foreach ( array( 'local@mapped.test', 'sso@mapped.test', 'absent@mapped.test', '' ) as $email ) {
		$response = $controller->get_request_options(
			new WP_REST_Request( array( 'email' => $email, 'redirect_to' => 'https://example.test/private/' ) )
		);
		$assert( 200 === $response->status, 'Every challenge request should succeed without an account lookup.' );
		$assert( empty( $response->data['allowCredentials'] ), 'Public challenges must not contain account-specific credential identifiers.' );
		$assert( 'required' === $response->data['userVerification'], 'User verification must remain required.' );
		$shape = array_diff_key( $response->data, array( 'challenge' => true, 'session_key' => true ) );
		$baseline ??= $shape;
		$assert( $baseline === $shape, 'Response shape must be identical for all supplied identities.' );
		$sessions[] = $response->data['session_key'];
	}
	$assert( count( $sessions ) === count( array_unique( $sessions ) ), 'Challenges should retain unique session keys.' );
	foreach ( $GLOBALS['ea_transients'] as $transient ) {
		$stored = json_decode( $transient['value'], true );
		$assert( ! array_key_exists( 'user_id', $stored ) && ! array_key_exists( 'email', $stored ), 'Anonymous challenge state must not store account identifiers.' );
		$assert( 'https://example.test/private/' === $stored['redirect_to'], 'The login redirect target must be preserved.' );
		$assert( 60 === $transient['ttl'], 'Challenge lifetime must remain 60 seconds.' );
	}

	$GLOBALS['ea_allow_lookup'] = true;
	$resolver = new EnterpriseAuth\Plugin\LoginRouteResolver();
	$redirects = array();
	foreach ( array( 'local@mapped.test', 'sso@mapped.test', 'absent@mapped.test' ) as $email ) {
		$route = $resolver->resolve( $email );
		$assert( 'sso' === $route['outcome'] && 'domain_matched_provider' === $route['reason'], 'Mapped-domain routing must not depend on account existence or binding.' );
		$redirects[] = $route['redirect_url'];
	}
	$assert( 1 === count( array_unique( $redirects ) ), 'Mapped accounts must receive the same SSO destination.' );
	$assert( 'local' === $resolver->resolve( 'absent@unmapped.test' )['outcome'], 'Unmapped domains must retain local login.' );
	$assert( 'invalid_email' === $resolver->resolve( 'invalid' )['reason'], 'Invalid-email handling must be preserved.' );

	fwrite( STDOUT, "PASS: Anonymous passkey challenges and mapped-domain routing do not disclose account state.\n" );
}
