<?php

declare( strict_types=1 );

namespace {
	define( 'ABSPATH', __DIR__ );
	$GLOBALS['ea_log_entries'] = array();
	$GLOBALS['ea_encode_failure'] = false;

	function wp_generate_uuid4(): string {
		return 'synthetic-correlation-id';
	}

	function sanitize_key( string $value ): string {
		return strtolower( preg_replace( '/[^a-zA-Z0-9_\-]/', '', $value ) ?? '' );
	}

	function get_current_blog_id(): int {
		return 1;
	}

	function wp_json_encode( mixed $value, int $flags = 0 ): string|false {
		return $GLOBALS['ea_encode_failure'] ? false : json_encode( $value, $flags );
	}
}

namespace EnterpriseAuth\Plugin {
	function error_log( string $message ): bool {
		$GLOBALS['ea_log_entries'][] = $message;
		return true;
	}
}

namespace {
	require_once __DIR__ . '/../../src/php/FederationErrorHandler.php';

	$assert = static function ( bool $condition, string $message ): void {
		if ( ! $condition ) {
			fwrite( STDERR, "FAIL: {$message}\n" );
			exit( 1 );
		}
	};

	$_SERVER['REQUEST_URI']    = '/callback?code=PRIVATE_CODE&state=PRIVATE_STATE&error_description=private@example.test';
	$_SERVER['REQUEST_METHOD'] = 'GET';
	$_SERVER['REMOTE_ADDR']    = '192.0.2.1';

	foreach ( array( false, true ) as $encode_failure ) {
		$GLOBALS['ea_encode_failure'] = $encode_failure;
		$reference = EnterpriseAuth\Plugin\FederationErrorHandler::log(
			'oidc',
			'oidc_callback',
			'PRIVATE_DETAIL private@example.test',
			array(
				'phase'       => 'token_exchange',
				'diag_signal' => 'oidc_token_exchange_failed',
				'email'       => 'private@example.test',
				'token'       => 'PRIVATE_TOKEN',
				'flow_key'    => 'PRIVATE_FLOW',
				'blog_id'     => 99,
				'reference'   => 'PRIVATE_REFERENCE',
			),
			new RuntimeException( 'PRIVATE_EXCEPTION private@example.test', 7 )
		);

		$log = end( $GLOBALS['ea_log_entries'] );
		$assert( 'synthetic-correlation-id' === $reference, 'Correlation reference should be returned.' );
		$assert( str_contains( $log, $reference ), 'Both log formats should retain the reference.' );
		$assert( ! str_contains( $log, 'PRIVATE_' ), 'No URL, detail, exception message, or unapproved context may enter logs.' );
		$assert( ! str_contains( $log, 'private@example.test' ), 'Personal information must not enter either log format.' );

		if ( ! $encode_failure ) {
			$payload = json_decode( substr( $log, strpos( $log, '{' ) ), true );
			$assert( 1 === $payload['blog_id'], 'Context must not override trusted site identity.' );
			$assert( 'token_exchange' === $payload['phase'], 'Diagnostic phase should be retained.' );
			$assert( 'oidc_token_exchange_failed' === $payload['diag_signal'], 'Diagnostic signal should be retained.' );
			$assert( RuntimeException::class === $payload['exception_class'] && 7 === $payload['exception_code'], 'Safe exception identifiers should be retained.' );
			$assert( array() === array_intersect( array( 'request_uri', 'detail', 'exception_message' ), array_keys( $payload ) ), 'Sensitive fields must be absent.' );
		}
	}

	fwrite( STDOUT, "PASS: Federation logging excludes PII and secrets, including the encoding-failure fallback.\n" );
}
