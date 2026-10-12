<?php

declare( strict_types=1 );

namespace EnterpriseAuth\Plugin;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Shared masked-failure logging for federation flows.
 */
final class FederationErrorHandler {

	public const REFERENCE_QUERY_ARG = 'sso_error_ref';

	/**
	 * Log a masked federation failure and return its correlation ID.
	 *
	 * Raw detail and exception messages are deliberately excluded from logs.
	 *
	 * @param array<string, scalar|null> $context
	 */
	public static function log( string $protocol, string $source, string $detail, array $context = array(), ?\Throwable $exception = null ): string {
		$reference = wp_generate_uuid4();

		$payload = array(
			'reference'      => $reference,
			'protocol'       => sanitize_key( $protocol ),
			'source'         => sanitize_key( $source ),
			'blog_id'        => get_current_blog_id(),
			'request_method' => self::read_server_value( 'REQUEST_METHOD' ),
			'remote_ip'      => self::read_server_value( 'REMOTE_ADDR' ),
		);

		foreach ( array( 'phase', 'diag_signal' ) as $key ) {
			if ( ! isset( $context[ $key ] ) || ! is_string( $context[ $key ] ) ) {
				continue;
			}

			$payload[ $key ] = sanitize_key( $context[ $key ] );
		}

		if ( null !== $exception ) {
			$payload['exception_class'] = self::normalize_text( $exception::class );

			if ( 0 !== (int) $exception->getCode() ) {
				$payload['exception_code'] = (int) $exception->getCode();
			}
		}

		$payload = array_filter(
			$payload,
			static function ( $value ): bool {
				if ( null === $value ) {
					return false;
				}

				if ( is_string( $value ) ) {
					return '' !== $value;
				}

				return true;
			}
		);

		$encoded = wp_json_encode( $payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
		if ( false === $encoded ) {
			$encoded = sprintf(
				'reference=%s protocol=%s source=%s blog_id=%d',
				$reference,
				$payload['protocol'] ?? '',
				$payload['source'] ?? '',
				(int) ( $payload['blog_id'] ?? 0 )
			);
		}

		// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
		error_log( 'Enterprise IAM – Federation failure: ' . $encoded );

		return $reference;
	}

	/**
	 * Build the masked public login URL with a correlation ID.
	 */
	public static function login_error_url( string $error_code, string $reference = '' ): string {
		$query_args = array(
			'sso_error' => sanitize_key( $error_code ),
		);

		if ( '' !== $reference ) {
			$query_args[ self::REFERENCE_QUERY_ARG ] = sanitize_text_field( $reference );
		}

		return add_query_arg( $query_args, wp_login_url() );
	}

	/**
	 * Read and normalize a server value if present.
	 */
	private static function read_server_value( string $key ): string {
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash
		$value = $_SERVER[ $key ] ?? '';
		if ( ! is_string( $value ) ) {
			return '';
		}

		return self::normalize_text( $value );
	}

	/**
	 * Strip control characters from log payload values.
	 */
	private static function normalize_text( string $value ): string {
		$value = trim( $value );
		return (string) preg_replace( '/[\x00-\x1F\x7F]/u', '', $value );
	}
}
