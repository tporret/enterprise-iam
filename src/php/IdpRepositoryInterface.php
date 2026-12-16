<?php

declare( strict_types=1 );

namespace EnterpriseAuth\Plugin;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

interface IdpRepositoryInterface {

	/**
	 * @return array<int, array<string, mixed>>
	 */
	// phpcs:ignore WordPress.NamingConventions.ValidFunctionName.MethodNameInvalid -- Preserve the existing interface.
	public function readAllRaw(): array;

	/**
	 * @param array<int, array<string, mixed>> $idps
	 */
	// phpcs:ignore WordPress.NamingConventions.ValidFunctionName.MethodNameInvalid -- Preserve the existing interface.
	public function writeAll( array $idps ): void;
}
