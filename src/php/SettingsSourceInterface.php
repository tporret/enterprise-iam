<?php

declare( strict_types=1 );

namespace EnterpriseAuth\Plugin;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

interface SettingsSourceInterface {

	// phpcs:ignore WordPress.NamingConventions.ValidFunctionName.MethodNameInvalid -- Preserve the existing interface.
	public function usesNetworkSettings(): bool;

	/**
	 * @return array<string, mixed>
	 */
	// phpcs:ignore WordPress.NamingConventions.ValidFunctionName.MethodNameInvalid -- Preserve the existing interface.
	public function readLocalSettingsRaw(): array;

	/**
	 * @return array<string, mixed>
	 */
	// phpcs:ignore WordPress.NamingConventions.ValidFunctionName.MethodNameInvalid -- Preserve the existing interface.
	public function readNetworkDefaultsRaw(): array;

	/**
	 * @return array<string, mixed>
	 */
	// phpcs:ignore WordPress.NamingConventions.ValidFunctionName.MethodNameInvalid -- Preserve the existing interface.
	public function readNetworkPolicyRaw(): array;
}
