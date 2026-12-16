=== Enterprise Auth - Identity and Access Management ===
Contributors: enterprise-auth-team
Tags: iam, identity, access-management, saml, oidc, passkeys, webauthn, sso, security
Requires at least: 6.0
Tested up to: 7.0
Requires PHP: 8.3
Stable tag: 1.8.4
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Enterprise-grade Identity and Access Management for WordPress with passkeys, SAML 2.0, OIDC, and domain-based SSO routing.

== Description ==

Enterprise Auth provides a modern IAM layer for WordPress teams that need stronger authentication, centralized identity, and cleaner admin controls.

Key features:

* Discoverable/resident passkey authentication (WebAuthn) for passwordless login without public email lookup
* Tenant-scoped device-bound passkey policy that can reject backup-eligible synced credentials during enrollment
* Employee self-service passkey enrollment from Profile -> Passkeys
* Network-managed Multisite defaults with explicit site override policy controls
* Site-scoped private content login gating for private posts and pages
* User IAM visibility on WordPress Users and Profile screens
* Read-only WP-CLI operator surface under `wp enterprise-auth ...`
* Enterprise SSO with SAML 2.0 Service Provider flow
* Enterprise SSO with OpenID Connect (Authorization Code + PKCE flow)
* OpenID Connect Discovery and readiness checks for safer IdP setup
* Domain-based login routing (email domain -> provider)
* Just-In-Time user provisioning for SAML and OIDC
* Multisite-aware tenant isolation for identity metadata, re-auth cookies, and protocol transient state
* Group-to-role mapping for both protocols
* Wildcard role mapping support using `*` (fallback role)
* Configurable JIT role ceiling — prevents SSO from granting more than a capped role
* Break-glass admin isolation — SSO never targets administrator accounts
* Strict account binding using immutable IdP UID (OIDC `sub` / SAML NameID)
* SCIM 2.0 user provisioning and deprovisioning with Bearer token auth
* SCIM DELETE semantics with safe reassignment, explicit site steward support, and fail-closed 409 responses when content cannot be reassigned safely
* Multisite network deprovision with `DELETE /Users/{id}?scope=network` and a network-wide suspension flag
* SCIM 2.0 read operations (`GET /Users`, `GET /Users/{id}`, `GET /Groups`) for Okta/Azure AD/MidPoint connector validation
* SCIM group-to-role entitlement mapping using the existing role mapping engine
* SCIM suspension blocks all login methods (password, passkey, SSO)
* SCIM Provisioning admin tab to view SCIM Base URL, generate one-time tokens, and configure a site-level Deprovision Steward
* Existing network users can be attached to the current site during Multisite SCIM create instead of duplicated globally
* Custom attribute mapping per IdP — override the default claim keys for email, immutable UID, first name, and last name with an admin UI toggle and one-click presets for Azure AD (SAML + OIDC), Shibboleth/InCommon OIDs, and Standard/Okta
* Effective settings resolution with Network Admin defaults, inheritance metadata, and site override enforcement
* Private-content gate preserves `redirect_to` through local, passkey, and SSO login flows
* SSO-only account lockdown — password login and password reset disabled for all SSO-managed users
* Email change protection — SSO-managed users cannot change their email address
* Session expiry auto re-authentication — expired sessions redirect transparently back to the user's IdP
* Force Sign-In Mode — per-IdP toggle to bypass cached IdP sessions (SAML ForceAuthn / OIDC prompt=login)
* OIDC End Session Endpoint storage for IdP-initiated re-auth and logout-aware configurations
* Capability-aware role hardening blocks custom elevated roles for standard tenant IdPs
* First-link clean sweep revokes legacy local credentials when an account becomes IdP-managed
* Controlled passkey step-up migration for tenants that move from synced passkeys to device-bound authenticators
* Credential audit state for passkeys — compliance status, registration origin, and last-used timestamp retained per credential
* Passkey credential inventory with masked provenance metadata, assurance state, authenticator metadata, and last-use signals
* Fresh passkey step-up protection for high-risk IAM administration actions
* Durable IAM audit log for SSO/SCIM lifecycle events, passkey enrollment, step-up outcomes, and high-risk IAM mutations
* IAM posture dashboard with site and network risk rollups
* Identity audit hooks (`ea_identity_event`) for SSO login and SCIM lifecycle integrations
* REST API cache-control hardening — all plugin endpoints return `Cache-Control: no-store` to prevent CDN/proxy caching of sensitive dynamic responses
* Account-independent domain routing with an explicit "Use local password or passkey" option for local and break-glass accounts on SSO domains
* Security hardening controls for WordPress auth behaviour
* React-based admin configuration UI

== Installation ==

1. Upload the plugin folder to `/wp-content/plugins/enterprise-iam/`, or install it via your deployment workflow.
2. Activate the plugin through the WordPress Plugins screen.
3. Ensure dependencies are available:
   * Composer vendor directory (autoload)
   * Built frontend assets in `build/`
4. Open `WP Admin -> Enterprise Auth` and configure:
   * Passkeys
   * SAML providers
   * OIDC providers
   * SCIM Provisioning (Base URL + token generation + Deprovision Steward)
   * Domain mappings
   * Role mappings

== Frequently Asked Questions ==

= Does this support both SAML and OIDC? =

Yes. The plugin supports both SAML 2.0 and OpenID Connect providers, and routes users dynamically based on email domain.

= How does role mapping work? =

You can map incoming IdP groups to WordPress roles. Mapping is case-insensitive for group names.

If your IdP does not send group claims, add a wildcard mapping with group name `*` to apply a default role.

The `administrator` role is intentionally excluded from the role mapping UI. Use the Role Ceiling setting (General tab) to control the maximum role SSO can assign — default is `editor`.

= What happens if a user does not exist in WordPress yet? =

The plugin can provision users automatically during successful SSO login (JIT provisioning). New users are created at `subscriber` level and then promoted by role mapping, subject to the Role Ceiling.

= Can an admin account be taken over via SSO? =

No. User ID 1 and any account with the `administrator` role are blocked from SSO login entirely. They must always log in with a local password or passkey. This ensures a break-glass account is always available even if the IdP is unavailable or compromised.

= What if my admin email domain is mapped to an SSO provider? =

The login router checks whether the specific account is a local account before routing to SSO. Local accounts (no SSO provider binding) always see the password/passkey form, regardless of their email domain.

= Is passkey login supported on wp-login.php? =

Yes. The plugin adds an identity-first login flow and passkey support on the native login page.

= Can I require device-bound passkeys for a tenant? =

Yes. The General settings tab includes a **Require Device-Bound Authenticators** toggle.

When enabled, new passkey enrollment rejects backup-eligible synced credentials. Existing synced credentials are treated as legacy non-compliant and moved through a controlled step-up flow: if a user signs in with one, they are redirected to a self-service **Security Upgrade Required** page until they register a compliant replacement on the managed device.

= Can employees enroll their own passkeys? =

Yes. Logged-in users with the standard `read` capability can enroll account-scoped passkeys from Profile -> Passkeys. The registration ceremony always enrolls the current user.

= Are high-risk IAM administration changes protected? =

Yes. Settings saves, SCIM token generation, IdP create/delete, network defaults, network IdP changes, and network site assignments require a fresh logged-in passkey assertion before the REST mutation proceeds.

= Which platform passkeys are currently accepted by the local attestation bundle? =

The bundled local trust policy currently covers Windows Hello Hardware, Windows Hello VBS, and the approved Android platform authenticator metadata shipped with the plugin. Apple enterprise passkey attestation is not bundled yet.

= Does the plugin support Multisite network policy controls? =

Yes. In network-activated Multisite deployments, super admins can define network defaults and choose which settings site admins may override locally. Site admins see effective values with scope metadata so the dashboard matches actual runtime behavior.

= Can I require login for private content without forcing authentication for the whole site? =

Yes. The plugin includes an optional private-content gate for private posts and pages. Logged-out visitors are redirected to the current site's login URL and returned to the original destination after authentication. Public content remains public.

= Does the plugin force whole-site authentication? =

No. The current access-gating feature is intentionally limited to private posts and pages.

= Is there a WP-CLI surface for operators? =

Yes. The plugin exposes read-only commands under `wp enterprise-auth` for inspecting providers, site posture, effective settings, routing decisions, user identity state, passkey posture, and SCIM status. In Multisite, site-local commands use explicit scope via `--blog-id=<id>`.

= Can admins inspect IAM posture from wp-admin? =

Yes. The Posture tab summarizes identity source mix, passkey coverage, settings posture, findings, score, and Network Admin site risk rollups. The Users list and Profile/Edit User screens also include read-only Enterprise Auth visibility for identity source, provider binding, passkey summary, and suspension posture, scoped to the current site in Multisite.

= Does Enterprise Auth include durable audit logging? =

Yes. Recent IAM events are stored in the custom audit table and shown in the Audit Log tab. Secret, token, assertion, key, and raw credential metadata are redacted before persistence.

= How does SCIM deprovisioning work on Multisite? =

`DELETE /Users/{id}` removes the user from the current site and clears that site's identity bindings. `DELETE /Users/{id}?scope=network` preflights every site membership, applies per-site reassignment policy, and then removes the user from every site if the full plan is safe.

= Can I control who receives content during deprovisioning? =

Yes. Each site can configure a Deprovision Steward in the SCIM settings screen. If no steward is configured, the plugin falls back deterministically to an eligible local administrator. If authored content exists and no valid target can be resolved, delete is rejected with HTTP 409.

== Security Notes ==

* Multisite isolation: SSO / SCIM binding metadata, re-auth cookies, and protocol transients are site-scoped to prevent cross-site bleed on shared networks.
* OIDC support is fixed-client Authorization Code + PKCE RP behavior. Implicit Flow, Hybrid Flow, Dynamic Client Registration, Form Post response mode, FAPI profiles, and formal OpenID Foundation RP certification are not currently implemented.
* OIDC state, nonce, and code verifier are validated on callback and stored with short-lived transients rather than plugin-managed PHP sessions.
* OIDC nonce validation is handled through the OIDC client flow.
* SAML assertions are validated by the SAML toolkit.
* WebAuthn challenges are short-lived and verified server-side.
* Device-bound passkey policy: optional tenant setting rejects backup-eligible synced passkeys during enrollment.
* Passkey migration control: when strict device-bound mode is enabled, legacy non-compliant credentials trigger a self-service step-up flow instead of immediate lockout.
* High-risk admin step-up: sensitive IAM mutations require a fresh logged-in passkey assertion.
* Passkey lifecycle tracking: credential records retain compliance status, registration origin, and last-used timestamps to support safe migration and audit workflows.
* Local attestation bundle scope: current pinned metadata is limited to Windows Hello Hardware, Windows Hello VBS, and the bundled Android platform authenticator entry.
* Break-glass admin isolation: user ID 1 and all administrator accounts are blocked from SSO login and SCIM modification.
* Strict account binding: after first login, users are matched by immutable IdP UID (`sub` / NameID), not email. A mismatch blocks the login.
* First-link clean sweep: when an existing local account becomes IdP-managed, the plugin revokes the local password, application passwords, and active sessions before finalizing the binding.
* Role ceiling: SSO and SCIM provisioning can never assign a role above the configured ceiling, regardless of IdP payload.
* Capability-aware role hardening: privileged roles are blocked for standard tenant IdPs even when custom role names would bypass a simple textual allowlist.
* SCIM Bearer token authentication: bcrypt-hashed token verification on all SCIM endpoints.
* SCIM one-time token disclosure: plaintext tokens are shown once at generation and never stored server-side.
* SCIM rate limiting: 300 requests/minute to prevent runaway IdP syncs.
* SCIM suspension login block: site-scoped suspensions and explicit network-scope deprovision block all login methods.
* SCIM delete fail-closed policy: if authored content cannot be safely reassigned to a valid steward, delete is rejected with HTTP 409 rather than proceeding partially.
* SCIM network deprovision: `DELETE /Users/{id}?scope=network` evaluates all site memberships first and sets a network-wide suspension flag after successful removal.
* Local account protection: local accounts on SSO-mapped domains are never redirected to an IdP.
* SSO-only account lockdown: password login and password reset are blocked for all SSO-managed users (identified by `_enterprise_auth_idp_uid` or `enterprise_iam_scim_id` meta). User ID 1 is exempt.
* Email change protection: SSO-managed users cannot change their email address via the profile screen or REST API.
* Session expiry auto re-auth: the `enterprise_auth_last_idp` cookie (site-scoped on Multisite; 90-day, HttpOnly, Secure, SameSite=Lax) enables seamless redirect to the correct IdP when a WP session expires.
* Force Sign-In Mode: optional per-IdP setting appends ForceAuthn=true (SAML) or prompt=login (OIDC) to each authentication request.
* Federation flow guard: SAML and OIDC flow state is browser-bound, single-use, short-lived, and rejected on insecure transport when HTTPS is required.
* SCIM pre-auth abuse throttle: repeated invalid Bearer token attempts are rate-limited before token verification work continues, with counters reset after a successful authorized request.
* REST API cache-control: all `enterprise-auth/` REST endpoints return `Cache-Control: no-store, no-cache, must-revalidate, private`, `Pragma: no-cache`, and `Expires: 0` headers. This defends against web cache deception and poisoning attacks where CDN or proxy URL-parser discrepancies could cause sensitive dynamic responses to be stored and served to other users.
* Auditability: durable audit events record SSO/SCIM lifecycle activity, passkey enrollment, high-risk step-up outcomes, and protected IAM mutations. `ea_identity_event` hooks still fire for integrations, with delete events carrying reassignment and request metadata where available.

== Changelog ==

= 1.8.4 =
* Build: gate release packages on PHP regression harnesses, PHPCS, and an isolated browser test.
* Test: install and activate the generated ZIP on WordPress before publishing.
* Fix: filter profile badge markup and preserve existing APIs while resolving PHPCS findings.

= 1.8.3 =
* Security: excluded callback URLs, raw provider errors, exception messages, and arbitrary context from federation failure logs while retaining correlation IDs and safe diagnostics.
* Security: removed public email lookup and account-specific credential identifiers from passkey challenges; passkey request URLs no longer contain email.
* Security: made SSO-mapped domain routing independent of account existence and provider binding.
* Feature: added an explicit "Use local password or passkey" login option for intentionally-local and break-glass accounts on mapped domains.
* Compatibility: public passkey login now requires discoverable/resident credentials and the browser selects the account independently of the routing email.
* Test: added privacy regression harnesses and an isolated Chromium login UI regression.
* Build: rebuilt production frontend assets and synchronized release metadata.

= 1.8.2 =
* Compatibility: bumped release metadata for the 1.8.2 tagged release.

= 1.8.1 =
* Compatibility: marked the plugin as tested up to WordPress 7.0 and aligned release metadata with version 1.8.1.
* Feature: added server-side OpenID Connect Discovery and readiness checks for safer OIDC provider setup.
* Feature: expanded SAML custom attribute mapping with immutable UID attribute support and provider presets.
* Security: centralized SAML/OIDC federation flow state with browser-bound, short-lived, single-use transients and HTTPS transport enforcement.
* Security: added SCIM pre-auth failed-attempt throttling and reset handling after successful authorized requests.
* Fix: shared session creation guard now blocks SCIM-suspended users consistently across authentication paths before WordPress sessions are created.

= 1.8.0 =
* Feature: hardened private-content login gating for private custom post types and path-based private requests.
* Feature: added passkey credential provenance inventory with masked fingerprints, user metadata, authenticator metadata, compliance state, and last-use signals.
* Feature: added Profile -> Passkeys employee self-enrollment for current-user passkey registration.
* Security: added high-risk IAM action step-up, requiring a fresh logged-in passkey assertion before sensitive REST mutations proceed.
* Feature: added durable IAM audit logging with redaction for secrets, tokens, assertions, keys, and raw credential metadata.
* Feature: added IAM posture dashboard and REST endpoint for site posture, network rollups, scoring, and weighted findings.
* Test: added deterministic harnesses for private path gating, passkey inventory, self-enrollment permission, step-up guard, audit logging, and posture scoring.

= 1.7.0 =
* Refactor: extracted `SsoAccountPolicy` pure-logic class from `SecurityManager` with a matching `SsoAccountPolicyInterface` seam
* Refactor: extracted `PasskeyEnrollmentValidator` pure class from `WebAuthnHelper` / `PasskeyPolicy`
* Refactor: extracted `LoginStateMachine` pure JS module from `passkey-login.js`
* Architecture: introduced `IdpRepositoryInterface` with `SiteIdpAdapter` and `NetworkIdpAdapter`; `IdpManager` and `NetworkIdpManager` updated to implement the interface
* Architecture: introduced `SettingsSourceInterface` with `SiteSettingsSourceAdapter` and `NetworkSettingsSourceAdapter`; `EffectiveSettingsResolver` and `CurrentSiteIdpManager` updated accordingly
* Architecture: introduced `UserIdentityRepositoryInterface` and `UserIdentityRepository` adapter; `EnterpriseProvisioning` and `UserIdentityInspector` updated to depend on the interface
* Architecture: introduced `FederationHandlerInterface` with `SamlFederationAdapter` and `OidcFederationAdapter`; `FederationController` refactored as a protocol-agnostic dispatcher
* Architecture: extracted `WebAuthnEncoding` utility class (PHP) and `webauthn-encoding.js` module (JS); `WebAuthnHelper` and `passkey-login.js` delegate to the shared utilities
* Architecture: extracted `PasskeySectionViewModel.js` pure function from `PasskeySection.jsx`; component now consumes the view-model, keeping side-effect and rendering concerns separated

= 1.6.0 =
* Feature: added Multisite network policy controls with effective settings resolution, scope metadata, and site override enforcement
* Feature: added a private-content login gate for private posts and pages with destination-preserving redirects
* Feature: added read-only IAM visibility to WordPress Users and Profile screens
* Feature: added a read-only WP-CLI operator surface under `wp enterprise-auth`
* Test: expanded Playwright coverage for multisite policy behavior, wp-admin IAM visibility, and private-content access gating
* Docs: refreshed project documentation for network governance, operator workflows, and access-gating scope

= 1.5.3 =
* Fix: release packaging now preserves runtime vendor dependencies required by passkey and federation flows
* Build: release workflow now verifies the packaged zip before upload and avoids duplicate tag-push builds
* Test: added Playwright end-to-end coverage for passkeys, mocked OIDC and SAML federation flows, provider fixtures, and SCIM smoke scenarios

= 1.5.2 =
* Build: release and rebuild workflows now pin the packaging runtime to PHP 8.3 via explicit plugin release configuration
* Compatibility: Composer metadata now pins dependency resolution to PHP 8.3 so release builds avoid accidental PHP 8.4-only lockfile drift

= 1.5.1 =
* Security: Multisite tenant isolation — site-scoped identity metadata, re-auth cookies, and protocol transient keys prevent cross-site bleed on shared networks
* Security: OIDC callback hardening — state, nonce, and PKCE verifier now use short-lived transients instead of plugin-managed PHP sessions
* Security: first-link clean sweep — existing local accounts lose legacy passwords, application passwords, and active sessions when they first become IdP-managed
* Security: capability-aware role hardening — privileged roles are blocked for standard tenant IdPs even when custom role names would otherwise bypass a simple ceiling check
* Security: REST API cache-control hardening — all `enterprise-auth/` REST responses now include `Cache-Control: no-store, no-cache, must-revalidate, private`, `Pragma: no-cache`, and `Expires: 0`
* Feature: SCIM create on Multisite can attach an existing network user to the current site instead of creating a duplicate global account
* Feature: SCIM delete semantics — `DELETE /Users/{id}` now performs safe single-site and Multisite deprovisioning with explicit reassignment planning and HTTP 409 fail-closed behavior when content cannot be safely reassigned
* Feature: Multisite network deprovision — `DELETE /Users/{id}?scope=network` preflights every site membership, applies per-site reassignment, removes memberships, and then blocks future login via a network-wide suspension flag
* Feature: SCIM admin UI now includes a per-site Deprovision Steward selector for deterministic content reassignment during automated offboarding
* Feature: identity audit hooks — `ea_identity_event` is emitted for successful SSO logins and SCIM lifecycle actions

= 1.5.0 =
* Security: SSO-only account lockdown — password login blocked for SSO-managed users via `authenticate` filter (priority 25); password reset blocked via `allow_password_reset` filter
* Security: Email change protection — `user_profile_update_errors` rejects email changes for SSO-managed users; profile page renders email field as readonly with an IdP-managed note
* Feature: Session expiry auto re-auth — `enterprise_auth_last_idp` cookie stored on every SSO login; `login_init` hook redirects expired sessions directly to the user's IdP; `force_sso_logout()` redirects to IdP re-auth URL instead of wp-login.php
* Feature: Force Sign-In Mode — per-IdP `force_reauth` toggle; SAML AuthnRequests include ForceAuthn=true; OIDC authorization requests include prompt=login
* Feature: Force Re-Authentication checkbox added to SAML and OIDC IdP configuration forms in the React admin UI

= 1.4.0 =
* Feature: Custom attribute mapping — added "Override Default Attribute Mapping" toggle to SAML and OIDC IdP configuration forms
* Feature: Per-IdP attribute key inputs for Email, First Name, and Last Name claim/attribute names
* Feature: Load Preset dropdown auto-fills all three keys for Standard/Okta, Azure AD (Microsoft Entra), and Shibboleth/InCommon (OIDs) on SAML; Standard OIDC and Azure AD OIDC on OIDC
* Feature: Custom keys are persisted in `wp_options` (`enterprise_auth_idps`) alongside all other IdP config and fully sanitized server-side
* Feature: SAML ACS controller uses custom attribute keys when override is enabled, falling back to the full OID/claim URI chain when disabled
* Feature: OIDC callback controller uses custom claim keys (including the UserInfo fallback path) when override is enabled

= 1.3.0 =
* Feature: SCIM read operations — GET /scim/v2/Users returns RFC 7644 ListResponse with pagination (`startIndex`, `count`) and basic `userName eq "..."` filtering
* Feature: SCIM read operations — GET /scim/v2/Users/{id} returns a single SCIM User resource with 404 handling
* Feature: SCIM read operations — GET /scim/v2/Groups returns RFC 7644 ListResponse for available groups (WordPress roles)
* Feature: SCIM admin UI — new SCIM Provisioning tab shows absolute SCIM Base URL for IdP configuration
* Feature: SCIM admin UI — Generate New SCIM Token action via POST /enterprise-auth/v1/settings/scim-token
* Security: SCIM token plaintext is returned strictly once; only bcrypt hash is stored in wp_options (`enterprise_iam_scim_token`)

= 1.2.0 =
* Feature: SCIM 2.0 user provisioning — POST /scim/v2/Users creates WordPress accounts with externalId binding and conflict detection (409)
* Feature: SCIM 2.0 user update — PUT /scim/v2/Users/{id} replaces user attributes with admin protection (403)
* Feature: SCIM 2.0 deprovisioning — PATCH /scim/v2/Users/{id} with `active: false` suspends the user (removes roles, sets `is_scim_suspended` meta); supports both standard and Azure AD PatchOp formats
* Feature: SCIM 2.0 group entitlement mapping — POST and PATCH /scim/v2/Groups assigns roles to members via the existing role mapping engine with role ceiling enforcement
* Feature: SCIM Bearer token authentication — bcrypt-hashed token stored in wp_options, verified on every SCIM request
* Feature: SCIM rate limiting — 300 requests/minute sliding window using WordPress transients (HTTP 429 on exceeded)
* Security: Suspended users are blocked from all login methods (password, passkey, SSO) with "Account suspended by Identity Provider" error
* Security: Administrator accounts (user ID 1 and administrator role) are protected from all SCIM modifications

= 1.1.0 =
* Security: Break-glass admin isolation — SSO login blocked for user ID 1 and all administrator accounts
* Security: Strict account binding — IdP immutable UID (OIDC `sub` / SAML NameID) stored on first login and enforced on all subsequent logins; mismatched UID blocks the login
* Security: JIT role ceiling — new General setting caps the maximum role SSO provisioning can assign (default: `editor`); `administrator` removed from role mapping UI
* Fix: Login router now returns `local` for accounts with no SSO provider binding, even when the email domain is mapped to an IdP — ensures break-glass and other local accounts always reach the password/passkey form
* Fix: Password field was hidden and disabled after routing to local login — now correctly shown and enabled
* Fix: Login layout for local accounts now shows password → Log In → divider → Passkey button in the correct order

= 1.0.1 =
* Added PHPCS/WPCS static analysis tooling (`composer lint`, `composer lint:fix`)
* Hardened OIDC callback: provider `error` parameter is now surfaced as a user-readable redirect message
* Fixed SAML admin tab incorrectly listing OIDC identity providers

= 1.0.0 =
* Initial public release
* Passkey registration and login (WebAuthn)
* SAML 2.0 SP flow (metadata, login, ACS)
* OIDC login and callback flow
* Unified JIT provisioning service
* Domain-based login router
* Group and wildcard role mapping

== Upgrade Notice ==

= 1.8.4 =
Maintenance release with automated release checks and profile badge output hardening. No database migration required.

= 1.8.3 =
PII leakage hardening changes login behavior: public passkey login requires discoverable/resident credentials. Users with non-discoverable credentials must enroll a resident passkey or use their permitted password/SSO alternative. Local and break-glass accounts on SSO-mapped domains must select "Use local password or passkey". No database migration required. Restrict access to and clean up older federation logs under your retention policy.

= 1.8.2 =
Release metadata update only. No manual migration required.

= 1.8.1 =
Compatibility and federation hardening update. Review OIDC provider settings after upgrade if you want to use Discovery/readiness checks or configure the End Session Endpoint. No manual database migration required.

= 1.8.0 =
Adds enterprise IAM hardening surfaces: private-content resolution improvements, passkey provenance inventory, employee passkey self-enrollment, high-risk action step-up, durable audit logging, and the IAM posture dashboard. Database schema upgrades create an audit events table automatically on activation/runtime upgrade.

= 1.7.0 =
Internal architecture refactor across three phases: pure logic extraction, interface/adapter seams, and frontend/federation restructuring. No user-facing behaviour changes, no database schema changes, and no configuration migration required.

= 1.6.0 =
Adds Multisite governance controls, private-content access gating for private posts and pages, wp-admin IAM visibility, and a read-only WP-CLI operator surface. Review Network Admin defaults and per-site private-content gate settings after upgrade. No database schema changes.

= 1.5.3 =
Packaging and release hardening update. Runtime vendor dependencies needed by passkeys are preserved in release zips, and the release workflow now verifies packaged artifacts before upload.

= 1.5.2 =
Release packaging and metadata alignment update. PHP 8.3+ is now the declared minimum, and Composer resolution is pinned to PHP 8.3 to keep release builds compatible.

= 1.5.1 =
Security and Multisite hardening release. Review the SCIM Deprovision Steward setting on each site before enabling automated delete flows, especially on Multisite. No database schema changes.

= 1.5.0 =
Adds identity governance controls: SSO-only account lockdown, email change protection, session expiry auto re-auth, and Force Sign-In Mode. No database changes. Existing IdP configurations are unaffected; the new `force_reauth` field defaults to false.

= 1.4.0 =
Adds custom attribute mapping per IdP. No breaking changes.

= 1.0.0 =
Initial release of Enterprise Auth with passkeys, SAML, and OIDC support.
