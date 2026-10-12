const path = require( 'path' );
const { test, expect } = require( '@playwright/test' );

test( 'explicit local login preserves access without sending email in passkey URLs', async ( { page } ) => {
	await page.setContent( `
		<form id="loginform">
			<label for="user_login">Username</label>
			<input id="user_login">
			<div class="user-pass-wrap"><input id="user_pass" type="password"></div>
			<p class="forgetmenot"><input type="checkbox"></p>
			<p class="submit"><button type="submit">Log In</button></p>
			<div id="ea-step-continue">
				<button type="button" id="ea-route-btn">Continue</button>
				<p id="ea-route-status"></p>
				<button type="button" id="ea-local-login-btn">Use local password or passkey</button>
			</div>
			<div id="ea-step-passkey"><button type="button" id="ea-passkey-login-btn">Log in with Passkey</button><p id="ea-passkey-status"></p></div>
			<p id="ea-back-link"><a href="#" id="ea-back-btn">Use a different account</a></p>
		</form>
	` );
	await page.evaluate( () => {
		window.eaPasskeyLogin = { restUrl: 'https://example.test/wp-json/enterprise-auth/v1/', nonce: 'synthetic-nonce' };
		window.PublicKeyCredential = function () {};
		window.privacyRequests = [];
		window.fetch = async ( url ) => {
			window.privacyRequests.push( url );
			return {
				json: async () => ( {
					challenge: 'c3ludGhldGljLWNoYWxsZW5nZQ',
					rpId: 'example.test',
					timeout: 60000,
					userVerification: 'required',
					allowCredentials: [],
					session_key: 'synthetic-session',
				} ),
			};
		};
		Object.defineProperty( navigator, 'credentials', {
			value: {
				get: async ( { publicKey } ) => {
					window.privacyOptions = {
						allowCredentials: publicKey.allowCredentials,
						userVerification: publicKey.userVerification,
					};
					throw new DOMException( 'Cancelled', 'NotAllowedError' );
				},
			},
			configurable: true,
		} );
	} );
	await page.addScriptTag( { path: path.resolve( __dirname, '../../..', 'build/passkey-login.js' ) } );
	await page.evaluate( () => document.dispatchEvent( new Event( 'DOMContentLoaded' ) ) );

	await expect( page.locator( '#user_pass' ) ).toBeHidden();
	await page.locator( '#user_login' ).fill( 'local@mapped.test' );
	await page.locator( '#ea-local-login-btn' ).click();
	await expect( page.locator( '#user_pass' ) ).toBeVisible();
	await expect( page.locator( '#user_login' ) ).toHaveValue( 'local@mapped.test' );
	expect( await page.evaluate( () => window.privacyRequests ) ).toEqual( [] );

	await page.locator( '#ea-passkey-login-btn' ).click();
	await expect( page.locator( '#ea-passkey-status' ) ).toContainText( 'cancelled' );
	expect( await page.evaluate( () => window.privacyRequests ) ).toEqual( [
		'https://example.test/wp-json/enterprise-auth/v1/passkeys/login',
	] );
	expect( await page.evaluate( () => window.privacyOptions ) ).toEqual( { userVerification: 'required' } );

	await page.locator( '#ea-back-btn' ).click();
	await expect( page.locator( '#user_pass' ) ).toBeHidden();
	await expect( page.locator( '#ea-local-login-btn' ) ).toBeVisible();
} );
