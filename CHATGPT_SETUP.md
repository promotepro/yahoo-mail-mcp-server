# Personal Yahoo Mail in ChatGPT

This fork keeps the original Yahoo IMAP operations and replaces the remote server with authenticated Streamable HTTP at `/mcp`. Local stdio is still supported. Do not use the original upstream SSE/OAuth setup instructions for remote hosting.

## Render

Create a Node web service on Render; Free is suitable for occasional use. Use `npm ci --omit=dev` for the build and `node server.js` for startup. The service uses the Render-assigned HTTPS URL and port.

Set these runtime environment variables in the Render dashboard, not in GitHub:

| Key | Value |
|---|---|
| TRANSPORT_MODE | http |
| NODE_ENV | production |
| OAUTH_CLIENT_ID | A random client identifier |
| OAUTH_CLIENT_SECRET | A random secret at least 32 characters |
| TOKEN_SIGNING_SECRET | A separate random secret at least 32 characters |
| OWNER_ACCESS_CODE | A third random secret at least 32 characters |
| YAHOO_EMAIL | The owner's Yahoo address |
| YAHOO_APP_PASSWORD | A Yahoo app-specific password, not the account password |

For hosted deployments outside Render, set PUBLIC_BASE_URL to the HTTPS origin. If ChatGPT displays a callback-specific OAuth redirect URI, set OAUTH_REDIRECT_URI to that exact URI and redeploy. Otherwise the documented stable ChatGPT callback is used. Never expose any of the secrets in a message or a repository.

## ChatGPT

In Plugins, add a custom MCP server with your own deployed HTTPS URL followed by /mcp. Choose OAuth and use the client ID and secret from the Render environment, then enter the separate owner access code on the authorization page. Install the connection and try listing folders first. Do not grant access to another person: this is a single-mailbox connector.

The free instance may sleep when idle. Signed short-lived access tokens and longer-lived refresh tokens remain usable across a restart, provided the signing secret is unchanged. Authorization codes are single-use and held in memory for at most two minutes. Rotating TOKEN_SIGNING_SECRET invalidates all previously issued tokens; revoke the Yahoo app password in Yahoo Account Security to terminate mailbox access.

Run `node --test remote-auth.test.js` to test the authorization logic.
