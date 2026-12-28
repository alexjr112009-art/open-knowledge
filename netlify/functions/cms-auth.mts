// GitHub sign-in for the article editor at /admin (Decap CMS).
//
// The editor opens /api/cms/auth in a popup. That redirects to GitHub, GitHub
// sends the person back to /api/cms/callback, and the popup passes the access
// token to the editor window that opened it.
//
// Needs a GitHub OAuth app whose callback URL is <site>/api/cms/callback, with
// its credentials in GITHUB_OAUTH_CLIENT_ID and GITHUB_OAUTH_CLIENT_SECRET.
import { randomBytes, timingSafeEqual } from 'node:crypto'

const CALLBACK_PATH = '/api/cms/callback'
const STATE_COOKIE = '__Host-cms-oauth-state'
const ALLOWED_SCOPES = ['public_repo', 'repo']

type Result = { token: string; provider: 'github' } | { message: string }

export default async (req: Request) => {
  const url = new URL(req.url)
  const clientId = process.env.GITHUB_OAUTH_CLIENT_ID
  const clientSecret = process.env.GITHUB_OAUTH_CLIENT_SECRET

  if (!clientId || !clientSecret) {
    return popupPage({ message: 'GitHub sign-in is not set up for this site yet.' }, 500)
  }

  const redirectUri = `${url.origin}${CALLBACK_PATH}`
  return url.pathname === CALLBACK_PATH
    ? finishSignIn(req, url, { clientId, clientSecret, redirectUri })
    : startSignIn(url, clientId, redirectUri)
}

function startSignIn(url: URL, clientId: string, redirectUri: string) {
  const requested = url.searchParams.get('scope') ?? ''
  const state = randomBytes(32).toString('hex')

  const authorize = new URL('https://github.com/login/oauth/authorize')
  authorize.searchParams.set('client_id', clientId)
  authorize.searchParams.set('redirect_uri', redirectUri)
  authorize.searchParams.set('scope', ALLOWED_SCOPES.includes(requested) ? requested : ALLOWED_SCOPES[0])
  authorize.searchParams.set('state', state)

  return new Response(null, {
    status: 302,
    headers: {
      Location: authorize.href,
      'Set-Cookie': stateCookie(state, 600),
      'Cache-Control': 'no-store',
    },
  })
}

async function finishSignIn(
  req: Request,
  url: URL,
  app: { clientId: string; clientSecret: string; redirectUri: string },
) {
  // The state must match the cookie set by this browser, so nobody can be
  // signed in with a link that someone else prepared.
  if (!sameValue(url.searchParams.get('state'), readCookie(req, STATE_COOKIE))) {
    return popupPage({ message: 'This sign-in link expired. Close this window and try again.' }, 400)
  }

  const code = url.searchParams.get('code')
  if (!code) {
    const denied = url.searchParams.get('error') === 'access_denied'
    return popupPage(
      { message: denied ? 'GitHub sign-in was cancelled.' : 'GitHub did not complete the sign-in.' },
      400,
    )
  }

  try {
    const response = await fetch('https://github.com/login/oauth/access_token', {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_id: app.clientId,
        client_secret: app.clientSecret,
        code,
        redirect_uri: app.redirectUri,
      }),
      signal: AbortSignal.timeout(8000),
    })
    // GitHub reports failures as 200 responses with an `error` field.
    const data = (await response.json()) as { access_token?: string; error?: string }
    if (data.access_token) {
      return popupPage({ token: data.access_token, provider: 'github' })
    }
    console.error('GitHub token exchange failed:', response.status, data.error)
  } catch (error) {
    console.error('GitHub token exchange failed:', error instanceof Error ? error.message : error)
  }
  return popupPage({ message: 'GitHub did not accept the sign-in. Close this window and try again.' }, 502)
}

function popupPage(result: Result, status = 200) {
  const nonce = randomBytes(16).toString('base64')
  const outcome = 'token' in result ? 'success' : 'error'
  const text = 'token' in result ? 'Signed in. Returning to the editor…' : result.message
  const message = `authorization:github:${outcome}:${JSON.stringify(result)}`

  // The editor answers "authorizing:github" before it accepts a result. The
  // result goes only to a window on this same site.
  const html = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Editor sign-in</title></head>
<body>
<p id="status">${text}</p>
<script nonce="${nonce}">
const message = ${JSON.stringify(message).replace(/</g, '\\u003c')};
window.addEventListener('message', (event) => {
  if (event.source !== window.opener || event.data !== 'authorizing:github') return;
  if (event.origin !== location.origin) {
    document.getElementById('status').textContent = 'Sign-in only works from ' + location.origin + '/admin/. Open the editor there and try again.';
    return;
  }
  window.opener.postMessage(message, location.origin);
});
if (window.opener) window.opener.postMessage('authorizing:github', '*');
</script>
</body>
</html>`

  return new Response(html, {
    status,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Security-Policy': `default-src 'none'; script-src 'nonce-${nonce}'; base-uri 'none'; frame-ancestors 'none'`,
      'Referrer-Policy': 'no-referrer',
      'Cache-Control': 'no-store',
      'Set-Cookie': stateCookie('', 0),
    },
  })
}

function stateCookie(value: string, maxAge: number) {
  // Lax, not Strict: the browser has to send it when GitHub redirects back.
  return `${STATE_COOKIE}=${value}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Lax`
}

function readCookie(req: Request, name: string) {
  const cookies = (req.headers.get('cookie') ?? '').split(';').map((part) => part.trim())
  return cookies.find((part) => part.startsWith(`${name}=`))?.slice(name.length + 1) ?? null
}

function sameValue(a: string | null, b: string | null) {
  if (!a || !b) return false
  const left = Buffer.from(a)
  const right = Buffer.from(b)
  return left.length === right.length && timingSafeEqual(left, right)
}

// Netlify reads this without running the file, so the paths must be literals.
export const config = {
  path: ['/api/cms/auth', '/api/cms/callback'],
  method: 'GET',
}
