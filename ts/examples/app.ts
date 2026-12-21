import { createServer } from 'node:http';
import { clientSecret, discover } from '@eleven-am/isis-sdk';
import { toNodeHandler } from '@eleven-am/isis-sdk/node';

const origin = requiredEnv('APP_PUBLIC_ORIGIN');
const issuer = await discover(requiredEnv('ISIS_ISSUER'));
const app = issuer.app({
  clientId: requiredEnv('APP_CLIENT_ID'),
  auth: clientSecret(requiredEnv('APP_CLIENT_SECRET')),
  redirectUrl: `${origin}/callback`,
  scopes: ['profile', 'email', 'offline_access'],
  stateKey: decodeStateKey(requiredEnv('APP_STATE_KEY')),
});

const endSessions = app.backChannelLogout((notice) => {
  console.log(`end sessions for subject=${notice.subject ?? ''} sid=${notice.sessionId ?? ''}`);
});

async function handle(request: Request): Promise<Response> {
  const { pathname } = new URL(request.url);
  if (pathname === '/login') {
    const headers = new Headers();
    headers.set('location', await app.signIn(headers, { returnTo: '/' }));
    return new Response(null, { status: 302, headers });
  }
  if (pathname === '/callback') {
    return complete(request);
  }
  if (pathname === '/backchannel-logout') {
    return endSessions(request);
  }
  return new Response('not found', { status: 404 });
}

async function complete(request: Request): Promise<Response> {
  const headers = new Headers({ 'content-type': 'text/plain; charset=utf-8' });
  try {
    const signedIn = await app.complete(request, headers);
    const email = signedIn.caller.person?.email ?? 'unknown';
    return new Response(
      `signed in as ${signedIn.caller.subject} (session ${signedIn.sessionId})\nemail ${email}\n`,
      { headers },
    );
  } catch {
    return new Response('sign-in failed', { status: 401, headers });
  }
}

function decodeStateKey(encoded: string): Uint8Array {
  const key = Buffer.from(encoded, 'base64');
  if (key.length !== 32) {
    throw new Error('APP_STATE_KEY must decode to exactly 32 bytes');
  }
  return new Uint8Array(key);
}

function requiredEnv(name: string): string {
  const value = process.env[name];
  if (value === undefined || value === '') {
    throw new Error(`${name} is required`);
  }
  return value;
}

createServer(toNodeHandler(handle, { origin })).listen(8080);
