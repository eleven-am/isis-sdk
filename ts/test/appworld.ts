import { clientSecret } from '../src/index.js';
import type { App, DiscoverOptions, Issuer, SignedIn, SignInOptions } from '../src/index.js';
import { FakeIssuer } from '../src/testing/index.js';
import type { FakeIssuerOptions, FakeLogin } from '../src/testing/index.js';

export const REDIRECT_URL = 'https://app.example.com/callback';
export const FLOW_COOKIE = '__Host-isis_flow';
export const STATE_KEY = Uint8Array.from({ length: 32 }, (_, index) => index + 1);

export const ada: FakeLogin = {
  subject: 'user-1',
  sessionId: 'sid-1',
  email: 'ada@example.com',
  emailVerified: true,
  name: 'Ada Lovelace',
  givenName: 'Ada',
  familyName: 'Lovelace',
  groups: ['staff'],
};

export class ManualClock {
  #current: number;

  constructor(start = Date.now()) {
    this.#current = start;
  }

  readonly now = (): Date => new Date(this.#current);

  advance(milliseconds: number): void {
    this.#current += milliseconds;
  }
}

export interface AppWorld {
  readonly fake: FakeIssuer;
  readonly issuer: Issuer;
  readonly app: App;
}

export async function newAppWorld(
  options: FakeIssuerOptions = {},
  connection: DiscoverOptions = {},
): Promise<AppWorld> {
  const fake = await FakeIssuer.create(options);
  fake.registerClient({ id: 'web', secret: 's3cret', redirectUri: REDIRECT_URL });
  const issuer = await fake.connect(connection);
  return { fake, issuer, app: issuer.app(webConfig()) };
}

export function webConfig() {
  return {
    clientId: 'web',
    auth: clientSecret('s3cret'),
    redirectUrl: REDIRECT_URL,
    scopes: ['profile', 'email', 'groups', 'offline_access'],
    stateKey: STATE_KEY,
  };
}

export interface StartedSignIn {
  readonly location: string;
  readonly setCookie: string;
  readonly cookie: string;
}

export async function startSignIn(app: App, options: SignInOptions = {}): Promise<StartedSignIn> {
  const headers = new Headers();
  const location = await app.signIn(headers, options);
  const setCookie = headers.get('set-cookie') ?? '';
  return { location, setCookie, cookie: cookieValue(setCookie) };
}

export function cookieValue(setCookie: string): string {
  return setCookie.slice(setCookie.indexOf('=') + 1, setCookie.indexOf(';'));
}

export function callbackFor(target: string, cookie: string | undefined): Request {
  const headers = cookie === undefined ? {} : { cookie: `${FLOW_COOKIE}=${cookie}` };
  return new Request(target, { headers });
}

export function completeSignIn(
  world: AppWorld,
  target: string,
  cookie: string | undefined,
  headers = new Headers(),
): Promise<SignedIn> {
  return world.app.complete(callbackFor(target, cookie), headers);
}

export function tampered(target: string, change: (query: URLSearchParams) => void): string {
  const url = new URL(target);
  change(url.searchParams);
  return url.toString();
}
