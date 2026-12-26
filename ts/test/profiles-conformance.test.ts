import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { decodeJwt } from 'jose';
import { describe, expect, test, vi } from 'vitest';
import {
  clientSecret,
  createIssuer,
  NonceMismatchError,
  PROFILE_ISIS,
  standardProfile,
} from '../src/index.js';
import type { Caller, Profile } from '../src/index.js';
import { groupsAt } from '../src/groups.js';
import { callbackFor, FLOW_COOKIE, STATE_KEY } from './appworld.js';

const sign = vi.hoisted(() => ({ nonce: '' }));

vi.mock('oauth4webapi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('oauth4webapi')>()),
  generateRandomNonce: () => sign.nonce,
}));

const DIRECTORY = join(import.meta.dirname, '..', '..', 'spec', 'profiles', 'v1');
const KEYS_URI = 'https://keys.example.test/jwks';
const TOKEN_ENDPOINT = 'https://idp.example.test/token';
const AUTHORIZATION_ENDPOINT = 'https://idp.example.test/authorize';
const REDIRECT_URL = 'https://app.example.test/callback';
const RESOURCE_URI = 'https://rs.example.test/api';

interface ProfileSpec {
  readonly claimSet: 'isis' | 'standard';
  readonly algorithms?: string[];
  readonly advertisedAlgorithms?: string[];
  readonly accessTokenTypes: string[];
  readonly assertionType: string;
  readonly assertionHeader: string;
  readonly groupsClaim: string[];
  readonly audience: string;
  readonly issuer: string;
}

interface Case {
  readonly name: string;
  readonly profile: string;
  readonly surface: 'access' | 'assertion' | 'id';
  readonly token: string;
  readonly nonce?: string;
  readonly verifyAt: number;
  readonly acrValues?: string[];
  readonly expected: { caller?: ExpectedCaller; sessionId?: string; error?: string };
}

interface ExpectedCaller {
  readonly subject: string;
  readonly kind: string;
  readonly credential: string;
  readonly clientId: string;
  readonly scopes: string[];
  readonly groups: string[];
  readonly groupsStated: boolean;
  readonly person: Record<string, unknown> | null;
  readonly service: Record<string, unknown> | null;
  readonly actor: string;
  readonly tokenId: string;
  readonly expires: number;
  readonly authTime: number;
  readonly acr: string;
  readonly amr?: string[];
}

interface ConfigurationCase {
  readonly name: string;
  readonly accessTokenTypes: string[];
  readonly outcome: 'accepted' | 'refused';
}

interface GroupsCase {
  readonly name: string;
  readonly claimSet: 'isis' | 'standard';
  readonly claims: Record<string, unknown>;
  readonly path: string[];
  readonly expected: { groups?: string[]; stated?: boolean; error?: string };
}

function read(name: string): unknown {
  return JSON.parse(readFileSync(join(DIRECTORY, name), 'utf8'));
}

const specs = read('profiles.json') as Record<string, ProfileSpec>;
const keys = readFileSync(join(DIRECTORY, 'jwks.json'), 'utf8');

function profileOf(spec: ProfileSpec): Profile {
  if (spec.claimSet === 'isis') {
    return PROFILE_ISIS;
  }
  return standardProfile({
    ...(spec.algorithms === undefined ? {} : { algorithms: spec.algorithms }),
    accessTokenTypes: spec.accessTokenTypes,
    groupsClaim: spec.groupsClaim,
    ...(spec.assertionType === '' ? {} : { assertionType: spec.assertionType }),
    ...(spec.assertionHeader === '' ? {} : { assertionHeader: spec.assertionHeader }),
  });
}

function connect(entry: Case, idToken?: string) {
  const spec = specs[entry.profile] as ProfileSpec;
  const fetch = (input: string | URL | Request): Promise<Response> => {
    const url = String(input instanceof Request ? input.url : input);
    if (url === KEYS_URI) {
      return Promise.resolve(
        new Response(keys, { headers: { 'content-type': 'application/json' } }),
      );
    }
    if (url === TOKEN_ENDPOINT && idToken !== undefined) {
      return Promise.resolve(
        Response.json({
          access_token: 'access-1',
          token_type: 'Bearer',
          expires_in: 3600,
          scope: 'openid',
          id_token: idToken,
        }),
      );
    }
    return Promise.resolve(new Response('not found', { status: 404 }));
  };
  return createIssuer(
    {
      issuer: spec.issuer,
      jwksUri: KEYS_URI,
      tokenEndpoint: TOKEN_ENDPOINT,
      authorizationEndpoint: AUTHORIZATION_ENDPOINT,
      ...(spec.advertisedAlgorithms === undefined
        ? {}
        : { signingAlgorithms: spec.advertisedAlgorithms }),
    },
    { profile: profileOf(spec), fetch, now: () => new Date(entry.verifyAt * 1000) },
  );
}

async function signedInOf(entry: Case): Promise<{ caller: Caller; sessionId: string }> {
  const spec = specs[entry.profile] as ProfileSpec;
  const app = connect(entry, entry.token).app({
    clientId: spec.audience,
    auth: clientSecret('secret'),
    redirectUrl: REDIRECT_URL,
    stateKey: STATE_KEY,
  });
  sign.nonce = entry.nonce ?? '';
  const started = new Headers();
  const location = new URL(
    await app.signIn(started, entry.acrValues === undefined ? {} : { acrValues: entry.acrValues }),
  );
  const cookie = (started.get('set-cookie') ?? '').split(';')[0]?.slice(FLOW_COOKIE.length + 1);
  const callback = new URL(REDIRECT_URL);
  callback.searchParams.set('code', 'code-1');
  callback.searchParams.set('state', location.searchParams.get('state') ?? '');
  const signedIn = await app.complete(callbackFor(callback.toString(), cookie), new Headers());
  return { caller: signedIn.caller, sessionId: signedIn.sessionId ?? '' };
}

async function callerOf(entry: Case): Promise<{ caller: Caller; sessionId: string }> {
  const spec = specs[entry.profile] as ProfileSpec;
  if (entry.surface === 'id') {
    return signedInOf(entry);
  }
  const issuer = connect(entry);
  if (entry.surface === 'assertion') {
    const caller = await issuer.gate(spec.audience).verify({
      method: 'GET',
      url: 'https://app.example.test/',
      headers: { [spec.assertionHeader]: entry.token },
    });
    return { caller, sessionId: '' };
  }
  const resource = issuer.resource({ uri: RESOURCE_URI, audience: spec.audience });
  const caller = await resource.verify(
    new Request(`${RESOURCE_URI}/things`, { headers: { authorization: `Bearer ${entry.token}` } }),
  );
  return { caller, sessionId: '' };
}

function seconds(moment: Date | undefined): number {
  return moment === undefined ? 0 : moment.getTime() / 1000;
}

function described(caller: Caller): ExpectedCaller {
  const { person, service } = caller;
  return {
    subject: caller.subject,
    kind: caller.kind,
    credential: caller.credential,
    clientId: caller.clientId ?? '',
    scopes: [...caller.scopes],
    groups: [...caller.groups],
    groupsStated: caller.groupsStated,
    person:
      person === undefined
        ? null
        : {
            email: person.email ?? '',
            emailVerified: person.emailVerified,
            name: person.name ?? '',
            givenName: person.givenName ?? '',
            familyName: person.familyName ?? '',
            picture: person.picture ?? '',
          },
    service:
      service === undefined
        ? null
        : { name: service.name ?? '', slug: service.slug ?? '', ownerId: service.ownerId ?? '' },
    actor: caller.actor ?? '',
    tokenId: caller.tokenId ?? '',
    expires: seconds(caller.expiresAt),
    authTime: seconds(caller.authTime),
    acr: caller.acr ?? '',
    amr: caller.amr === undefined ? undefined : [...caller.amr],
  };
}

function comparable(entry: Case, caller: ExpectedCaller): Partial<ExpectedCaller> {
  if (entry.surface !== 'id') {
    return caller;
  }
  return Object.fromEntries(
    Object.entries(caller).filter(([field]) => field !== 'clientId' && field !== 'expires'),
  );
}

function reasonOf(failure: unknown): string {
  if (failure instanceof NonceMismatchError) {
    return 'malformed';
  }
  return (failure as { reason?: string }).reason ?? String(failure);
}

describe('profile conformance', () => {
  describe('positive vectors decode to the expected callers', () => {
    for (const entry of read('positive.json') as Case[]) {
      test(entry.name, async () => {
        if (entry.surface === 'access' && 'cnf' in decodeJwt(entry.token)) {
          await expect(callerOf(entry)).rejects.toMatchObject({ reason: 'sender_constrained' });
          return;
        }
        const { caller, sessionId } = await callerOf(entry);
        const expected = entry.expected.caller as ExpectedCaller;
        expect(caller.claims).toEqual(decodeJwt(entry.token));
        expect(Object.isFrozen(caller.claims)).toBe(true);
        expect(comparable(entry, described(caller))).toEqual(comparable(entry, expected));
        if (entry.surface === 'id') {
          expect(sessionId).toBe(entry.expected.sessionId);
        }
      });
    }
  });

  describe('negative vectors fail with their named reason', () => {
    for (const entry of read('negative.json') as Case[]) {
      test(entry.name, async () => {
        const failure = await callerOf(entry).then(
          () => undefined,
          (error: unknown) => error,
        );
        expect(failure, 'the token must be refused').toBeDefined();
        expect(reasonOf(failure)).toBe(entry.expected.error);
      });
    }
  });

  describe('standard profile configuration', () => {
    for (const entry of read('configuration.json') as ConfigurationCase[]) {
      test(entry.name, () => {
        const build = () => standardProfile({ accessTokenTypes: entry.accessTokenTypes });
        if (entry.outcome === 'refused') {
          expect(build).toThrow(/accessTokenTypes/);
        } else {
          expect(build).not.toThrow();
        }
      });
    }
  });

  describe('groups are read from the claim path', () => {
    for (const entry of read('groups.json') as GroupsCase[]) {
      test(entry.name, () => {
        const outcome = (() => {
          try {
            return groupsAt(entry.claims, entry.path, entry.claimSet === 'standard');
          } catch (error) {
            return { error: reasonOf(error) };
          }
        })();
        expect(outcome).toEqual(entry.expected);
      });
    }
  });
});
