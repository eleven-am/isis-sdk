import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, test } from 'vitest';
import {
  clientSecret,
  createIssuer,
  OAuthError,
  PROFILE_ISIS,
  ReservedParameterError,
  standardProfile,
  SubjectMismatchError,
} from '../src/index.js';
import type { App, FetchLike, Profile, UserInfo } from '../src/index.js';
import { STATE_KEY } from './appworld.js';

const DIRECTORY = join(import.meta.dirname, '..', '..', 'spec', 'profiles', 'v1');
const ISSUER = 'https://idp.example.test';
const REDIRECT_URL = 'https://app.example.test/callback';
const USERINFO_ENDPOINT = 'https://idp.example.test/userinfo';
const ACCESS_TOKEN = 'access-1';

interface ProfileSpec {
  readonly claimSet: 'isis' | 'standard';
  readonly accessTokenTypes: string[];
  readonly groupsClaim: string[];
  readonly issuer: string;
}

interface AuthorizationCase {
  readonly name: string;
  readonly claimSet: 'isis' | 'standard';
  readonly authorizationEndpoint: string;
  readonly endSessionEndpoint: string;
  readonly parameters?: Record<string, string>;
  readonly signOut: { idToken: string; postLogoutRedirect: string; state: string };
  readonly expected: {
    authorizationQuery?: Record<string, string>;
    endSessionQuery?: Record<string, string>;
    error?: 'reserved_parameter';
  };
}

interface UserInfoCase {
  readonly name: string;
  readonly profile: string;
  readonly expectedSubject: string;
  readonly status: number;
  readonly contentType: string;
  readonly wwwAuthenticate?: string;
  readonly body: string;
  readonly expected: {
    subject?: string;
    person?: Record<string, unknown>;
    groups?: string[];
    groupsStated?: boolean;
    error?: string;
  };
}

function read(name: string): unknown {
  return JSON.parse(readFileSync(join(DIRECTORY, name), 'utf8'));
}

const specs = read('profiles.json') as Record<string, ProfileSpec>;

function profileOf(spec: Pick<ProfileSpec, 'claimSet'> & Partial<ProfileSpec>): Profile {
  if (spec.claimSet === 'isis') {
    return PROFILE_ISIS;
  }
  return standardProfile({
    ...(spec.accessTokenTypes === undefined ? {} : { accessTokenTypes: spec.accessTokenTypes }),
    ...(spec.groupsClaim === undefined ? {} : { groupsClaim: spec.groupsClaim }),
  });
}

function appFor(
  issuer: string,
  profile: Profile,
  endpoints: {
    authorizationEndpoint: string;
    endSessionEndpoint?: string;
    userInfoEndpoint?: string;
  },
  fetch: FetchLike,
): App {
  return createIssuer(
    {
      issuer,
      jwksUri: `${ISSUER}/jwks`,
      tokenEndpoint: `${ISSUER}/token`,
      ...endpoints,
    },
    { profile, fetch },
  ).app({
    clientId: 'web',
    auth: clientSecret('secret'),
    redirectUrl: REDIRECT_URL,
    stateKey: STATE_KEY,
  });
}

const offline: FetchLike = () => Promise.reject(new TypeError('no network'));

function expectQuery(location: string, wanted: Record<string, string>): void {
  const query = new URL(location).searchParams;
  for (const name of query.keys()) {
    expect(query.getAll(name), name).toHaveLength(1);
  }
  for (const [name, value] of Object.entries(wanted)) {
    expect(query.get(name), name).toBe(value);
  }
}

describe('authorization vectors', () => {
  for (const entry of read('authorization.json') as AuthorizationCase[]) {
    test(entry.name, async () => {
      const app = appFor(ISSUER, profileOf(entry), entry, offline);
      const headers = new Headers();
      const signIn = app.signIn(
        headers,
        entry.parameters === undefined ? {} : { parameters: entry.parameters },
      );
      if (entry.expected.error !== undefined) {
        await expect(signIn).rejects.toBeInstanceOf(ReservedParameterError);
        expect(headers.has('set-cookie')).toBe(false);
        return;
      }
      expectQuery(await signIn, entry.expected.authorizationQuery ?? {});
      const { idToken, postLogoutRedirect, state } = entry.signOut;
      expectQuery(
        app.signOutUrl(idToken, postLogoutRedirect, state),
        entry.expected.endSessionQuery ?? {},
      );
    });
  }
});

function described(info: UserInfo): UserInfoCase['expected'] {
  const { person } = info;
  return {
    subject: info.subject,
    ...(person === undefined
      ? {}
      : {
          person: {
            email: person.email ?? '',
            emailVerified: person.emailVerified,
            name: person.name ?? '',
            givenName: person.givenName ?? '',
            familyName: person.familyName ?? '',
            picture: person.picture ?? '',
          },
        }),
    groups: [...info.groups],
    groupsStated: info.groupsStated,
  };
}

describe('userinfo vectors', () => {
  for (const entry of read('userinfo.json') as UserInfoCase[]) {
    test(entry.name, async () => {
      const spec = specs[entry.profile] as ProfileSpec;
      const fetch: FetchLike = (input, init) => {
        const request = new Request(input, init);
        expect(request.method).toBe('GET');
        expect(request.url).toBe(USERINFO_ENDPOINT);
        expect(request.headers.get('authorization')).toBe(`Bearer ${ACCESS_TOKEN}`);
        return Promise.resolve(
          new Response(entry.body, {
            status: entry.status,
            headers: {
              'content-type': entry.contentType,
              ...(entry.wwwAuthenticate === undefined
                ? {}
                : { 'www-authenticate': entry.wwwAuthenticate }),
            },
          }),
        );
      };
      const app = appFor(
        spec.issuer,
        profileOf(spec),
        {
          authorizationEndpoint: `${ISSUER}/authorize`,
          userInfoEndpoint: USERINFO_ENDPOINT,
        },
        fetch,
      );
      const outcome = app.userInfo(ACCESS_TOKEN, entry.expectedSubject);
      if (entry.expected.error === 'subject_mismatch') {
        await expect(outcome).rejects.toBeInstanceOf(SubjectMismatchError);
        return;
      }
      if (entry.expected.error !== undefined) {
        const failure = await outcome.then(
          () => undefined,
          (error: unknown) => error,
        );
        expect(failure).toBeInstanceOf(OAuthError);
        expect((failure as OAuthError).code).toBe(entry.expected.error);
        return;
      }
      expect(described(await outcome)).toEqual(entry.expected);
    });
  }
});

describe('userinfo refusals without a challenge', () => {
  test.each([
    ['an OAuth error body', '{"error":"invalid_request"}', 'invalid_request'],
    ['an empty error code', '{"error":""}', 'invalid_response'],
    ['no OAuth error body', 'down', 'invalid_response'],
  ])('reports %s as %s', async (_name, body, code) => {
    const spec = Object.values(specs)[0] as ProfileSpec;
    const fetch: FetchLike = () => Promise.resolve(new Response(body, { status: 400 }));
    const app = appFor(
      spec.issuer,
      profileOf(spec),
      { authorizationEndpoint: `${ISSUER}/authorize`, userInfoEndpoint: USERINFO_ENDPOINT },
      fetch,
    );
    const failure = await app.userInfo(ACCESS_TOKEN, 'user-1').catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(OAuthError);
    expect(failure).toMatchObject({ code, status: 400 });
  });
});
