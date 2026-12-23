import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, test } from 'vitest';
import {
  clientSecret,
  createIssuer,
  IsisError,
  PROFILE_ISIS,
  requireScope,
  standardProfile,
  SubjectMismatchError,
} from '../src/index.js';
import type { Caller, IssuerMetadata, Profile, ServiceConfig } from '../src/index.js';
import { STATE_KEY } from './appworld.js';
import { bearerRequest, RESOURCE_URI } from './helpers.js';

const DIRECTORY = join(import.meta.dirname, '..', '..', 'spec', 'profiles', 'v1');
const HOST = 'https://idp.example.test';
const KEYS_URI = `${HOST}/jwks`;
const SUBJECT_TOKEN = 'subject-token-1';

type ClaimSet = 'isis' | 'standard';

interface ProfileSpec {
  readonly claimSet: ClaimSet;
  readonly algorithms?: string[];
  readonly accessTokenTypes: string[];
  readonly groupsClaim: string[];
  readonly audience: string;
  readonly issuer: string;
}

interface TokenResponseCase {
  readonly name: string;
  readonly tokenType?: string;
  readonly expected: string;
  readonly normalised?: string;
}

interface TokenRequestCase {
  readonly name: string;
  readonly claimSet: ClaimSet;
  readonly grant: 'client_credentials' | 'token_exchange';
  readonly resource: string;
  readonly scopes?: string[];
  readonly omitResource: boolean;
  readonly tokenParameters?: Record<string, string>;
  readonly expected: { form?: Record<string, string>; error?: string };
}

interface SignedCase {
  readonly name: string;
  readonly profile: string;
  readonly verifyAt: number;
  readonly expected: string;
}

interface RefreshCase extends SignedCase {
  readonly expectedSubject: string;
  readonly idToken?: string;
  readonly accessToken?: string;
}

interface LogoutCase extends SignedCase {
  readonly token: string;
}

interface ChallengeCase {
  readonly name: string;
  readonly requirements: string[][];
  readonly granted: string[];
  readonly expected: { status: number; scope: string };
}

function read(name: string): unknown {
  return JSON.parse(readFileSync(join(DIRECTORY, name), 'utf8'));
}

const specs = read('profiles.json') as Record<string, ProfileSpec>;
const keys = readFileSync(join(DIRECTORY, 'jwks.json'), 'utf8');

function claimSetProfile(claimSet: ClaimSet): Profile {
  return claimSet === 'isis' ? PROFILE_ISIS : standardProfile({});
}

function specProfile(spec: ProfileSpec): Profile {
  if (spec.claimSet === 'isis') {
    return PROFILE_ISIS;
  }
  return standardProfile({
    ...(spec.algorithms === undefined ? {} : { algorithms: spec.algorithms }),
    accessTokenTypes: spec.accessTokenTypes,
    groupsClaim: spec.groupsClaim,
  });
}

interface World {
  readonly profile: Profile;
  readonly metadata?: Partial<IssuerMetadata>;
  readonly verifyAt?: number;
  readonly answer?: (form: URLSearchParams) => object;
}

function issuerOf({ profile, metadata, verifyAt, answer }: World) {
  const fetch = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const request = new Request(input, init);
    if (request.url === KEYS_URI) {
      return new Response(keys, { headers: { 'content-type': 'application/json' } });
    }
    return Response.json(answer?.(new URLSearchParams(await request.text())) ?? {});
  };
  return createIssuer(
    {
      issuer: HOST,
      jwksUri: KEYS_URI,
      tokenEndpoint: `${HOST}/token`,
      authorizationEndpoint: `${HOST}/authorize`,
      ...metadata,
    },
    {
      profile,
      fetch,
      ...(verifyAt === undefined ? {} : { now: () => new Date(verifyAt * 1000) }),
    },
  );
}

function appOf(entry: SignedCase, answer?: () => object) {
  const spec = specs[entry.profile] as ProfileSpec;
  return issuerOf({
    profile: specProfile(spec),
    metadata: { issuer: spec.issuer },
    verifyAt: entry.verifyAt,
    ...(answer === undefined ? {} : { answer }),
  }).app({
    clientId: spec.audience,
    auth: clientSecret('secret'),
    redirectUrl: 'https://app.example.test/callback',
    stateKey: STATE_KEY,
  });
}

function reasonOf(failure: unknown): string {
  const { reason, code } = failure as { reason?: string; code?: string };
  return reason ?? code ?? String(failure);
}

describe('the token response vectors', () => {
  for (const entry of read('token-response.json') as TokenResponseCase[]) {
    test(entry.name, async () => {
      const issuer = issuerOf({
        profile: standardProfile({}),
        answer: () => ({
          access_token: 'access-1',
          ...(entry.tokenType === undefined ? {} : { token_type: entry.tokenType }),
        }),
      });
      const outcome = await issuer
        .service({ clientId: 'svc', auth: clientSecret('secret') })
        .tokenSource(RESOURCE_URI)
        .token()
        .then(
          (token) => ({ outcome: 'accepted', normalised: token.tokenType }),
          (failure: unknown) => ({
            outcome: reasonOf(failure),
            normalised: undefined,
          }),
        );
      expect(outcome).toEqual({ outcome: entry.expected, normalised: entry.normalised });
    });
  }
});

describe('the token request vectors', () => {
  for (const entry of read('token-request.json') as TokenRequestCase[]) {
    test(entry.name, async () => {
      let sent = new URLSearchParams();
      const issuer = issuerOf({
        profile: claimSetProfile(entry.claimSet),
        answer: (form) => {
          sent = form;
          return { access_token: 'access-1', token_type: 'Bearer' };
        },
      });
      const config: ServiceConfig = {
        clientId: 'svc',
        auth: clientSecret('secret'),
        ...(entry.omitResource ? { omitResource: true } : {}),
        ...(entry.tokenParameters === undefined ? {} : { tokenParameters: entry.tokenParameters }),
      };
      if (entry.expected.error !== undefined) {
        expect(() => issuer.service(config)).toThrow(IsisError);
        return;
      }
      const service = issuer.service(config);
      const scopes = entry.scopes ?? [];
      if (entry.grant === 'client_credentials') {
        await service.tokenSource(entry.resource, ...scopes).token();
      } else {
        await service.exchange(SUBJECT_TOKEN, entry.resource, ...scopes);
      }
      sent.delete('client_id');
      expect(Object.fromEntries(sent)).toEqual(entry.expected.form);
    });
  }
});

describe('the refresh vectors', () => {
  for (const entry of read('refresh.json') as RefreshCase[]) {
    test(entry.name, async () => {
      const app = appOf(entry, () => ({
        access_token: entry.accessToken ?? 'access-1',
        token_type: 'Bearer',
        ...(entry.idToken === undefined ? {} : { id_token: entry.idToken }),
      }));
      const outcome = await app.refresh('refresh-1', entry.expectedSubject).then(
        (tokens) => {
          expect(Object.keys(tokens)).not.toContain('idToken');
          return 'accepted';
        },
        (failure: unknown) =>
          failure instanceof SubjectMismatchError ? 'subject_mismatch' : reasonOf(failure),
      );
      expect(outcome).toBe(entry.expected);
    });
  }
});

describe('the challenge vectors', () => {
  for (const entry of read('challenges.json') as ChallengeCase[]) {
    test(entry.name, () => {
      const resource = issuerOf({ profile: PROFILE_ISIS }).resource({ uri: RESOURCE_URI });
      const caller: Caller = {
        claims: {},
        subject: 'user-1',
        kind: 'user',
        credential: 'oauth',
        scopes: entry.granted,
        groups: [],
        groupsStated: false,
      };
      const refusal = resource.authorize(
        caller,
        entry.requirements.map((scopes) => requireScope(...scopes)),
        bearerRequest('token'),
      );
      const challenge = [refusal?.headers['www-authenticate'] ?? []].flat().join(', ');
      expect({
        status: refusal?.status ?? 200,
        scope: /scope="([^"]*)"/.exec(challenge)?.[1] ?? '',
      }).toEqual(entry.expected);
    });
  }
});

describe('the logout vectors', () => {
  for (const entry of read('logout.json') as LogoutCase[]) {
    test(entry.name, async () => {
      const response = await appOf(entry).backChannelLogout(() => undefined)(
        new Request('https://app.example.test/logout', {
          method: 'POST',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({ logout_token: entry.token }).toString(),
        }),
      );
      expect(response.status).toBe(entry.expected === 'accepted' ? 200 : 400);
    });
  }
});
