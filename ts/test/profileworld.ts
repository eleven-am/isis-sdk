import { expect } from 'vitest';
import { standardProfile } from '../src/index.js';
import type { Profile, StandardProfileConfig } from '../src/index.js';
import { FakeIssuer } from '../src/testing/index.js';
import type { FakeIssuerOptions } from '../src/testing/index.js';

export const POMERIUM_HEADER = 'x-pomerium-jwt-assertion';

export function pomerium(): Profile {
  return standardProfile({
    algorithms: ['ES256'],
    accessTokenTypes: ['JWT'],
    assertionType: 'JWT',
    assertionHeader: POMERIUM_HEADER,
  });
}

export function keycloak(overrides: Partial<StandardProfileConfig> = {}): Profile {
  return standardProfile({
    accessTokenTypes: ['JWT'],
    groupsClaim: ['realm_access', 'roles'],
    ...overrides,
  });
}

export async function connected(profile: Profile, options: FakeIssuerOptions = {}) {
  const fake = await FakeIssuer.create(options);
  const issuer = await fake.connect({ profile });
  return { fake, issuer };
}

export function expectReason(failure: Promise<unknown>, reason: string): Promise<void> {
  return expect(failure).rejects.toMatchObject({ reason });
}
