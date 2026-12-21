import type { Credential } from './caller.js';
import { canonicalOrigin } from './address.js';
import { InvalidTokenError, IsisError } from './errors.js';
import type { ClaimPath } from './groups.js';

export const TYPE_ASSERTION = 'isis-assertion+jwt';
export const TYPE_ACCESS_TOKEN = 'at+jwt';
export const TYPE_LOGOUT_TOKEN = 'logout+jwt';
export const ASSERTION_HEADER = 'x-isis-assertion';
export const GENERIC_JWT_TYPE = 'JWT';

const DEFAULT_ALGORITHMS: readonly string[] = ['RS256', 'ES256', 'EdDSA'];
const ACCEPTED_ALGORITHMS: readonly string[] = [
  'RS256',
  'RS384',
  'RS512',
  'PS256',
  'PS384',
  'PS512',
  'ES256',
  'ES384',
  'ES512',
  'EdDSA',
];
const DEFAULT_GROUPS_PATH: ClaimPath = ['groups'];
const MEDIA_TYPE_PREFIX = 'application/';

export interface AssertionSettings {
  readonly type: string;
  readonly header: string;
}

interface ProfileSettings {
  readonly name: 'isis' | 'standard';
  readonly algorithms: readonly string[];
  readonly accessTokenType: string;
  readonly assertion: AssertionSettings | undefined;
  readonly groupsPath: ClaimPath;
  readonly gateCredential: Credential | undefined;
}

export interface StandardProfileConfig {
  readonly algorithms?: readonly string[];
  readonly accessTokenType: string;
  readonly assertionType?: string;
  readonly assertionHeader?: string;
  readonly groupsClaim?: ClaimPath;
}

const SEAL = Symbol('isis.profile');

export class Profile {
  readonly #settings: ProfileSettings;

  private constructor(seal: symbol, settings: ProfileSettings) {
    if (seal !== SEAL) {
      throw new IsisError('isis: a profile comes from PROFILE_ISIS or standardProfile');
    }
    this.#settings = settings;
    Object.freeze(this);
  }

  static isis(): Profile {
    return new Profile(SEAL, {
      name: 'isis',
      algorithms: Object.freeze(['RS256']),
      accessTokenType: TYPE_ACCESS_TOKEN,
      assertion: Object.freeze({ type: TYPE_ASSERTION, header: ASSERTION_HEADER }),
      groupsPath: DEFAULT_GROUPS_PATH,
      gateCredential: undefined,
    });
  }

  static standard(config: StandardProfileConfig): Profile {
    const groupsPath = config.groupsClaim ?? DEFAULT_GROUPS_PATH;
    if (groupsPath.length === 0 || groupsPath.some((segment) => segment === '')) {
      throw new IsisError('isis: groupsClaim needs at least one non-empty path segment');
    }
    return new Profile(SEAL, {
      name: 'standard',
      algorithms: standardAlgorithms(config.algorithms ?? DEFAULT_ALGORITHMS),
      accessTokenType: requireText(config.accessTokenType, 'accessTokenType'),
      assertion: assertionSettings(config),
      groupsPath: Object.freeze([...groupsPath]),
      gateCredential: 'session',
    });
  }

  get name(): 'isis' | 'standard' {
    return this.#settings.name;
  }

  get algorithms(): readonly string[] {
    return this.#settings.algorithms;
  }

  get accessTokenType(): string {
    return this.#settings.accessTokenType;
  }

  get assertion(): AssertionSettings | undefined {
    return this.#settings.assertion;
  }

  get groupsPath(): ClaimPath {
    return this.#settings.groupsPath;
  }

  get gateCredential(): Credential | undefined {
    return this.#settings.gateCredential;
  }

  typeMatches(expected: string, declared: unknown): boolean {
    if (this.name === 'isis') {
      return declared === expected;
    }
    if (
      (declared === undefined || declared === null) &&
      mediaType(expected) === mediaType(GENERIC_JWT_TYPE)
    ) {
      return true;
    }
    const declaredType = mediaType(declared);
    return declaredType !== undefined && declaredType === mediaType(expected);
  }

  requiresSessionId(): boolean {
    return this.name === 'isis';
  }

  requireAssertion(): AssertionSettings {
    if (this.assertion === undefined) {
      throw new IsisError(
        'isis: the profile has no assertion settings; set assertionType and assertionHeader',
      );
    }
    return this.assertion;
  }

  gateAudience(audience: string): string {
    if (audience === '') {
      throw new IsisError('isis: a gate needs the audience its assertions carry');
    }
    return this.name === 'isis' ? canonicalOrigin(audience) : audience;
  }

  checkIntrospectionIssuer(declared: string | null | undefined, expected: string): void {
    const mayOmit = this.name === 'standard' && (declared === undefined || declared === null);
    if (!mayOmit && declared !== expected) {
      throw new InvalidTokenError('wrong_iss');
    }
  }
}

export const PROFILE_ISIS: Profile = Profile.isis();

export function standardProfile(config: StandardProfileConfig): Profile {
  return Profile.standard(config);
}

function mediaType(value: unknown): string | undefined {
  if (typeof value !== 'string') {
    return undefined;
  }
  const lowered = value.toLowerCase();
  return lowered.startsWith(MEDIA_TYPE_PREFIX) ? lowered.slice(MEDIA_TYPE_PREFIX.length) : lowered;
}

function standardAlgorithms(requested: readonly string[]): readonly string[] {
  if (requested.length === 0) {
    throw new IsisError('isis: algorithms must not be empty');
  }
  for (const algorithm of requested) {
    if (!ACCEPTED_ALGORITHMS.includes(algorithm)) {
      throw new IsisError(`isis: algorithm ${algorithm} is not an accepted asymmetric algorithm`);
    }
  }
  return Object.freeze([...requested]);
}

function assertionSettings(config: StandardProfileConfig): AssertionSettings | undefined {
  const { assertionType, assertionHeader } = config;
  if (assertionType === undefined && assertionHeader === undefined) {
    return undefined;
  }
  if (assertionType === undefined || assertionHeader === undefined) {
    throw new IsisError('isis: assertionType and assertionHeader are set together');
  }
  return Object.freeze({
    type: requireText(assertionType, 'assertionType'),
    header: requireText(assertionHeader, 'assertionHeader'),
  });
}

function requireText(value: string, name: string): string {
  if (value.trim() === '') {
    throw new IsisError(`isis: ${name} must not be empty`);
  }
  return value;
}
