import { InvalidTokenError, IsisError } from './errors.js';
import { groupsAt } from './groups.js';
import type { Profile } from './profile.js';

export type SubjectKind = 'user' | 'service';
export type Credential = 'session' | 'user_key' | 'oauth';

export interface Person {
  readonly email?: string;
  readonly emailVerified: boolean;
  readonly name?: string;
  readonly givenName?: string;
  readonly familyName?: string;
  readonly picture?: string;
}

export interface Service {
  readonly name?: string;
  readonly slug?: string;
  readonly ownerId?: string;
}

export interface Caller {
  readonly subject: string;
  readonly kind: SubjectKind;
  readonly credential: Credential;
  readonly clientId?: string;
  readonly scopes: readonly string[];
  readonly groups: readonly string[];
  readonly groupsStated: boolean;
  readonly person?: Person;
  readonly service?: Service;
  readonly actor?: string;
  readonly tokenId?: string;
  readonly expiresAt?: Date;
  readonly authTime?: Date;
  /**
   * The latest moment a gate assertion allows the credential to be trusted without asking isis
   * again, from the `credential_exp` claim. isis sends it only in gate assertions; undefined means
   * unknown (an older isis, an access token, or a standard profile).
   */
  readonly credentialExpires?: Date;
  /** Live passkey confirmation, present only on an eligible verified Isis gate assertion. */
  readonly passkeyConfirmedAt?: Date;
  readonly acr?: string;
  /**
   * The `amr` claim: the RFC 8176 authentication method references of the sign-in, undefined when
   * the token carries none (access tokens and gate assertions do not). Use `acr` for decisions.
   */
  readonly amr?: readonly string[];
  readonly claims: Claims;
}

export function hasScope(caller: Caller, scope: string): boolean {
  return caller.scopes.includes(scope);
}

export function hasGroup(caller: Caller, name: string): boolean {
  return caller.groups.includes(name);
}

export type Claims = Readonly<Record<string, unknown>>;

const SUBJECT_KINDS: readonly SubjectKind[] = ['user', 'service'];
const CREDENTIALS: readonly Credential[] = ['session', 'user_key', 'oauth'];

function malformed(detail: string): InvalidTokenError {
  return new InvalidTokenError('malformed', detail);
}

function textClaim(claims: Claims, name: string): string | undefined {
  const value = claims[name];
  if (value === undefined || value === null) {
    return undefined;
  }
  if (typeof value !== 'string') {
    throw malformed(`${name} must be a string`);
  }
  return value === '' ? undefined : value;
}

/**
 * A profile claim (email, name, picture): read leniently, so a value that is not a string is
 * absent. Third-party issuers send these in shapes isis never does, and a profile field is not
 * worth refusing the whole token for.
 */
function profileClaim(claims: Claims, name: string): string | undefined {
  const value = claims[name];
  return typeof value === 'string' && value !== '' ? value : undefined;
}

function listClaim(claims: Claims, name: string): readonly string[] | undefined {
  const value = claims[name];
  if (value === undefined || value === null) {
    return undefined;
  }
  return stringList(value, `${name} must be a list of strings`);
}

function stringList(value: unknown, failure: string): string[] {
  if (!Array.isArray(value) || !value.every((item) => typeof item === 'string')) {
    throw malformed(failure);
  }
  return [...value];
}

function flagClaim(claims: Claims, name: string): boolean {
  const value = claims[name];
  if (value === undefined || value === null || value === false || value === 'false') {
    return false;
  }
  if (value === true || value === 'true') {
    return true;
  }
  throw malformed(`${name} must be a boolean`);
}

function numberClaim(claims: Claims, name: string): number | undefined {
  const value = claims[name];
  if (value === undefined || value === null) {
    return undefined;
  }
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    throw malformed(`${name} must be a number`);
  }
  return value;
}

function objectClaim(claims: Claims, name: string): Claims | undefined {
  const value = claims[name];
  if (value === undefined || value === null) {
    return undefined;
  }
  if (typeof value !== 'object' || Array.isArray(value)) {
    throw malformed(`${name} must be an object`);
  }
  return value as Claims;
}

export function confirmationOf(claims: Claims): string | undefined {
  const confirmation = objectClaim(claims, 'cnf');
  if (confirmation === undefined) {
    return undefined;
  }
  const thumbprint = textClaim(confirmation, 'jkt');
  if (thumbprint === undefined) {
    throw malformed('cnf must carry a jkt');
  }
  return thumbprint;
}

export function callerFromClaims(
  claims: Claims,
  profile: Profile,
  fallback?: Credential,
  verified: Claims = claims,
): Caller {
  confirmationOf(claims);
  const identity =
    profile.name === 'isis' ? isisIdentity(claims, fallback) : standardIdentity(claims, fallback);
  const subject = textClaim(claims, 'sub');
  if (subject === undefined) {
    throw malformed('sub is required');
  }
  const base = {
    subject,
    kind: identity.kind,
    credential: identity.credential,
    scopes: identity.scopes,
    ...groupsOf(claims, profile),
    ...optional('clientId', textClaim(claims, 'client_id')),
    ...optional('actor', actorOf(claims)),
    ...optional('tokenId', textClaim(claims, 'jti')),
    ...optional('expiresAt', timeOf(claims, 'exp')),
    ...optional('authTime', timeOf(claims, 'auth_time')),
    ...optional('credentialExpires', credentialExpiryOf(claims, profile)),
    ...optional('acr', textClaim(claims, 'acr')),
    ...optional('amr', listClaim(claims, 'amr')),
    claims: frozenCopy(verified),
  };
  if (identity.kind === 'service') {
    return { ...base, service: identity.service };
  }
  const person = personOf(claims, profile);
  return person === undefined ? base : { ...base, person };
}

interface Identity {
  readonly kind: SubjectKind;
  readonly credential: Credential;
  readonly scopes: string[];
  readonly service: Service;
}

function isisIdentity(claims: Claims, fallback: Credential | undefined): Identity {
  return {
    kind: subjectKind(claims),
    credential: credentialOf(claims, fallback),
    scopes: splitScopes(textClaim(claims, 'scope')),
    service: serviceOf(claims),
  };
}

function standardIdentity(claims: Claims, credential: Credential | undefined): Identity {
  if (credential === undefined) {
    throw new IsisError('isis: a standard profile caller needs the credential of its surface');
  }
  return {
    kind: isServiceAccount(claims) ? 'service' : 'user',
    credential,
    scopes: standardScopes(claims),
    service: {},
  };
}

function isServiceAccount(claims: Claims): boolean {
  const subject = textClaim(claims, 'sub');
  return subject !== undefined && subject === textClaim(claims, 'client_id');
}

export function groupsOf(
  claims: Claims,
  profile: Profile,
): Pick<Caller, 'groups' | 'groupsStated'> {
  const { groups, stated } = groupsAt(claims, profile.groupsPath, profile.name === 'standard');
  return { groups, groupsStated: stated };
}

export function frozenCopy(claims: Claims): Claims {
  return deepFreeze(structuredClone(claims));
}

function deepFreeze<T>(value: T): T {
  if (typeof value === 'object' && value !== null) {
    Object.values(value).forEach(deepFreeze);
    Object.freeze(value);
  }
  return value;
}

function namedScopes(name: string, value: unknown): string[] {
  return stringList(value, `${name} must be a string or a list of strings`);
}

function standardScopes(claims: Claims): string[] {
  if (Array.isArray(claims.scope)) {
    return namedScopes('scope', claims.scope);
  }
  const scope = textClaim(claims, 'scope');
  if (scope !== undefined) {
    return splitScopes(scope);
  }
  const scp = claims.scp;
  if (scp === undefined || scp === null) {
    return [];
  }
  if (typeof scp === 'string') {
    return splitScopes(scp);
  }
  return namedScopes('scp', scp);
}

function splitScopes(scope: string | undefined): string[] {
  return (scope ?? '').split(/\s+/).filter((item) => item !== '');
}

function optional<K extends string, V>(key: K, value: V | undefined): { [P in K]?: V } {
  return (value === undefined ? {} : { [key]: value }) as { [P in K]?: V };
}

function actorOf(claims: Claims): string | undefined {
  const actor = objectClaim(claims, 'act');
  return actor === undefined ? undefined : textClaim(actor, 'sub');
}

function timeOf(claims: Claims, name: string): Date | undefined {
  const seconds = numberClaim(claims, name);
  return seconds === undefined || seconds === 0 ? undefined : new Date(seconds * 1000);
}

const MIN_CREDENTIAL_EXPIRY = -62135596800;
const MAX_CREDENTIAL_EXPIRY = 253402300799;

function credentialExpiryOf(claims: Claims, profile: Profile): Date | undefined {
  const seconds = claims.credential_exp;
  if (profile.name !== 'isis' || seconds === undefined) {
    return undefined;
  }
  if (typeof seconds !== 'number' || !Number.isFinite(seconds)) {
    throw malformed('credential_exp must be a number');
  }
  const whole = Math.trunc(seconds);
  if (whole < MIN_CREDENTIAL_EXPIRY || whole > MAX_CREDENTIAL_EXPIRY) {
    throw malformed('credential_exp is out of range');
  }
  return whole === 0 ? undefined : new Date(whole * 1000);
}

function subjectKind(claims: Claims): SubjectKind {
  const declared = textClaim(claims, 'subject_type');
  if (declared === undefined) {
    throw malformed('subject_type is required');
  }
  const kind = SUBJECT_KINDS.find((candidate) => candidate === declared);
  if (kind === undefined) {
    throw malformed(`unknown subject_type "${declared}"`);
  }
  return kind;
}

function credentialOf(claims: Claims, fallback: Credential | undefined): Credential {
  const declared = textClaim(claims, 'credential');
  if (declared === undefined) {
    if (fallback === undefined) {
      throw malformed('credential is required');
    }
    return fallback;
  }
  const credential = CREDENTIALS.find((candidate) => candidate === declared);
  if (credential === undefined) {
    throw malformed(`unknown credential "${declared}"`);
  }
  return credential;
}

function serviceOf(claims: Claims): Service {
  return {
    ...optional('name', textClaim(claims, 'service_name')),
    ...optional('slug', textClaim(claims, 'service_slug')),
    ...optional('ownerId', textClaim(claims, 'owner_id')),
  };
}

function displayName(claims: Claims, profile: Profile): string | undefined {
  const name = profileClaim(claims, 'name');
  if (name !== undefined || profile.name !== 'standard') {
    return name;
  }
  return textClaim(claims, 'preferred_username');
}

export function personOf(claims: Claims, profile: Profile): Person | undefined {
  const emailVerified = flagClaim(claims, 'email_verified');
  const fields = {
    ...optional('email', profileClaim(claims, 'email')),
    ...optional('name', displayName(claims, profile)),
    ...optional('givenName', profileClaim(claims, 'given_name')),
    ...optional('familyName', profileClaim(claims, 'family_name')),
    ...optional('picture', profileClaim(claims, 'picture')),
  };
  if (!emailVerified && Object.keys(fields).length === 0) {
    return undefined;
  }
  return { emailVerified, ...fields };
}
