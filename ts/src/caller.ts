import { InvalidTokenError } from './errors.js';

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
  readonly person?: Person;
  readonly service?: Service;
  readonly actor?: string;
  readonly tokenId?: string;
  readonly expiresAt?: Date;
  readonly authTime?: Date;
  readonly acr?: string;
}

export function hasScope(caller: Caller, scope: string): boolean {
  return caller.scopes.includes(scope);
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

function flagClaim(claims: Claims, name: string): boolean {
  const value = claims[name];
  if (value === undefined || value === null) {
    return false;
  }
  if (typeof value !== 'boolean') {
    throw malformed(`${name} must be a boolean`);
  }
  return value;
}

function listClaim(claims: Claims, name: string): string[] {
  const value = claims[name];
  if (value === undefined || value === null) {
    return [];
  }
  if (!Array.isArray(value) || !value.every((item) => typeof item === 'string')) {
    throw malformed(`${name} must be a list of strings`);
  }
  return [...value];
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

export function callerFromClaims(claims: Claims, defaultCredential?: Credential): Caller {
  const kind = subjectKind(claims);
  const credential = credentialOf(claims, defaultCredential);
  const subject = textClaim(claims, 'sub');
  if (subject === undefined) {
    throw malformed('sub is required');
  }
  const base = {
    subject,
    kind,
    credential,
    scopes: (textClaim(claims, 'scope') ?? '').split(/\s+/).filter((scope) => scope !== ''),
    groups: listClaim(claims, 'groups'),
    ...optional('clientId', textClaim(claims, 'client_id')),
    ...optional('actor', actorOf(claims)),
    ...optional('tokenId', textClaim(claims, 'jti')),
    ...optional('expiresAt', timeOf(claims, 'exp')),
    ...optional('authTime', timeOf(claims, 'auth_time')),
    ...optional('acr', textClaim(claims, 'acr')),
  };
  if (kind === 'service') {
    return { ...base, service: serviceOf(claims) };
  }
  const person = personOf(claims);
  return person === undefined ? base : { ...base, person };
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

function personOf(claims: Claims): Person | undefined {
  const emailVerified = flagClaim(claims, 'email_verified');
  const fields = {
    ...optional('email', textClaim(claims, 'email')),
    ...optional('name', textClaim(claims, 'name')),
    ...optional('givenName', textClaim(claims, 'given_name')),
    ...optional('familyName', textClaim(claims, 'family_name')),
    ...optional('picture', textClaim(claims, 'picture')),
  };
  if (!emailVerified && Object.keys(fields).length === 0) {
    return undefined;
  }
  return { emailVerified, ...fields };
}
