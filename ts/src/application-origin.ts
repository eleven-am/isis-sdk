import { OAuthError } from './errors.js';
import { requireResourceJson } from './refusal.js';
import type { ResourceFetch } from './transport.js';

export const APPLICATION_ORIGIN_SCOPE = 'isis.application_origins:read';

/** Checks one origin through the issuer-bound service transport. */
export async function readApplicationOrigin(
  fetch: ResourceFetch,
  issuer: string,
  origin: string,
  signal?: AbortSignal,
): Promise<boolean> {
  const query = new URLSearchParams({ origin });
  const response = await fetch(`${issuer}/api/application-origin?${query.toString()}`, {
    headers: { accept: 'application/json' },
    signal: signal ?? null,
  });
  await requireResourceJson(response, 'application origin');
  const body: unknown = await response.json().catch(() => undefined);
  if (
    typeof body !== 'object' ||
    body === null ||
    Object.keys(body).length !== 1 ||
    !('registered' in body) ||
    typeof body.registered !== 'boolean'
  ) {
    throw new OAuthError('invalid_response', {
      description: 'the origin lookup response lacks a boolean registered value',
      status: 200,
    });
  }
  return body.registered;
}
