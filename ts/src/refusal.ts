import { parseChallenge } from './challenge.js';
import { OAuthError } from './errors.js';

const JSON_MEDIA_TYPE = 'application/json';

/**
 * Checks a response from a protected resource of isis before its body is read. Any status but
 * 200 throws the refusal as an `OAuthError` with that status: the challenge in
 * `WWW-Authenticate` when there is one, else the OAuth error body with a non-empty `error`,
 * else the code `invalid_response`. A 200 that is not `application/json` throws
 * `invalid_response`. `name` says which resource, for error text.
 */
export async function requireResourceJson(response: Response, name: string): Promise<void> {
  if (response.status !== 200) {
    throw await resourceRefusal(response, name);
  }
  if (mediaTypeOf(response) !== JSON_MEDIA_TYPE) {
    await response.body?.cancel();
    throw new OAuthError('invalid_response', {
      description: `the ${name} response is not ${JSON_MEDIA_TYPE}`,
      status: response.status,
    });
  }
}

async function resourceRefusal(response: Response, name: string): Promise<OAuthError> {
  const status = response.status;
  const challenge = parseChallenge(response.headers);
  if (challenge !== undefined) {
    await response.body?.cancel();
    return new OAuthError(challenge.code, {
      ...(challenge.description === undefined ? {} : { description: challenge.description }),
      ...(challenge.maxAgeSeconds === undefined ? {} : { maxAgeSeconds: challenge.maxAgeSeconds }),
      acrValues: challenge.acrValues,
      status,
    });
  }
  const body: unknown = await response.json().catch(() => undefined);
  const fields = typeof body === 'object' && body !== null ? (body as Record<string, unknown>) : {};
  if (typeof fields.error === 'string' && fields.error !== '') {
    const description =
      typeof fields.error_description === 'string' ? fields.error_description : undefined;
    return new OAuthError(fields.error, {
      ...(description === undefined ? {} : { description }),
      status,
    });
  }
  return new OAuthError('invalid_response', {
    description: `the ${name} request was refused without a challenge or an OAuth error body`,
    status,
  });
}

function mediaTypeOf(response: Response): string | undefined {
  return response.headers.get('content-type')?.split(';', 1)[0]?.trim().toLowerCase();
}
