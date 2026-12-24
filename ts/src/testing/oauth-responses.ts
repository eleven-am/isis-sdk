import { errors } from 'jose';

export function basicCredentials(
  authorization: string | null,
): { id: string; secret: string } | undefined {
  const [scheme, encoded] = (authorization ?? '').split(' ');
  if (scheme?.toLowerCase() !== 'basic' || encoded === undefined) {
    return undefined;
  }
  const decoded = atob(encoded);
  const separator = decoded.indexOf(':');
  if (separator === -1) {
    return undefined;
  }
  return {
    id: formDecode(decoded.slice(0, separator)),
    secret: formDecode(decoded.slice(separator + 1)),
  };
}

function formDecode(value: string): string {
  return decodeURIComponent(value.replaceAll('+', ' '));
}

export function assertionFailure(failure: unknown): string {
  if (failure instanceof errors.JWSSignatureVerificationFailed) {
    return 'client assertion signature';
  }
  if (failure instanceof errors.JWTClaimValidationFailed || failure instanceof errors.JWTExpired) {
    return 'client assertion claims';
  }
  return 'unreadable client assertion';
}

export function jsonResponse(
  status: number,
  body: unknown,
  headers: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...headers },
  });
}

export function oauthError(
  status: number,
  code: string,
  description: string,
  headers: Record<string, string> = {},
): Response {
  return jsonResponse(status, { error: code, error_description: description }, headers);
}
