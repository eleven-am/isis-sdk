import * as oauth from 'oauth4webapi';
import type { FetchLike } from './transport.js';

export interface RequestSettings {
  readonly transport: FetchLike;
  readonly allowInsecureRequests: boolean;
}

export function requestOptions(settings: RequestSettings): {
  [oauth.customFetch]: FetchLike;
  [oauth.allowInsecureRequests]: boolean;
} {
  return {
    [oauth.customFetch]: settings.transport,
    [oauth.allowInsecureRequests]: settings.allowInsecureRequests,
  };
}

export interface ClockSettings {
  readonly leewaySeconds: number;
  now(): Date;
}

export function oauthClient(clientId: string, clock: ClockSettings): oauth.Client {
  return {
    client_id: clientId,
    id_token_signed_response_alg: 'RS256',
    [oauth.clockSkew]: Math.round((clock.now().getTime() - Date.now()) / 1000),
    [oauth.clockTolerance]: clock.leewaySeconds,
  };
}
