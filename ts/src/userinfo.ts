import * as oauth from 'oauth4webapi';
import { frozenCopy, groupsOf, personOf } from './caller.js';
import type { Claims, Person } from './caller.js';
import { IsisError, OAuthError, SubjectMismatchError, UserInfoUnavailableError } from './errors.js';
import type { Issuer } from './issuer.js';
import { oauthClient, requestOptions } from './oauth.js';
import { tokenFailure } from './tokenendpoint.js';

const USERINFO_MEDIA_TYPE = 'application/json';

export interface UserInfo {
  readonly subject: string;
  readonly person?: Person;
  readonly groups: readonly string[];
  readonly groupsStated: boolean;
  readonly claims: Claims;
}

export async function fetchUserInfo(
  issuer: Issuer,
  clientId: string,
  accessToken: string,
  expectedSubject: string,
): Promise<UserInfo> {
  if (accessToken === '' || expectedSubject === '') {
    throw new IsisError('isis: userInfo needs an access token and the expected subject');
  }
  if (!issuer.metadata.userinfo_endpoint) {
    throw new UserInfoUnavailableError();
  }
  const claims = await requestClaims(issuer, clientId, accessToken, expectedSubject);
  const person = personOf(claims, issuer.profile);
  return {
    subject: expectedSubject,
    ...(person === undefined ? {} : { person }),
    ...groupsOf(claims, issuer.profile),
    claims: frozenCopy(claims),
  };
}

async function requestClaims(
  issuer: Issuer,
  clientId: string,
  accessToken: string,
  expectedSubject: string,
): Promise<Claims> {
  const client = oauthClient(clientId, issuer);
  const response = await oauth.userInfoRequest(
    issuer.metadata,
    client,
    accessToken,
    requestOptions(issuer),
  );
  if (response.status === 200 && mediaTypeOf(response) !== USERINFO_MEDIA_TYPE) {
    await response.body?.cancel();
    throw new OAuthError('invalid_response', {
      description: `the UserInfo response is not ${USERINFO_MEDIA_TYPE}`,
      status: response.status,
    });
  }
  try {
    return await oauth.processUserInfoResponse(issuer.metadata, client, expectedSubject, response);
  } catch (failure) {
    throw userInfoFailure(failure);
  }
}

function mediaTypeOf(response: Response): string | undefined {
  return response.headers.get('content-type')?.split(';', 1)[0]?.trim().toLowerCase();
}

function userInfoFailure(failure: unknown): unknown {
  if (
    failure instanceof oauth.OperationProcessingError &&
    failure.code === oauth.JSON_ATTRIBUTE_COMPARISON
  ) {
    return new SubjectMismatchError({ cause: failure });
  }
  return tokenFailure(failure);
}
