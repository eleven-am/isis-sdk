import * as oauth from 'oauth4webapi';
import { frozenCopy, groupsOf, personOf } from './caller.js';
import type { Claims, Person } from './caller.js';
import { IsisError, SubjectMismatchError, UserInfoUnavailableError } from './errors.js';
import type { Issuer } from './issuer.js';
import { oauthClient, requestOptions } from './oauth.js';
import { requireResourceJson } from './refusal.js';
import { tokenFailure } from './tokenendpoint.js';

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
  await requireResourceJson(response, 'UserInfo');
  try {
    return await oauth.processUserInfoResponse(issuer.metadata, client, expectedSubject, response);
  } catch (failure) {
    throw userInfoFailure(failure);
  }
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
