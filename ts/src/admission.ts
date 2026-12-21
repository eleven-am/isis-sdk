import type { Caller } from './caller.js';
import { IsisError } from './errors.js';
import { refusalResponse } from './http.js';
import type { HeaderSource, Refusal } from './http.js';

export interface Admitting {
  verify(source: HeaderSource): Promise<Caller>;
  refusal(failure: unknown): Refusal;
}

export type CallerHandler = (request: Request, caller: Caller) => Response | Promise<Response>;

export type Authorize = (caller: Caller) => Refusal | undefined;

export type Admission = { readonly caller: Caller } | { readonly refusal: Refusal };

export async function admit(
  subject: Admitting,
  source: HeaderSource,
  authorize?: Authorize,
): Promise<Admission> {
  let caller: Caller;
  try {
    caller = await subject.verify(source);
  } catch (failure) {
    if (failure instanceof IsisError) {
      return { refusal: subject.refusal(failure) };
    }
    throw failure;
  }
  const refusal = authorize?.(caller);
  return refusal === undefined ? { caller } : { refusal };
}

export function protectRequests(
  subject: Admitting,
  handler: CallerHandler,
  authorize?: Authorize,
): (request: Request) => Promise<Response> {
  return async (request) => {
    const admission = await admit(subject, request, authorize);
    if ('refusal' in admission) {
      return refusalResponse(admission.refusal);
    }
    return handler(request, admission.caller);
  };
}
