import type { Caller } from './caller.js';
import { IsisError } from './errors.js';
import { refusalResponse } from './http.js';
import type { Refusal } from './http.js';

export interface Admitting<Source> {
  verify(source: Source): Promise<Caller>;
  refusal(failure: unknown, source: Source): Refusal;
}

export type CallerHandler = (request: Request, caller: Caller) => Response | Promise<Response>;

export type Authorize<Source> = (caller: Caller, source: Source) => Refusal | undefined;

export type Admission = { readonly caller: Caller } | { readonly refusal: Refusal };

export async function admit<Source>(
  subject: Admitting<Source>,
  source: Source,
  authorize?: Authorize<Source>,
): Promise<Admission> {
  let caller: Caller;
  try {
    caller = await subject.verify(source);
  } catch (failure) {
    if (failure instanceof IsisError) {
      return { refusal: subject.refusal(failure, source) };
    }
    throw failure;
  }
  const refusal = authorize?.(caller, source);
  return refusal === undefined ? { caller } : { refusal };
}

export function protectRequests(
  subject: Admitting<Request>,
  handler: CallerHandler,
  authorize?: Authorize<Request>,
): (request: Request) => Promise<Response> {
  return async (request) => {
    const admission = await admit(subject, request, authorize);
    if ('refusal' in admission) {
      return refusalResponse(admission.refusal);
    }
    return handler(request, admission.caller);
  };
}
