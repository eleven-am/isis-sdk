use http::StatusCode;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::ServiceClient;
use crate::Caller;
use crate::approvals::protocol::{
    APPROVED_DECISION, LIFETIME_SECONDS, MIN_LIFETIME_SECONDS, PASSKEY_ACR, TOKEN_PATH,
    TOKEN_PREFIX, epoch_ms, issuer_failure, retry_after,
};
use crate::approvals::{
    Acknowledgment, ApprovalError, Binding, DecisionMethod, Execution, PollReply, Record, Stage,
    Transport, VerifiedBinding,
};
use crate::challenge::parse_challenge;
use crate::endpoint::{Endpoint, EndpointResponse};
use crate::error::Error;
use crate::issuer::Issuer;
use crate::token::TypedVerifier;

const START_PATH: &str = "/oauth2/backchannel-authentication";
const CONSUME_PATH: &str = "/oauth2/approvals/consume";
const CIBA_GRANT: &str = "urn:openid:params:grant-type:ciba";

/// Verified original grant and short-lived evidence from a signed gate assertion.
pub struct ApprovalGrant {
    /// Stable grant identity for request and collect authorization.
    pub binding: VerifiedBinding,
    /// Short-lived original-call evidence, for the issuer request only.
    pub evidence: String,
}

/// Assurance required for this resource client's approval requests.
#[derive(Clone, Copy, Debug, Default)]
pub struct ApprovalClientOptions {
    /// Ask Isis for a passkey decision and refuse code approvals at poll.
    pub require_passkey: bool,
}

/// CIBA transport bound to the confidential resource API client and a persistent DPoP key.
pub struct ApprovalClient {
    issuer: Issuer,
    client_id: String,
    proof_key_id: String,
    options: ApprovalClientOptions,
    start: Endpoint,
    token: Endpoint,
    consume: Endpoint,
}

impl ServiceClient {
    /// Create a DPoP-bound approval client. Default options accept any verified method.
    pub fn approvals(
        &self,
        options: ApprovalClientOptions,
    ) -> Result<ApprovalClient, ApprovalError> {
        let issuer = &self.issuer;
        let root = issuer.url().trim_end_matches('/');
        let start = format!("{root}{START_PATH}");
        let token = format!("{root}{TOKEN_PATH}");
        let consume = format!("{root}{CONSUME_PATH}");
        let metadata = issuer.metadata();
        if issuer.profile().is_standard()
            || metadata.backchannel_authentication_endpoint != start
            || metadata.token_endpoint != token
            || !metadata
                .backchannel_token_delivery_modes_supported
                .iter()
                .any(|mode| mode == "poll")
        {
            return Err(ApprovalError::InvalidState);
        }
        let proof_key_id = self
            .prover
            .as_ref()
            .ok_or(ApprovalError::InvalidState)?
            .thumbprint()
            .map_err(|_| ApprovalError::InvalidState)?;
        Ok(ApprovalClient {
            issuer: issuer.clone(),
            client_id: self.endpoint.client_id().to_owned(),
            proof_key_id,
            options,
            start: self.endpoint.approval_target(&start),
            token: self.endpoint.approval_target(&token),
            consume: self.endpoint.approval_target(&consume),
        })
    }
}

impl ApprovalClient {
    /// Obtain the original grant only from a successfully verified Isis gate request.
    pub async fn grant(&self, caller: &Caller) -> Result<ApprovalGrant, ApprovalError> {
        let outer = caller.raw_claims();
        if !caller.isis_gate_verified
            || outer.get("iss").and_then(Value::as_str) != Some(self.issuer.url())
        {
            return Err(ApprovalError::Unavailable);
        }
        let evidence = member(outer, "approval_evidence").map_err(|_| {
            if outer
                .get("approval_action_not_enabled")
                .and_then(Value::as_bool)
                == Some(true)
            {
                ApprovalError::ActionNotEnabled
            } else {
                ApprovalError::OwnerRequired
            }
        })?;
        let binding = self
            .binding(evidence)
            .await
            .map_err(|_| ApprovalError::Unavailable)?;
        if outer.get("sub").and_then(Value::as_str) != Some(binding.owner_id.as_str()) {
            return Err(ApprovalError::Unavailable);
        }
        Ok(ApprovalGrant {
            binding: VerifiedBinding(binding),
            evidence: evidence.to_owned(),
        })
    }

    async fn binding(&self, evidence: &str) -> Result<Binding, ApprovalError> {
        let claims = self.verify(evidence, "isis-approval-evidence+jwt").await?;
        Ok(Binding {
            issuer: self.issuer.url().to_owned(),
            resource_client_id: self.client_id.clone(),
            owner_id: member(&claims, "sub")?.to_owned(),
            assistant_id: member(&claims, "client_id")?.to_owned(),
            grant_id: member(&claims, "grant_id")?.to_owned(),
        })
    }

    async fn verify(&self, token: &str, typ: &str) -> Result<Map<String, Value>, ApprovalError> {
        let verifier = TypedVerifier::new(
            self.issuer.clone(),
            self.client_id.clone(),
            vec![typ.to_owned()],
        );
        let claims = verifier
            .verify(token)
            .await
            .map_err(|_| ApprovalError::InvalidState)?;
        if claims
            .get("exp")
            .and_then(Value::as_f64)
            .is_none_or(|exp| exp <= self.issuer.now_seconds())
            || claims
                .get("aud")
                .and_then(Value::as_array)
                .is_some_and(|audience| audience.len() != 1)
        {
            return Err(ApprovalError::InvalidState);
        }
        Ok(claims)
    }

    fn check(&self, record: &Record) -> Result<(), ApprovalError> {
        if record.proof_key_id != self.proof_key_id
            || record.intent.initiator.resource_client_id != self.client_id
            || record.intent.initiator.issuer != self.issuer.url()
        {
            return Err(ApprovalError::Unavailable);
        }
        Ok(())
    }

    async fn check_decision(
        &self,
        raw: &str,
        record: &Record,
        handle: &str,
    ) -> Result<DecisionMethod, ApprovalError> {
        let id = self.verify(raw, "JWT").await?;
        let approval = id
            .get(&format!("{}/claims/action-approval", self.issuer.url()))
            .and_then(Value::as_object)
            .ok_or(ApprovalError::InvalidState)?;
        if member(&id, "sub")? != record.intent.initiator.owner_id
            || id
                .get("auth_time")
                .and_then(Value::as_i64)
                .is_none_or(|time| time <= 0)
            || member(approval, "request_id")? != handle
            || member(approval, "action_digest")? != record.digest
            || member(approval, "decision")? != APPROVED_DECISION
        {
            return Err(ApprovalError::InvalidState);
        }
        verified_method(self.options, member(approval, "method")?, &id)
    }
}

impl Transport for ApprovalClient {
    fn approval_now(&self) -> Result<u64, ApprovalError> {
        epoch_ms(self.issuer.now())
    }
    fn proof_key_id(&self) -> &str {
        &self.proof_key_id
    }

    async fn request(
        &self,
        draft: &Record,
        evidence: &str,
    ) -> Result<Acknowledgment, ApprovalError> {
        self.check(draft)?;
        if self.binding(evidence).await? != draft.intent.initiator {
            return Err(ApprovalError::Unavailable);
        }
        let mut details = json!({
            "type": "isis_action_approval", "action_type": draft.action_type,
            "operation_id": draft.intent.operation_id, "action_digest": draft.digest,
            "what": draft.intent.what, "why": draft.intent.why,
        });
        if let Some(preview) = &draft.intent.preview {
            details["preview"] = json!(preview);
        }
        if self.options.require_passkey {
            details["minimum_method"] = json!("passkey");
        }
        let response = self
            .start
            .post(
                [
                    ("scope".to_owned(), "openid".to_owned()),
                    (
                        "login_hint".to_owned(),
                        draft.intent.initiator.owner_id.clone(),
                    ),
                    (
                        "authorization_details".to_owned(),
                        json!([details]).to_string(),
                    ),
                    ("approval_evidence".to_owned(), evidence.to_owned()),
                ]
                .into(),
            )
            .await
            .map_err(endpoint_error)?;
        let ack: Ack = success(&response)?;
        Ok(Acknowledgment {
            auth_request_id: ack.auth_req_id,
            expires_in: ack.expires_in,
            interval: ack.interval,
        })
    }

    async fn poll(&self, record: &Record) -> Result<PollReply, ApprovalError> {
        self.check(record)?;
        let Stage::Polling(poll) = &record.stage else {
            return Err(ApprovalError::Local);
        };
        let handle = poll.auth_request_id.as_str();
        let reply = self
            .token
            .post(
                [
                    ("grant_type".to_owned(), CIBA_GRANT.to_owned()),
                    ("auth_req_id".to_owned(), handle.to_owned()),
                ]
                .into(),
            )
            .await
            .map_err(endpoint_error)?;
        if reply.status != StatusCode::OK {
            let code = oauth_code(&reply);
            let retry_after_seconds = if reply.status == StatusCode::SERVICE_UNAVAILABLE
                && code == "temporarily_unavailable"
            {
                reply
                    .headers
                    .get(http::header::RETRY_AFTER)
                    .and_then(|value| value.to_str().ok())
                    .map_or(0, |value| retry_after(value, self.issuer.now()))
            } else {
                0
            };
            return Ok(PollReply::Code {
                code,
                retry_after_seconds,
            });
        }
        let fields: Map<String, Value> = success(&reply)?;
        let consume = member(&fields, "access_token")?;
        if !consume.starts_with(TOKEN_PREFIX)
            || fields
                .get("expires_in")
                .and_then(Value::as_u64)
                .is_none_or(|value| {
                    !(u64::from(MIN_LIFETIME_SECONDS)..=u64::from(LIFETIME_SECONDS))
                        .contains(&value)
                })
            || fields.contains_key("refresh_token")
            || member(&fields, "token_type")? != "DPoP"
        {
            return Err(ApprovalError::InvalidState);
        }
        let method = self
            .check_decision(member(&fields, "id_token")?, record, handle)
            .await?;
        Ok(PollReply::Issued {
            consume_token: consume.to_owned(),
            method,
        })
    }

    async fn consume(&self, record: &Record) -> Result<Execution, ApprovalError> {
        self.check(record)?;
        let Stage::Issued(token) = &record.stage else {
            return Err(ApprovalError::Local);
        };
        let reply = self
            .consume
            .post_bound(
                [
                    ("action_digest".to_owned(), record.digest.clone()),
                    (
                        "execution_nonce".to_owned(),
                        record.intent.operation_id.clone(),
                    ),
                ]
                .into(),
                token,
            )
            .await
            .map_err(endpoint_error)?;
        let result: Consumed = success(&reply)?;
        let expiry = OffsetDateTime::parse(&result.expires_at, &Rfc3339)
            .map_err(|_| ApprovalError::InvalidState)?;
        let expires_at_ms = u64::try_from(expiry.unix_timestamp_nanos() / 1_000_000)
            .map_err(|_| ApprovalError::InvalidState)?;
        if expires_at_ms <= self.approval_now()? {
            return Err(issuer_failure("expired_token", 400));
        }
        Ok(Execution {
            id: result.execution_id,
            expires_at_ms,
        })
    }
}

#[derive(Deserialize)]
struct Ack {
    auth_req_id: String,
    expires_in: u32,
    interval: u32,
}

#[derive(Deserialize)]
struct Consumed {
    execution_id: String,
    expires_at: String,
}

fn member<'a>(claims: &'a Map<String, Value>, name: &str) -> Result<&'a str, ApprovalError> {
    claims
        .get(name)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .ok_or(ApprovalError::InvalidState)
}

fn success<T: serde::de::DeserializeOwned>(
    response: &EndpointResponse,
) -> Result<T, ApprovalError> {
    if response.status != StatusCode::OK {
        return Err(issuer_failure(
            &oauth_code(response),
            response.status.as_u16(),
        ));
    }
    serde_json::from_slice(&response.body).map_err(|_| ApprovalError::InvalidState)
}

fn endpoint_error(error: Error) -> ApprovalError {
    if matches!(error, Error::Http(_)) {
        ApprovalError::Transport
    } else {
        ApprovalError::Local
    }
}

fn oauth_code(response: &EndpointResponse) -> String {
    let code = response.failure().code;
    if code == "invalid_response" {
        return parse_challenge(&response.headers).map_or(code, |challenge| challenge.code);
    }
    code
}

fn verified_method(
    options: ApprovalClientOptions,
    method: &str,
    claims: &Map<String, Value>,
) -> Result<DecisionMethod, ApprovalError> {
    let acr = member(claims, "acr")?;
    let amr = claims.get("amr").and_then(Value::as_array);
    let passkey = amr.is_some_and(|values| {
        values.len() == 2 && values[0].as_str() == Some("pop") && values[1].as_str() == Some("mfa")
    });
    if method == "passkey" && acr == PASSKEY_ACR && passkey {
        return Ok(DecisionMethod::Passkey);
    }
    let code_only =
        amr.is_some_and(|values| values.len() == 1 && values[0].as_str() == Some("otp"));
    if !options.require_passkey && acr == "0" && code_only {
        return match method {
            "totp" => Ok(DecisionMethod::Totp),
            "email_code" => Ok(DecisionMethod::EmailCode),
            _ => Err(ApprovalError::InvalidState),
        };
    }
    Err(ApprovalError::InvalidState)
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::{ApprovalClientOptions, DecisionMethod, Map, Value, verified_method};

    #[derive(Deserialize)]
    struct RequestErrorVector {
        code: String,
        http_status: u16,
        gate_claims: Map<String, Value>,
    }

    #[tokio::test]
    async fn classifies_request_errors_from_gate_and_oauth() {
        use crate::approvals::{ApprovalError, protocol::issuer_failure};
        use crate::caller::{Caller, Credential, SubjectKind};
        use crate::client_auth::ClientAuth;
        use crate::issuer::{Issuer, IssuerOptions};
        use crate::jose::SigningKey;
        use crate::service::ServiceConfig;
        use crate::testing::FakeIssuer;
        use std::sync::Arc;

        let vectors: Vec<RequestErrorVector> = serde_json::from_str(include_str!(
            "../../../spec/vectors/v1/approval_request_errors.json"
        ))
        .unwrap();
        let fake = FakeIssuer::new().unwrap();
        let mut metadata = fake.metadata();
        metadata.token_endpoint = format!("{}/oauth2/token", fake.url());
        metadata.backchannel_authentication_endpoint =
            format!("{}/oauth2/backchannel-authentication", fake.url());
        metadata.backchannel_token_delivery_modes_supported = vec!["poll".to_owned()];
        let issuer = Issuer::new(metadata, IssuerOptions::new()).unwrap();
        let service = issuer
            .service(
                ServiceConfig::new("fixture", ClientAuth::Secret("fixture".to_owned()))
                    .dpop_key(SigningKey::generate_es256().unwrap()),
            )
            .unwrap();
        let client = service.approvals(ApprovalClientOptions::default()).unwrap();
        for vector in vectors {
            let mut caller = Caller::new("owner", SubjectKind::User, Credential::Oauth);
            let mut claims = vector.gate_claims;
            claims.insert("iss".to_owned(), Value::String(fake.url().to_owned()));
            caller.claims = Arc::new(claims);
            assert!(matches!(
                client.grant(&caller).await,
                Err(ApprovalError::Unavailable)
            ));
            caller.isis_gate_verified = true;
            let grant = client.grant(&caller).await;
            let wire = issuer_failure(&vector.code, vector.http_status);
            if vector.code == "owner_required" {
                assert!(matches!(grant, Err(ApprovalError::OwnerRequired)));
                assert!(matches!(wire, ApprovalError::OwnerRequired));
            } else {
                assert!(matches!(grant, Err(ApprovalError::ActionNotEnabled)));
                assert!(matches!(wire, ApprovalError::ActionNotEnabled));
            }
        }
    }

    #[derive(Deserialize)]
    struct MethodVector {
        name: String,
        method: Option<String>,
        acr: String,
        amr: Value,
        require_passkey: bool,
        default: bool,
    }

    #[test]
    fn checks_shared_decision_method_vectors() {
        let vectors: Vec<MethodVector> = serde_json::from_str(include_str!(
            "../../../spec/vectors/v1/approval_decision_methods.json"
        ))
        .unwrap();
        for vector in vectors {
            let method = vector.method.as_deref().unwrap_or("");
            let claims = Map::from_iter([
                ("acr".to_owned(), Value::String(vector.acr)),
                ("amr".to_owned(), vector.amr),
            ]);
            for (options, accepted) in [
                (
                    ApprovalClientOptions {
                        require_passkey: true,
                    },
                    vector.require_passkey,
                ),
                (ApprovalClientOptions::default(), vector.default),
            ] {
                let actual = verified_method(options, method, &claims).ok();
                let expected = if accepted {
                    Some(match method {
                        "passkey" => DecisionMethod::Passkey,
                        "totp" => DecisionMethod::Totp,
                        "email_code" => DecisionMethod::EmailCode,
                        _ => panic!("vector accepts an unknown method"),
                    })
                } else {
                    None
                };
                assert_eq!(actual, expected, "{} ({options:?})", vector.name);
            }
        }
    }
}
