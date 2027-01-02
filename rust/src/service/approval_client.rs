use http::StatusCode;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::ServiceClient;
use crate::Caller;
use crate::approvals::{
    Acknowledgment, ApprovalError, Binding, Execution, PollReply, Record, Transport,
};
use crate::endpoint::{Endpoint, EndpointResponse};
use crate::issuer::Issuer;
use crate::token::TypedVerifier;

const START_PATH: &str = "/oauth2/backchannel-authentication";
const POLL_PATH: &str = "/oauth2/token";
const CONSUME_PATH: &str = "/oauth2/approvals/consume";
const CIBA_GRANT: &str = "urn:openid:params:grant-type:ciba";

/// Verified original grant and short-lived evidence from a signed gate assertion.
pub struct ApprovalGrant {
    /// Stable grant identity for request and collect authorization.
    pub binding: Binding,
    /// Short-lived original-call evidence, for the issuer request only.
    pub evidence: String,
}

/// CIBA transport bound to the confidential resource API client and a persistent DPoP key.
pub struct ApprovalClient {
    issuer: Issuer,
    client_id: String,
    proof_key_id: String,
    start: Endpoint,
    token: Endpoint,
    consume: Endpoint,
}

impl ServiceClient {
    /// Create an approval client for the resource's existing confidential credentials.
    pub fn approvals(&self) -> Result<ApprovalClient, ApprovalError> {
        let issuer = &self.issuer;
        let root = issuer.url().trim_end_matches('/');
        let start = format!("{root}{START_PATH}");
        let token = format!("{root}{POLL_PATH}");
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
            return Err(ApprovalError::Invalid);
        }
        let proof_key_id = self
            .prover
            .as_ref()
            .ok_or(ApprovalError::Invalid)?
            .thumbprint()
            .map_err(|_| ApprovalError::Invalid)?;
        Ok(ApprovalClient {
            issuer: issuer.clone(),
            client_id: self.endpoint.client_id().to_owned(),
            proof_key_id,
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
        if !caller.isis_gate_verified || member(outer, "iss")? != self.issuer.url() {
            return Err(ApprovalError::Unavailable);
        }
        let evidence = member(outer, "approval_evidence")?;
        let binding = self.binding(evidence).await?;
        if member(outer, "sub")? != binding.owner_id {
            return Err(ApprovalError::Unavailable);
        }
        Ok(ApprovalGrant {
            binding,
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
            .map_err(|_| ApprovalError::Invalid)?;
        if claims
            .get("exp")
            .and_then(Value::as_f64)
            .is_none_or(|exp| exp <= self.issuer.now_seconds())
            || claims
                .get("aud")
                .and_then(Value::as_array)
                .is_some_and(|audience| audience.len() != 1)
        {
            return Err(ApprovalError::Invalid);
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
    ) -> Result<(), ApprovalError> {
        let id = self.verify(raw, "JWT").await?;
        let approval = id
            .get(&format!("{}/claims/action-approval", self.issuer.url()))
            .and_then(Value::as_object)
            .ok_or(ApprovalError::Invalid)?;
        if member(&id, "sub")? != record.intent.initiator.owner_id
            || member(&id, "acr")? != "phr"
            || id
                .get("auth_time")
                .and_then(Value::as_i64)
                .is_none_or(|time| time <= 0)
            || member(approval, "request_id")? != handle
            || member(approval, "action_digest")? != record.digest
            || member(approval, "decision")? != "approved"
        {
            return Err(ApprovalError::Invalid);
        }
        Ok(())
    }
}

impl Transport for ApprovalClient {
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
            .map_err(|_| ApprovalError::Issuer)?;
        let ack: Ack = success(&response)?;
        Ok(Acknowledgment {
            auth_request_id: ack.auth_req_id,
            expires_in: ack.expires_in,
            interval: ack.interval,
        })
    }

    async fn poll(&self, record: &Record) -> Result<PollReply, ApprovalError> {
        self.check(record)?;
        let handle = record
            .auth_request_id
            .as_deref()
            .ok_or(ApprovalError::Invalid)?;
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
            .map_err(|_| ApprovalError::Issuer)?;
        if reply.status != StatusCode::OK {
            return Ok(PollReply::Code(reply.failure().code));
        }
        let fields: Map<String, Value> = success(&reply)?;
        let consume = member(&fields, "access_token")?;
        if !consume.starts_with("isis_approval_")
            || fields.contains_key("refresh_token")
            || member(&fields, "token_type")? != "DPoP"
        {
            return Err(ApprovalError::Invalid);
        }
        self.check_decision(member(&fields, "id_token")?, record, handle)
            .await?;
        Ok(PollReply::Issued(consume.to_owned()))
    }

    async fn consume(&self, record: &Record) -> Result<Execution, ApprovalError> {
        self.check(record)?;
        let token = record
            .consume_token
            .as_deref()
            .ok_or(ApprovalError::Invalid)?;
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
            .map_err(|_| ApprovalError::Issuer)?;
        let result: Consumed = success(&reply)?;
        let expiry = OffsetDateTime::parse(&result.expires_at, &Rfc3339)
            .map_err(|_| ApprovalError::Invalid)?;
        let expires_at_ms = u64::try_from(expiry.unix_timestamp_nanos() / 1_000_000)
            .map_err(|_| ApprovalError::Invalid)?;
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
        .ok_or(ApprovalError::Invalid)
}

fn success<T: serde::de::DeserializeOwned>(
    response: &EndpointResponse,
) -> Result<T, ApprovalError> {
    if response.status != StatusCode::OK {
        return Err(ApprovalError::Issuer);
    }
    serde_json::from_slice(&response.body).map_err(|_| ApprovalError::Invalid)
}
