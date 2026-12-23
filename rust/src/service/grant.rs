//! The form of the grants a service sends to the token endpoint.

use crate::error::Error;
use crate::form::Form;
use crate::profile::Profile;

const RESERVED_PARAMETERS: [&str; 16] = [
    "grant_type",
    "client_id",
    "client_secret",
    "client_assertion",
    "client_assertion_type",
    "scope",
    "resource",
    "code",
    "code_verifier",
    "redirect_uri",
    "refresh_token",
    "subject_token",
    "subject_token_type",
    "requested_token_type",
    "actor_token",
    "actor_token_type",
];

/// Whether the `resource` parameter is sent and which extra parameters every grant carries.
pub(super) struct GrantShape {
    omit_resource: bool,
    parameters: Form,
}

impl GrantShape {
    /// The shape `profile` allows: omitting the resource and extra parameters are for standard
    /// profiles, and no extra parameter may be one the SDK sets itself.
    pub(super) fn new(
        profile: &Profile,
        omit_resource: bool,
        parameters: Form,
    ) -> Result<Self, Error> {
        if !profile.is_standard() && (omit_resource || !parameters.is_empty()) {
            return Err(Error::configuration(
                "omit_resource and token parameters need a standard profile",
            ));
        }
        if let Some(name) = parameters
            .keys()
            .find(|name| name.is_empty() || RESERVED_PARAMETERS.contains(&name.as_str()))
        {
            return Err(Error::configuration(format!(
                "token parameters cannot set {name:?}"
            )));
        }
        Ok(Self {
            omit_resource,
            parameters,
        })
    }

    /// `grant` with the resource, scopes and extra parameters added.
    pub(super) fn complete(&self, mut grant: Form, resource: &str, scopes: &[String]) -> Form {
        if !resource.is_empty() && !self.omit_resource {
            grant.insert("resource".to_owned(), resource.to_owned());
        }
        if !scopes.is_empty() {
            grant.insert("scope".to_owned(), scopes.join(" "));
        }
        grant.extend(self.parameters.clone());
        grant
    }
}
