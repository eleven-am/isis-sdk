//! `application/x-www-form-urlencoded` bodies of token and introspection requests.

use std::collections::BTreeMap;

use bytes::Bytes;

/// The members of a form, one value per name.
pub(crate) type Form = BTreeMap<String, String>;

/// The body that carries `form`, sorted by name.
pub(crate) fn encode(form: &Form) -> Bytes {
    Bytes::from(
        form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish(),
    )
}

/// `text` escaped the way form values are, which client credentials in a Basic header also use.
pub(crate) fn escape(text: &str) -> String {
    form_urlencoded::byte_serialize(text.as_bytes()).collect()
}
