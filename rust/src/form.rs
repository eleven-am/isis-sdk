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

/// `endpoint` with `parameters` set in its query: existing members of the same name are replaced,
/// the rest kept, and the query written in name order.
pub(crate) fn with_query(endpoint: &str, parameters: &Form) -> String {
    let (location, fragment) = endpoint
        .split_once('#')
        .map_or((endpoint, None), |(location, fragment)| {
            (location, Some(fragment))
        });
    let (base, existing) = location.split_once('?').unwrap_or((location, ""));
    let mut query: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, value) in form_urlencoded::parse(existing.as_bytes()) {
        query
            .entry(name.into_owned())
            .or_default()
            .push(value.into_owned());
    }
    for (name, value) in parameters {
        query.insert(name.clone(), vec![value.clone()]);
    }
    let mut serializer = form_urlencoded::Serializer::new(String::new());
    for (name, values) in &query {
        for value in values {
            serializer.append_pair(name, value);
        }
    }
    let mut located = format!("{base}?{}", serializer.finish());
    if let Some(fragment) = fragment {
        located.push('#');
        located.push_str(fragment);
    }
    located
}
