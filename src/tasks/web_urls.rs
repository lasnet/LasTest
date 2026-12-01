use crate::scope::parse_target_url;
use url::Url;

const STATIC_EXTENSIONS: &[&str] = &[
    "jpg", "jpeg", "png", "gif", "webp", "svg", "ico", "css", "js", "mjs", "cjs", "map", "woff",
    "woff2", "ttf", "eot", "otf", "pdf", "zip", "rar", "7z", "tar", "gz", "mp4", "mp3", "avi",
    "mov", "m4a", "wav",
];

const TRACKING_KEYS: &[&str] = &[
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "gclid",
    "fbclid",
    "yclid",
    "mc_cid",
    "mc_eid",
    "ref",
    "ref_src",
    "spm",
];

pub(super) fn is_static(url: &Url) -> bool {
    url.path().rsplit_once('.').is_some_and(|(_, extension)| {
        STATIC_EXTENSIONS
            .iter()
            .any(|item| extension.eq_ignore_ascii_case(item))
    })
}

pub(super) fn normalize_str(raw: &str) -> Option<Url> {
    normalize(parse_target_url(raw).ok()?)
}

pub(super) fn normalize(mut url: Url) -> Option<Url> {
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || is_static(&url)
    {
        return None;
    }

    url.set_fragment(None);
    if url.query().is_some() {
        let mut pairs: Vec<_> = url
            .query_pairs()
            .filter(|(key, _)| !TRACKING_KEYS.contains(&key.as_ref()))
            .collect();
        pairs.sort_unstable();
        let query = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs)
            .finish();
        url.set_query((!query.is_empty()).then_some(&query));
    }
    Some(url)
}
