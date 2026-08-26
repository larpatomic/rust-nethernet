//! Realm invite URL normalization.

use url::Url;

use crate::{NetherNetError, Result};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct InviteCode(String);

impl InviteCode {
    pub fn parse(input: &str) -> Result<Self> {
        let input = input.trim();
        if input.is_empty() {
            return Err(NetherNetError::Realms(
                "Realm invite code cannot be empty".to_owned(),
            ));
        }
        let code = if input.contains("://") {
            let url = Url::parse(input)?;
            if url.scheme() != "https"
                || !url
                    .host_str()
                    .is_some_and(|host| host.eq_ignore_ascii_case("realms.gg"))
                || url.query().is_some()
                || url.fragment().is_some()
            {
                return Err(NetherNetError::Realms(
                    "invite URL must be an https://realms.gg link without a query".to_owned(),
                ));
            }
            let mut segments = url
                .path_segments()
                .ok_or_else(|| NetherNetError::Realms("Realm invite URL has no code".to_owned()))?;
            let code = segments
                .next()
                .filter(|code| !code.is_empty())
                .ok_or_else(|| NetherNetError::Realms("Realm invite URL has no code".to_owned()))?;
            if segments.any(|segment| !segment.is_empty()) {
                return Err(NetherNetError::Realms(
                    "Realm invite URL contains extra path segments".to_owned(),
                ));
            }
            code.to_owned()
        } else {
            input.to_owned()
        };
        if code.len() > 128
            || !code
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(NetherNetError::Realms(
                "Realm invite code contains unsupported characters".to_owned(),
            ));
        }
        Ok(Self(code))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_codes_and_official_links() {
        assert_eq!(InviteCode::parse(" ABC-123 ").unwrap().as_str(), "ABC-123");
        assert_eq!(
            InviteCode::parse("https://realms.gg/ABC_123")
                .unwrap()
                .as_str(),
            "ABC_123"
        );
    }

    #[test]
    fn rejects_path_and_query_injection() {
        assert!(InviteCode::parse("../../worlds").is_err());
        assert!(InviteCode::parse("https://realms.gg/ABC?x=1").is_err());
        assert!(InviteCode::parse("https://example.com/ABC").is_err());
    }
}
