use reqwest::Client;
use serde::{Deserialize, Serialize};

use crate::{NetherNetError, Result};

use super::{AuthConfig, XboxAuthorization, auth_error, parse_expiry, xbox_live::UserToken};

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct CachedXstsToken {
    pub user_hash: String,
    pub token: String,
    pub expires_at: i64,
    pub relying_party: String,
}

impl CachedXstsToken {
    pub fn authorization(&self) -> XboxAuthorization {
        XboxAuthorization {
            user_hash: self.user_hash.clone(),
            token: self.token.clone(),
            expires_at: self.expires_at,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct XstsRequest<'a> {
    relying_party: &'a str,
    token_type: &'static str,
    properties: XstsProperties<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct XstsProperties<'a> {
    sandbox_id: &'static str,
    user_tokens: [&'a str; 1],
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct XstsResponse {
    not_after: String,
    token: String,
    display_claims: DisplayClaims,
}

#[derive(Deserialize)]
struct DisplayClaims {
    xui: Vec<XuiClaim>,
}

#[derive(Deserialize)]
struct XuiClaim {
    uhs: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct XstsError {
    #[serde(default, rename = "XErr")]
    xerr: Option<u64>,
    #[serde(default)]
    message: String,
}

pub(super) async fn exchange(
    client: &Client,
    config: &AuthConfig,
    user_token: &UserToken,
) -> Result<CachedXstsToken> {
    if user_token.expires_at <= super::unix_now()? {
        return Err(NetherNetError::Authentication(
            "Xbox User Token expired before XSTS exchange".to_owned(),
        ));
    }
    let body = XstsRequest {
        relying_party: &config.relying_party,
        token_type: "JWT",
        properties: XstsProperties {
            sandbox_id: "RETAIL",
            user_tokens: [&user_token.token],
        },
    };
    let response = client
        .post(config.endpoints.xsts_authorize.clone())
        .header("x-xbl-contract-version", "1")
        .header(reqwest::header::ACCEPT, "application/json")
        .json(&body)
        .send()
        .await?;
    let status = response.status();
    if !status.is_success() {
        let detail = response
            .json::<XstsError>()
            .await
            .map(format_xsts_error)
            .unwrap_or_default();
        return Err(auth_error("XSTS exchange", status, &detail));
    }
    let wire: XstsResponse = response.json().await?;
    let response_hash = wire
        .display_claims
        .xui
        .into_iter()
        .next()
        .ok_or_else(|| {
            NetherNetError::Authentication("XSTS response omitted the xui claim".to_owned())
        })?
        .uhs;
    if response_hash != user_token.user_hash {
        return Err(NetherNetError::Authentication(
            "XSTS user hash did not match the Xbox User Token".to_owned(),
        ));
    }
    Ok(CachedXstsToken {
        user_hash: response_hash,
        token: wire.token,
        expires_at: parse_expiry(&wire.not_after)?,
        relying_party: config.relying_party.clone(),
    })
}

fn format_xsts_error(error: XstsError) -> String {
    let message = match error.xerr {
        Some(2_148_916_227) => "the Xbox account is banned".to_owned(),
        Some(2_148_916_229) => "the Xbox account is restricted by family settings".to_owned(),
        Some(2_148_916_233) => "the Microsoft account has no Xbox profile".to_owned(),
        Some(2_148_916_234) => "the Xbox Terms of Service have not been accepted".to_owned(),
        Some(2_148_916_235) => "Xbox Live is unavailable in the account region".to_owned(),
        Some(2_148_916_236) => "the account must provide proof of age".to_owned(),
        Some(2_148_916_238) => "the child account must be added to an adult family".to_owned(),
        Some(code) => format!("Xbox error {code}"),
        None => String::new(),
    };
    match (message.is_empty(), error.message.trim().is_empty()) {
        (false, false) => format!("{message}: {}", error.message.trim()),
        (false, true) => message,
        (true, false) => error.message,
        (true, true) => String::new(),
    }
}
