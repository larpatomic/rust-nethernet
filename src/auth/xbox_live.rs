use reqwest::Client;
use serde::{Deserialize, Serialize};

use crate::{NetherNetError, Result};

use super::{AuthConfig, OAuthToken, auth_error, parse_expiry};

#[derive(Clone)]
pub(super) struct UserToken {
    pub token: String,
    pub user_hash: String,
    pub expires_at: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct UserTokenRequest<'a> {
    relying_party: &'static str,
    token_type: &'static str,
    properties: UserTokenProperties<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct UserTokenProperties<'a> {
    auth_method: &'static str,
    site_name: &'static str,
    rps_ticket: &'a str,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct UserTokenResponse {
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

pub(super) async fn exchange(
    client: &Client,
    config: &AuthConfig,
    oauth: &OAuthToken,
) -> Result<UserToken> {
    let rps_ticket = format!("d={}", oauth.access_token);
    let body = UserTokenRequest {
        relying_party: "http://auth.xboxlive.com",
        token_type: "JWT",
        properties: UserTokenProperties {
            auth_method: "RPS",
            site_name: "user.auth.xboxlive.com",
            rps_ticket: &rps_ticket,
        },
    };
    let response = client
        .post(config.endpoints.xbox_user_auth.clone())
        .header("x-xbl-contract-version", "2")
        .header(reqwest::header::ACCEPT, "application/json")
        .json(&body)
        .send()
        .await?;
    let status = response.status();
    if !status.is_success() {
        let detail = xbox_error_detail(response).await;
        return Err(auth_error("Xbox User Token exchange", status, &detail));
    }
    let wire: UserTokenResponse = response.json().await?;
    let user_hash = wire
        .display_claims
        .xui
        .into_iter()
        .next()
        .ok_or_else(|| {
            NetherNetError::Authentication(
                "Xbox User Token response omitted the xui claim".to_owned(),
            )
        })?
        .uhs;
    Ok(UserToken {
        token: wire.token,
        user_hash,
        expires_at: parse_expiry(&wire.not_after)?,
    })
}

async fn xbox_error_detail(response: reqwest::Response) -> String {
    response
        .json::<serde_json::Value>()
        .await
        .ok()
        .and_then(|value| {
            value
                .get("Message")
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned)
        })
        .unwrap_or_default()
}
