use std::time::{Duration, Instant};

use reqwest::Client;
use serde::Deserialize;
use tokio::sync::broadcast;
use url::Url;

use crate::{NetherNetError, Result};

use super::{AuthConfig, DeviceCodePrompt, OAuthToken, auth_error, unix_now};

const DEVICE_CODE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

#[derive(Deserialize)]
struct DeviceCodeResponse {
    device_code: String,
    user_code: String,
    verification_uri: Url,
    #[serde(default)]
    verification_uri_complete: Option<Url>,
    #[serde(default)]
    message: Option<String>,
    expires_in: u64,
    interval: Option<u64>,
}

#[derive(Deserialize)]
struct OAuthTokenResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    token_type: String,
    #[serde(default)]
    scope: Option<String>,
    expires_in: u64,
}

#[derive(Deserialize)]
struct OAuthErrorResponse {
    error: String,
    #[serde(default)]
    error_description: String,
}

pub(super) async fn acquire_oauth_token(
    client: &Client,
    config: &AuthConfig,
    prompt_tx: &broadcast::Sender<DeviceCodePrompt>,
    cached: Option<&OAuthToken>,
) -> Result<OAuthToken> {
    if let Some(token) = cached {
        let belongs_to_client =
            token.client_id == config.client_id && token.scopes == config.scopes;
        if token.valid_for(config)? {
            tracing::debug!("using cached Microsoft access token");
            return Ok(token.clone());
        }
        if belongs_to_client && token.refresh_token.is_some() {
            match refresh(client, config, token).await {
                Ok(refreshed) => return Ok(refreshed),
                Err(error) => tracing::debug!(%error, "Microsoft refresh token was rejected"),
            }
        }
    }

    let code = request_device_code(client, config).await?;
    let interval = Duration::from_secs(code.interval.unwrap_or(5).max(1));
    let expires_in = Duration::from_secs(code.expires_in);
    let prompt = DeviceCodePrompt {
        user_code: code.user_code.clone(),
        verification_uri: code.verification_uri.clone(),
        verification_uri_complete: code.verification_uri_complete.clone(),
        message: code.message.clone(),
        expires_in,
        poll_interval: interval,
    };
    let _ = prompt_tx.send(prompt);
    poll(client, config, &code.device_code, expires_in, interval).await
}

async fn request_device_code(client: &Client, config: &AuthConfig) -> Result<DeviceCodeResponse> {
    let scopes = config.scopes.join(" ");
    let response = client
        .post(config.endpoints.device_code.clone())
        .form(&[
            ("client_id", config.client_id.as_str()),
            ("scope", scopes.as_str()),
        ])
        .send()
        .await?;
    let status = response.status();
    if !status.is_success() {
        let detail = oauth_error_detail(response).await;
        return Err(auth_error("Microsoft device-code request", status, &detail));
    }
    response.json().await.map_err(NetherNetError::from)
}

async fn refresh(client: &Client, config: &AuthConfig, cached: &OAuthToken) -> Result<OAuthToken> {
    let refresh_token = cached.refresh_token.as_deref().ok_or_else(|| {
        NetherNetError::Authentication("cached Microsoft refresh token is absent".to_owned())
    })?;
    let scopes = config.scopes.join(" ");
    let response = client
        .post(config.endpoints.oauth_token.clone())
        .form(&[
            ("client_id", config.client_id.as_str()),
            ("scope", scopes.as_str()),
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
        ])
        .send()
        .await?;
    let status = response.status();
    if !status.is_success() {
        let detail = oauth_error_detail(response).await;
        return Err(auth_error("Microsoft token refresh", status, &detail));
    }
    let wire: OAuthTokenResponse = response.json().await?;
    into_token(wire, cached.refresh_token.clone(), config)
}

async fn poll(
    client: &Client,
    config: &AuthConfig,
    device_code: &str,
    expires_in: Duration,
    mut interval: Duration,
) -> Result<OAuthToken> {
    let deadline = Instant::now()
        .checked_add(expires_in.min(config.poll_timeout))
        .ok_or_else(|| {
            NetherNetError::Authentication("device-code expiry overflowed".to_owned())
        })?;
    loop {
        tokio::time::sleep(interval).await;
        if Instant::now() >= deadline {
            return Err(NetherNetError::Timeout(expires_in.min(config.poll_timeout)));
        }
        let response = client
            .post(config.endpoints.oauth_token.clone())
            .form(&[
                ("client_id", config.client_id.as_str()),
                ("grant_type", DEVICE_CODE_GRANT),
                ("device_code", device_code),
            ])
            .send()
            .await?;
        if response.status().is_success() {
            let wire: OAuthTokenResponse = response.json().await?;
            return into_token(wire, None, config);
        }

        let status = response.status();
        let error: OAuthErrorResponse = response.json().await.map_err(|parse_error| {
            NetherNetError::Authentication(format!(
                "Microsoft token poll failed with HTTP {status} and an invalid response: {parse_error}"
            ))
        })?;
        match error.error.as_str() {
            "authorization_pending" => {}
            "slow_down" => interval = interval.saturating_add(Duration::from_secs(5)),
            "authorization_declined" | "expired_token" | "bad_verification_code" => {
                return Err(NetherNetError::Authentication(format!(
                    "Microsoft device authorization failed ({}): {}",
                    error.error, error.error_description
                )));
            }
            _ => {
                return Err(NetherNetError::Authentication(format!(
                    "Microsoft token poll failed with HTTP {status} ({}): {}",
                    error.error, error.error_description
                )));
            }
        }
    }
}

fn into_token(
    wire: OAuthTokenResponse,
    old_refresh: Option<String>,
    config: &AuthConfig,
) -> Result<OAuthToken> {
    let expires_in = i64::try_from(wire.expires_in).map_err(|_| {
        NetherNetError::Authentication("Microsoft token lifetime does not fit i64".to_owned())
    })?;
    Ok(OAuthToken {
        client_id: config.client_id.clone(),
        scopes: config.scopes.clone(),
        access_token: wire.access_token,
        refresh_token: wire.refresh_token.or(old_refresh),
        token_type: wire.token_type,
        scope: wire.scope,
        expires_at: unix_now()?.saturating_add(expires_in),
    })
}

async fn oauth_error_detail(response: reqwest::Response) -> String {
    response
        .json::<OAuthErrorResponse>()
        .await
        .map(|error| format!("{} ({})", error.error_description, error.error))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_string_contains, method, path},
    };

    use super::*;
    use crate::auth::{AuthEndpoints, PrismarineAuth};

    #[tokio::test]
    async fn refresh_retains_unrotated_refresh_token() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .and(body_string_contains("grant_type=refresh_token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "new-access",
                "token_type": "Bearer",
                "expires_in": 3600
            })))
            .mount(&server)
            .await;
        let directory = tempdir().unwrap();
        let config = test_config(&server, directory.path().join("cache.json"));
        let auth = PrismarineAuth::new(config.clone()).unwrap();
        let cached = OAuthToken {
            client_id: config.client_id.clone(),
            scopes: config.scopes.clone(),
            access_token: "expired".to_owned(),
            refresh_token: Some("refresh-secret".to_owned()),
            token_type: "Bearer".to_owned(),
            scope: None,
            expires_at: 0,
        };
        let token = acquire_oauth_token(&auth.client, &config, &auth.prompt_tx, Some(&cached))
            .await
            .unwrap();
        assert_eq!(token.access_token, "new-access");
        assert_eq!(token.refresh_token.as_deref(), Some("refresh-secret"));
    }

    pub(crate) fn test_config(server: &MockServer, cache_path: std::path::PathBuf) -> AuthConfig {
        let url = |path: &str| Url::parse(&format!("{}{}", server.uri(), path)).unwrap();
        let mut config = AuthConfig::new("test-client", cache_path);
        config.endpoints = AuthEndpoints {
            device_code: url("/devicecode"),
            oauth_token: url("/token"),
            xbox_user_auth: url("/user/authenticate"),
            xsts_authorize: url("/xsts/authorize"),
        };
        config
    }
}
