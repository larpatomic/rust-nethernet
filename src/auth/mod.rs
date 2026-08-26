//! Microsoft device-code, Xbox Live, and XSTS authentication.

mod device_code;
mod xbox_live;
mod xsts;

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use async_trait::async_trait;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, broadcast};
use url::Url;

use crate::{NetherNetError, Result};

/// XSTS relying party used by the Bedrock Realms service.
pub const REALMS_RELYING_PARTY: &str = "https://pocket.realms.minecraft.net/";

const DEFAULT_SCOPES: [&str; 2] = ["XboxLive.signin", "offline_access"];
const EXPIRY_MARGIN_SECONDS: i64 = 60;

/// Authentication service endpoints. Public fields allow deterministic local
/// integration tests and private service mirrors without changing protocol code.
#[derive(Clone, Debug)]
pub struct AuthEndpoints {
    pub device_code: Url,
    pub oauth_token: Url,
    pub xbox_user_auth: Url,
    pub xsts_authorize: Url,
}

impl Default for AuthEndpoints {
    fn default() -> Self {
        Self {
            device_code: Url::parse(
                "https://login.microsoftonline.com/consumers/oauth2/v2.0/devicecode",
            )
            .expect("the built-in Microsoft device-code URL is valid"),
            oauth_token: Url::parse(
                "https://login.microsoftonline.com/consumers/oauth2/v2.0/token",
            )
            .expect("the built-in Microsoft token URL is valid"),
            xbox_user_auth: Url::parse("https://user.auth.xboxlive.com/user/authenticate")
                .expect("the built-in Xbox user-auth URL is valid"),
            xsts_authorize: Url::parse("https://xsts.auth.xboxlive.com/xsts/authorize")
                .expect("the built-in XSTS URL is valid"),
        }
    }
}

/// Settings for the consumer Microsoft OAuth flow.
#[derive(Clone, Debug)]
pub struct AuthConfig {
    pub client_id: String,
    pub scopes: Vec<String>,
    pub cache_path: PathBuf,
    pub request_timeout: Duration,
    pub poll_timeout: Duration,
    pub relying_party: String,
    pub endpoints: AuthEndpoints,
}

impl AuthConfig {
    /// Creates a flow for a registered public-client application.
    ///
    /// Microsoft no longer permits applications to borrow Minecraft's private
    /// OAuth registration. The ID must have public-client/device-code support.
    pub fn new(client_id: impl Into<String>, cache_path: impl Into<PathBuf>) -> Self {
        Self {
            client_id: client_id.into(),
            scopes: DEFAULT_SCOPES.iter().map(ToString::to_string).collect(),
            cache_path: cache_path.into(),
            request_timeout: Duration::from_secs(20),
            poll_timeout: Duration::from_secs(15 * 60),
            relying_party: REALMS_RELYING_PARTY.to_owned(),
            endpoints: AuthEndpoints::default(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.client_id.trim().is_empty() {
            return Err(NetherNetError::InvalidConfig(
                "Microsoft OAuth client ID cannot be empty".to_owned(),
            ));
        }
        if self.scopes.is_empty() || self.scopes.iter().any(|scope| scope.trim().is_empty()) {
            return Err(NetherNetError::InvalidConfig(
                "at least one non-empty Microsoft OAuth scope is required".to_owned(),
            ));
        }
        if self.request_timeout.is_zero() || self.poll_timeout.is_zero() {
            return Err(NetherNetError::InvalidConfig(
                "authentication timeouts must be non-zero".to_owned(),
            ));
        }
        if self.relying_party.trim().is_empty() {
            return Err(NetherNetError::InvalidConfig(
                "XSTS relying party cannot be empty".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Information safe to display while the user completes Microsoft sign-in.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceCodePrompt {
    pub user_code: String,
    pub verification_uri: Url,
    pub verification_uri_complete: Option<Url>,
    pub message: Option<String>,
    pub expires_in: Duration,
    pub poll_interval: Duration,
}

/// A short-lived Realms XSTS credential.
#[derive(Clone)]
pub struct XboxAuthorization {
    user_hash: String,
    token: String,
    expires_at: i64,
}

impl XboxAuthorization {
    /// Constructs an authorization obtained by another compatible token store.
    pub fn new(
        user_hash: impl Into<String>,
        token: impl Into<String>,
        expires_at_unix: i64,
    ) -> Self {
        Self {
            user_hash: user_hash.into(),
            token: token.into(),
            expires_at: expires_at_unix,
        }
    }

    pub fn user_hash(&self) -> &str {
        &self.user_hash
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    pub const fn expires_at_unix(&self) -> i64 {
        self.expires_at
    }

    /// Value for the HTTP `Authorization` header.
    pub fn authorization_header(&self) -> String {
        format!("XBL3.0 x={};{}", self.user_hash, self.token)
    }
}

impl std::fmt::Debug for XboxAuthorization {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("XboxAuthorization")
            .field("user_hash", &self.user_hash)
            .field("token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Object-safe authentication flow used by the UI and Realms client.
#[async_trait]
pub trait AuthFlow: Send + Sync + 'static {
    async fn authenticate(&self) -> Result<XboxAuthorization>;
}

/// Prismarine-compatible Microsoft → Xbox User Token → XSTS flow.
pub struct PrismarineAuth {
    client: Client,
    config: AuthConfig,
    prompt_tx: broadcast::Sender<DeviceCodePrompt>,
    flow_lock: Mutex<()>,
}

impl PrismarineAuth {
    pub fn new(config: AuthConfig) -> Result<Self> {
        config.validate()?;
        let client = Client::builder()
            .timeout(config.request_timeout)
            .user_agent(concat!("rust-nethernet/", env!("CARGO_PKG_VERSION")))
            .build()?;
        let (prompt_tx, _) = broadcast::channel(8);
        Ok(Self {
            client,
            config,
            prompt_tx,
            flow_lock: Mutex::new(()),
        })
    }

    pub fn config(&self) -> &AuthConfig {
        &self.config
    }

    /// Subscribe before calling [`AuthFlow::authenticate`] to display login
    /// instructions when no reusable token exists.
    pub fn subscribe_device_codes(&self) -> broadcast::Receiver<DeviceCodePrompt> {
        self.prompt_tx.subscribe()
    }

    async fn authenticate_inner(&self) -> Result<XboxAuthorization> {
        let mut cache = AuthCache::load(&self.config.cache_path).await?;
        if let Some(cached) = cache.valid_xsts(&self.config.relying_party)? {
            return Ok(cached);
        }

        let oauth = device_code::acquire_oauth_token(
            &self.client,
            &self.config,
            &self.prompt_tx,
            cache.oauth.as_ref(),
        )
        .await?;
        cache.oauth = Some(oauth.clone());
        cache.save(&self.config.cache_path).await?;

        let user_token = xbox_live::exchange(&self.client, &self.config, &oauth).await?;
        let xsts = xsts::exchange(&self.client, &self.config, &user_token).await?;
        let authorization = xsts.authorization();
        cache.xsts = Some(xsts);
        cache.save(&self.config.cache_path).await?;
        Ok(authorization)
    }
}

#[async_trait]
impl AuthFlow for PrismarineAuth {
    #[tracing::instrument(skip(self))]
    async fn authenticate(&self) -> Result<XboxAuthorization> {
        let _guard = self.flow_lock.lock().await;
        self.authenticate_inner().await
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct OAuthToken {
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    scopes: Vec<String>,
    access_token: String,
    refresh_token: Option<String>,
    token_type: String,
    scope: Option<String>,
    expires_at: i64,
}

impl OAuthToken {
    fn valid_for(&self, config: &AuthConfig) -> Result<bool> {
        Ok(self.client_id == config.client_id
            && self.scopes == config.scopes
            && self.expires_at.saturating_sub(unix_now()?) > EXPIRY_MARGIN_SECONDS)
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct AuthCache {
    #[serde(default)]
    oauth: Option<OAuthToken>,
    #[serde(default)]
    xsts: Option<xsts::CachedXstsToken>,
}

impl AuthCache {
    async fn load(path: &Path) -> Result<Self> {
        match tokio::fs::read(path).await {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|error| {
                NetherNetError::Authentication(format!(
                    "token cache {} is invalid JSON: {error}",
                    path.display()
                ))
            }),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error.into()),
        }
    }

    async fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            tokio::fs::create_dir_all(parent).await?;
        }
        let bytes = serde_json::to_vec_pretty(self)?;
        write_private(path, &bytes).await
    }

    fn valid_xsts(&self, relying_party: &str) -> Result<Option<XboxAuthorization>> {
        let Some(token) = self
            .xsts
            .as_ref()
            .filter(|token| token.relying_party == relying_party)
        else {
            return Ok(None);
        };
        if token.expires_at.saturating_sub(unix_now()?) <= EXPIRY_MARGIN_SECONDS {
            return Ok(None);
        }
        Ok(Some(token.authorization()))
    }
}

#[cfg(unix)]
async fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut options = tokio::fs::OpenOptions::new();
    options.create(true).truncate(true).write(true).mode(0o600);
    let mut file = options.open(path).await?;
    tokio::io::AsyncWriteExt::write_all(&mut file, bytes).await?;
    tokio::io::AsyncWriteExt::flush(&mut file).await?;
    Ok(())
}

#[cfg(not(unix))]
async fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = tokio::fs::OpenOptions::new();
    options.create(true).truncate(true).write(true);
    let mut file = options.open(path).await?;
    tokio::io::AsyncWriteExt::write_all(&mut file, bytes).await?;
    tokio::io::AsyncWriteExt::flush(&mut file).await?;
    Ok(())
}

fn unix_now() -> Result<i64> {
    let duration = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| {
            NetherNetError::Authentication(format!("system clock predates Unix epoch: {error}"))
        })?;
    i64::try_from(duration.as_secs()).map_err(|_| {
        NetherNetError::Authentication("system clock does not fit an i64 timestamp".to_owned())
    })
}

fn parse_expiry(value: &str) -> Result<i64> {
    use time::{OffsetDateTime, format_description::well_known::Rfc3339};

    OffsetDateTime::parse(value, &Rfc3339)
        .map(OffsetDateTime::unix_timestamp)
        .map_err(|error| {
            NetherNetError::Authentication(format!(
                "Xbox returned an invalid token expiry timestamp: {error}"
            ))
        })
}

fn auth_error(operation: &str, status: reqwest::StatusCode, detail: &str) -> NetherNetError {
    let detail = detail.trim();
    let suffix = if detail.is_empty() {
        String::new()
    } else {
        format!(": {detail}")
    };
    NetherNetError::Authentication(format!("{operation} failed with HTTP {status}{suffix}"))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tempfile::tempdir;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_string_contains, method, path},
    };

    use super::*;

    #[test]
    fn authorization_debug_redacts_token() {
        let authorization = XboxAuthorization {
            user_hash: "user-hash".to_owned(),
            token: "secret-token".to_owned(),
            expires_at: 1,
        };
        let debug = format!("{authorization:?}");
        assert!(!debug.contains("secret-token"));
        assert_eq!(
            authorization.authorization_header(),
            "XBL3.0 x=user-hash;secret-token"
        );
    }

    #[test]
    fn auth_flow_is_send_sync_static() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<PrismarineAuth>();
        assert_bounds::<Arc<dyn AuthFlow>>();
    }

    #[tokio::test]
    async fn cached_oauth_exchanges_for_xsts_and_reuses_cache() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/user/authenticate"))
            .and(body_string_contains("d=oauth-access"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "NotAfter": "2099-01-01T00:00:00Z",
                "Token": "user-token",
                "DisplayClaims": { "xui": [{ "uhs": "user-hash" }] }
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/xsts/authorize"))
            .and(body_string_contains(REALMS_RELYING_PARTY))
            .and(body_string_contains("user-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "NotAfter": "2099-01-01T00:00:00Z",
                "Token": "xsts-secret",
                "DisplayClaims": { "xui": [{ "uhs": "user-hash" }] }
            })))
            .mount(&server)
            .await;

        let directory = tempdir().unwrap();
        let cache_path = directory.path().join("auth.json");
        AuthCache {
            oauth: Some(OAuthToken {
                client_id: "test-client".to_owned(),
                scopes: DEFAULT_SCOPES.iter().map(ToString::to_string).collect(),
                access_token: "oauth-access".to_owned(),
                refresh_token: Some("refresh-secret".to_owned()),
                token_type: "Bearer".to_owned(),
                scope: Some("XboxLive.signin offline_access".to_owned()),
                expires_at: unix_now().unwrap() + 3_600,
            }),
            xsts: None,
        }
        .save(&cache_path)
        .await
        .unwrap();
        let base_url = |endpoint: &str| {
            Url::parse(&format!("{}{endpoint}", server.uri())).expect("mock URL is valid")
        };
        let mut config = AuthConfig::new("test-client", cache_path);
        config.endpoints = AuthEndpoints {
            device_code: base_url("/devicecode"),
            oauth_token: base_url("/token"),
            xbox_user_auth: base_url("/user/authenticate"),
            xsts_authorize: base_url("/xsts/authorize"),
        };
        let auth = PrismarineAuth::new(config).unwrap();

        let first = auth.authenticate().await.unwrap();
        assert_eq!(
            first.authorization_header(),
            "XBL3.0 x=user-hash;xsts-secret"
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 2);

        let second = auth.authenticate().await.unwrap();
        assert_eq!(second.token(), "xsts-secret");
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn device_code_prompt_drives_complete_login() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/devicecode"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "device_code": "private-device-code",
                "user_code": "ABCD-EFGH",
                "verification_uri": "https://microsoft.com/link",
                "verification_uri_complete": "https://microsoft.com/link?otc=ABCD-EFGH",
                "message": "Open the link and enter the code",
                "expires_in": 60,
                "interval": 1
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .and(body_string_contains("private-device-code"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "oauth-access",
                "refresh_token": "refresh-secret",
                "token_type": "Bearer",
                "expires_in": 3600
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/user/authenticate"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "NotAfter": "2099-01-01T00:00:00Z",
                "Token": "user-token",
                "DisplayClaims": { "xui": [{ "uhs": "user-hash" }] }
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/xsts/authorize"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "NotAfter": "2099-01-01T00:00:00Z",
                "Token": "xsts-secret",
                "DisplayClaims": { "xui": [{ "uhs": "user-hash" }] }
            })))
            .mount(&server)
            .await;

        let directory = tempdir().unwrap();
        let cache_path = directory.path().join("auth.json");
        let base_url = |endpoint: &str| {
            Url::parse(&format!("{}{endpoint}", server.uri())).expect("mock URL is valid")
        };
        let mut config = AuthConfig::new("test-client", &cache_path);
        config.endpoints = AuthEndpoints {
            device_code: base_url("/devicecode"),
            oauth_token: base_url("/token"),
            xbox_user_auth: base_url("/user/authenticate"),
            xsts_authorize: base_url("/xsts/authorize"),
        };
        let auth = PrismarineAuth::new(config).unwrap();
        let mut prompts = auth.subscribe_device_codes();

        let (authorization, prompt) = tokio::join!(auth.authenticate(), prompts.recv());
        let authorization = authorization.unwrap();
        let prompt = prompt.unwrap();
        assert_eq!(prompt.user_code, "ABCD-EFGH");
        assert_eq!(
            prompt.verification_uri.as_str(),
            "https://microsoft.com/link"
        );
        assert_eq!(authorization.user_hash(), "user-hash");
        assert!(cache_path.exists());
    }
}
