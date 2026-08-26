//! Mojang Bedrock Realms REST API client.

mod invite;
pub mod types;

use std::{sync::Arc, time::Duration};

use bytes::{Bytes, BytesMut};
use futures_util::StreamExt;
use reqwest::{Client, Method, StatusCode};
use serde::de::DeserializeOwned;
use url::Url;

use crate::{AuthFlow, NetherNetClient, NetherNetConfig, NetherNetError, NetherNetSession, Result};

use invite::InviteCode;
pub use types::{
    JoinResponse, NetherNetJoinParameters, RealmAddress, RealmConnection, RealmPlayer, RealmSlot,
    RealmWorld,
};

const MAX_SUCCESS_BODY: usize = 4 * 1024 * 1024;
const MAX_ERROR_BODY: usize = 64 * 1024;

/// Authenticated client for Bedrock Realms metadata and join endpoints.
pub struct RealmsClient {
    client: Client,
    auth: Arc<dyn AuthFlow>,
    endpoint: Url,
    client_version: String,
    max_retries: u8,
    retry_delay: Duration,
}

impl RealmsClient {
    pub fn new(config: &NetherNetConfig, auth: Arc<dyn AuthFlow>) -> Result<Self> {
        config.validate()?;
        let client = Client::builder()
            .timeout(config.connect_timeout)
            .user_agent("MCPE/UWP")
            .build()?;
        let mut endpoint = config.realms_endpoint.clone();
        if !endpoint.path().ends_with('/') {
            endpoint.set_path(&format!("{}/", endpoint.path()));
        }
        Ok(Self {
            client,
            auth,
            endpoint,
            client_version: config.compatibility.realms_version.clone(),
            max_retries: 4,
            retry_delay: Duration::from_secs(1),
        })
    }

    pub fn endpoint(&self) -> &Url {
        &self.endpoint
    }

    /// Resolve either a raw invite code or an official `realms.gg` URL.
    #[tracing::instrument(skip(self, invite), fields(invite_length))]
    pub async fn resolve_invite(&self, invite: &str) -> Result<RealmWorld> {
        let invite = InviteCode::parse(invite)?;
        tracing::Span::current().record("invite_length", invite.as_str().len());
        self.get_json(&format!("worlds/v1/link/{}", invite.as_str()))
            .await
    }

    /// Accept an invite-link membership. Calling this may mutate the account's
    /// joined-Realm list.
    #[tracing::instrument(skip(self, invite), fields(invite_length))]
    pub async fn accept_invite(&self, invite: &str) -> Result<()> {
        let invite = InviteCode::parse(invite)?;
        tracing::Span::current().record("invite_length", invite.as_str().len());
        let url = self.route(&format!("invites/v1/link/accept/{}", invite.as_str()))?;
        self.execute(Method::POST, url).await.map(|_| ())
    }

    /// Retrieve the current direct Bedrock server address for a Realm.
    #[tracing::instrument(skip(self), fields(realm_id))]
    pub async fn join(&self, realm_id: u64) -> Result<JoinResponse> {
        self.get_json(&format!("worlds/{realm_id}/join")).await
    }

    /// Resolve an invite, accept membership if needed, and obtain join data.
    pub async fn resolve_and_join(&self, invite: &str) -> Result<RealmConnection> {
        let mut world = self.resolve_invite(invite).await?;
        if !world.member {
            self.accept_invite(invite).await?;
            world.member = true;
        }
        let join = self.join(world.id).await?;
        let invite_code = InviteCode::parse(invite)?.as_str().to_owned();
        Ok(RealmConnection {
            invite_code,
            world,
            join,
        })
    }

    /// Join and connect when a private Realms-compatible service provides the
    /// optional `netherNet` signaling extension.
    ///
    /// Mojang's standard Realms API normally returns only a direct `RakNet`
    /// address. In that case this method returns an explicit compatibility
    /// error and [`Self::resolve_and_join`] remains usable.
    pub async fn connect_nethernet(
        &self,
        invite: &str,
        config: &NetherNetConfig,
    ) -> Result<(RealmConnection, NetherNetSession)> {
        let connection = self.resolve_and_join(invite).await?;
        let parameters = connection.join.nethernet.as_ref().ok_or_else(|| {
            NetherNetError::Realms(format!(
                "Realm {} returned direct RakNet address {} without NetherNet signaling parameters",
                connection.world.id, connection.join.address
            ))
        })?;
        let session = NetherNetClient::new(config.clone())?
            .connect_relay(
                parameters.signaling_endpoint.clone(),
                &parameters.network_id,
                &parameters.authorization,
            )
            .await?;
        Ok((connection, session))
    }

    async fn get_json<T: DeserializeOwned>(&self, route: &str) -> Result<T> {
        let url = self.route(route)?;
        let body = self.execute(Method::GET, url).await?;
        serde_json::from_slice(&body).map_err(|error| {
            NetherNetError::Realms(format!("Realms returned invalid JSON: {error}"))
        })
    }

    fn route(&self, route: &str) -> Result<Url> {
        self.endpoint.join(route).map_err(NetherNetError::from)
    }

    async fn execute(&self, method: Method, url: Url) -> Result<Bytes> {
        for attempt in 0..=self.max_retries {
            let authorization = self.auth.authenticate().await?.authorization_header();
            let response = self
                .client
                .request(method.clone(), url.clone())
                .header(reqwest::header::AUTHORIZATION, authorization)
                .header("Client-Version", &self.client_version)
                .header(reqwest::header::ACCEPT, "application/json")
                .send()
                .await
                .map_err(|error| realms_transport_error(&method, &error))?;
            let status = response.status();
            if status.is_success() {
                return read_limited(response, MAX_SUCCESS_BODY, &method).await;
            }

            let retryable = status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS;
            let detail =
                String::from_utf8_lossy(&read_limited(response, MAX_ERROR_BODY, &method).await?)
                    .trim()
                    .to_owned();
            if retryable && attempt < self.max_retries {
                let factor = 1_u32.checked_shl(u32::from(attempt)).unwrap_or(u32::MAX);
                let delay = self.retry_delay.saturating_mul(factor);
                tracing::warn!(%status, attempt, ?delay, "retrying Bedrock Realms request");
                tokio::time::sleep(delay).await;
                continue;
            }
            let suffix = if detail.is_empty() {
                String::new()
            } else {
                format!(": {detail}")
            };
            return Err(NetherNetError::Realms(format!(
                "{method} Realms request failed with HTTP {status}{suffix}"
            )));
        }
        Err(NetherNetError::TaskEnded)
    }
}

async fn read_limited(response: reqwest::Response, limit: usize, method: &Method) -> Result<Bytes> {
    if response
        .content_length()
        .is_some_and(|length| length > u64::try_from(limit).unwrap_or(u64::MAX))
    {
        return Err(NetherNetError::Realms(format!(
            "Realms response exceeds {limit} bytes"
        )));
    }
    let mut stream = response.bytes_stream();
    let mut body = BytesMut::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|error| realms_transport_error(method, &error))?;
        let new_length = body.len().checked_add(chunk.len()).ok_or_else(|| {
            NetherNetError::Realms("Realms response length overflowed".to_owned())
        })?;
        if new_length > limit {
            return Err(NetherNetError::Realms(format!(
                "Realms response exceeds {limit} bytes"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body.freeze())
}

fn realms_transport_error(method: &Method, error: &reqwest::Error) -> NetherNetError {
    let kind = if error.is_timeout() {
        "timeout"
    } else if error.is_connect() {
        "connection failure"
    } else if error.is_decode() {
        "decode failure"
    } else {
        "transport failure"
    };
    NetherNetError::Realms(format!("{method} Realms request failed: {kind}"))
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header, method, path},
    };

    use super::*;
    use crate::XboxAuthorization;

    struct StaticAuth;

    #[async_trait]
    impl AuthFlow for StaticAuth {
        async fn authenticate(&self) -> Result<XboxAuthorization> {
            Ok(XboxAuthorization::new("hash", "token", i64::MAX))
        }
    }

    #[tokio::test]
    async fn invite_resolution_acceptance_and_join_use_26_44_headers() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/worlds/v1/link/ABC123"))
            .and(header("Client-Version", "1.26.44"))
            .and(header("Authorization", "XBL3.0 x=hash;token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": 123,
                "name": "Test Realm",
                "member": false
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/invites/v1/link/accept/ABC123"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/worlds/123/join"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "address": "realm.example:19132",
                "pendingUpdate": false
            })))
            .mount(&server)
            .await;

        let config = NetherNetConfig {
            realms_endpoint: Url::parse(&format!("{}/", server.uri())).unwrap(),
            ..NetherNetConfig::default()
        };
        let client = RealmsClient::new(&config, Arc::new(StaticAuth)).unwrap();
        let connection = client
            .resolve_and_join("https://realms.gg/ABC123")
            .await
            .unwrap();

        assert_eq!(connection.world.name, "Test Realm");
        assert!(connection.world.member);
        assert_eq!(
            connection.join.server_address().unwrap(),
            RealmAddress {
                host: "realm.example".to_owned(),
                port: 19_132
            }
        );
    }

    #[tokio::test]
    async fn request_errors_do_not_expose_invite_codes() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/worlds/v1/link/SECRET123"))
            .respond_with(ResponseTemplate::new(404).set_body_string("invite not found"))
            .mount(&server)
            .await;
        let config = NetherNetConfig {
            realms_endpoint: Url::parse(&format!("{}/", server.uri())).unwrap(),
            ..NetherNetConfig::default()
        };
        let client = RealmsClient::new(&config, Arc::new(StaticAuth)).unwrap();

        let error = client.resolve_invite("SECRET123").await.unwrap_err();
        assert!(!error.to_string().contains("SECRET123"));
        assert!(error.to_string().contains("invite not found"));
    }
}
