use std::{
    env,
    ffi::OsString,
    fmt,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use async_trait::async_trait;
use futures_util::StreamExt;
use rust_nethernet::{
    AuthFlow, DeviceCodePrompt, NetherNetConfig, NetherNetError, Result, XboxAuthorization,
};
use serde::Deserialize;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::{ChildStderr, Command},
    sync::{Mutex, RwLock, broadcast},
};
use tokio_util::codec::{FramedRead, LinesCodec};
use url::Url;

const HELPER_SOURCE: &str = include_str!("prismarine_auth.cjs");
const PRISMARINE_AUTH_VERSION: &str = "3.1.1";
const AUTH_EXPIRY_MARGIN_SECONDS: i64 = 60;
const MAX_IPC_LINE_LENGTH: usize = 1024 * 1024;
const MAX_STDERR_BYTES: usize = 64 * 1024;
const DEFAULT_AUTH_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// Realms and Minecraft-services credentials returned by Prismarine Auth.
#[derive(Clone)]
pub(crate) struct PrismarineCredentials {
    xbox: XboxAuthorization,
    minecraft_services_token: String,
    minecraft_services_expires_at: i64,
}

impl PrismarineCredentials {
    pub(crate) fn user_hash(&self) -> &str {
        self.xbox.user_hash()
    }

    pub(crate) fn has_minecraft_services_token(&self) -> bool {
        !self.minecraft_services_token.is_empty()
    }

    fn is_valid(&self, now: i64) -> bool {
        self.xbox.expires_at_unix().saturating_sub(now) > AUTH_EXPIRY_MARGIN_SECONDS
            && self.minecraft_services_expires_at.saturating_sub(now) > AUTH_EXPIRY_MARGIN_SECONDS
    }
}

impl fmt::Debug for PrismarineCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PrismarineCredentials")
            .field("user_hash", &self.xbox.user_hash())
            .field("xsts_token", &"<redacted>")
            .field("xsts_expires_at", &self.xbox.expires_at_unix())
            .field("minecraft_services_token", &"<redacted>")
            .field(
                "minecraft_services_expires_at",
                &self.minecraft_services_expires_at,
            )
            .finish()
    }
}

/// Cached, object-safe authentication flow backed by a short-lived Node helper.
pub(crate) struct PrismarineAuthFlow {
    node_binary: OsString,
    module_directory: PathBuf,
    cache_directory: PathBuf,
    bedrock_version: String,
    timeout: Duration,
    credentials: RwLock<Option<PrismarineCredentials>>,
    flow_lock: Mutex<()>,
    prompt_tx: broadcast::Sender<DeviceCodePrompt>,
}

impl PrismarineAuthFlow {
    pub(crate) fn discover(config: &NetherNetConfig) -> Result<Self> {
        config.validate()?;
        let module_directory = find_module_directory()?;
        validate_installed_version(&module_directory)?;
        let current_directory = env::current_dir()?;
        let cache_directory = env::var_os("RUST_NETHERNET_AUTH_CACHE_DIR").map_or_else(
            || {
                let cache_path = absolute_from(&current_directory, &config.auth_cache_path);
                cache_path
                    .parent()
                    .unwrap_or(&current_directory)
                    .join(".prismarine-auth")
            },
            PathBuf::from,
        );
        let node_binary =
            env::var_os("RUST_NETHERNET_NODE").unwrap_or_else(|| OsString::from("node"));
        let (prompt_tx, _) = broadcast::channel(8);
        Ok(Self {
            node_binary,
            module_directory,
            cache_directory,
            bedrock_version: config.compatibility.client_version.clone(),
            timeout: DEFAULT_AUTH_TIMEOUT,
            credentials: RwLock::new(None),
            flow_lock: Mutex::new(()),
            prompt_tx,
        })
    }

    pub(crate) fn subscribe_device_codes(&self) -> broadcast::Receiver<DeviceCodePrompt> {
        self.prompt_tx.subscribe()
    }

    pub(crate) async fn authenticate_with_services(&self) -> Result<PrismarineCredentials> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        if let Some(credentials) = self
            .credentials
            .read()
            .await
            .as_ref()
            .filter(|credentials| credentials.is_valid(now))
        {
            return Ok(credentials.clone());
        }

        let _guard = self.flow_lock.lock().await;
        let now = OffsetDateTime::now_utc().unix_timestamp();
        if let Some(credentials) = self
            .credentials
            .read()
            .await
            .as_ref()
            .filter(|credentials| credentials.is_valid(now))
        {
            return Ok(credentials.clone());
        }

        let credentials = tokio::time::timeout(self.timeout, self.run_helper())
            .await
            .map_err(|_| NetherNetError::Timeout(self.timeout))??;
        *self.credentials.write().await = Some(credentials.clone());
        Ok(credentials)
    }

    async fn run_helper(&self) -> Result<PrismarineCredentials> {
        prepare_cache_directory(&self.cache_directory).await?;
        let mut child = Command::new(&self.node_binary)
            .arg("--input-type=commonjs")
            .arg("-")
            .current_dir(&self.module_directory)
            .env("RUST_NETHERNET_AUTH_CACHE_DIR", &self.cache_directory)
            .env("RUST_NETHERNET_BEDROCK_VERSION", &self.bedrock_version)
            .env_remove("DEBUG")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|error| {
                auth_error(format!(
                    "could not start Node.js ({error}); install Node.js 18 or newer"
                ))
            })?;

        let mut stdin = child.stdin.take().ok_or_else(|| {
            auth_error("Prismarine Auth helper stdin was not available".to_owned())
        })?;
        stdin.write_all(HELPER_SOURCE.as_bytes()).await?;
        stdin.shutdown().await?;

        let stdout = child.stdout.take().ok_or_else(|| {
            auth_error("Prismarine Auth helper stdout was not available".to_owned())
        })?;
        let stderr = child.stderr.take().ok_or_else(|| {
            auth_error("Prismarine Auth helper stderr was not available".to_owned())
        })?;
        let stderr_task = tokio::spawn(drain_stderr(stderr));
        let mut lines =
            FramedRead::new(stdout, LinesCodec::new_with_max_length(MAX_IPC_LINE_LENGTH));
        let mut credentials = None;
        let mut helper_error = None;

        while let Some(line) = lines.next().await {
            let line = line.map_err(|error| {
                auth_error(format!("invalid Prismarine Auth IPC frame: {error}"))
            })?;
            match parse_message(&line)? {
                HelperMessage::DeviceCode {
                    user_code,
                    verification_uri,
                    message,
                    expires_in,
                    interval,
                } => {
                    let prompt = DeviceCodePrompt {
                        user_code,
                        verification_uri: Url::parse(&verification_uri).map_err(|error| {
                            auth_error(format!(
                                "Prismarine Auth returned an invalid verification URL: {error}"
                            ))
                        })?,
                        verification_uri_complete: None,
                        message,
                        expires_in: Duration::from_secs(expires_in),
                        poll_interval: Duration::from_secs(interval.max(1)),
                    };
                    let _ = self.prompt_tx.send(prompt);
                }
                HelperMessage::Authenticated {
                    user_hash,
                    xsts_token,
                    xsts_expires_on,
                    minecraft_services_token,
                    minecraft_services_valid_until,
                } => {
                    credentials = Some(build_credentials(
                        user_hash,
                        xsts_token,
                        xsts_expires_on,
                        minecraft_services_token,
                        minecraft_services_valid_until,
                    )?);
                }
                HelperMessage::Error { message } => helper_error = Some(message),
            }
        }

        let status = child.wait().await?;
        stderr_task
            .await
            .map_err(|error| auth_error(format!("Prismarine stderr task failed: {error}")))??;
        if let Some(message) = helper_error {
            return Err(auth_error(message));
        }
        if !status.success() {
            return Err(auth_error(format!(
                "Prismarine Auth helper exited with {status}; run `npm install` and try again"
            )));
        }
        credentials.ok_or_else(|| {
            auth_error("Prismarine Auth exited without returning credentials".to_owned())
        })
    }
}

#[async_trait]
impl AuthFlow for PrismarineAuthFlow {
    async fn authenticate(&self) -> Result<XboxAuthorization> {
        Ok(self.authenticate_with_services().await?.xbox)
    }
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum HelperMessage {
    DeviceCode {
        #[serde(rename = "userCode")]
        user_code: String,
        #[serde(rename = "verificationUri")]
        verification_uri: String,
        message: Option<String>,
        #[serde(rename = "expiresIn")]
        expires_in: u64,
        interval: u64,
    },
    Authenticated {
        #[serde(rename = "userHash")]
        user_hash: String,
        #[serde(rename = "xstsToken")]
        xsts_token: String,
        #[serde(rename = "xstsExpiresOn")]
        xsts_expires_on: Timestamp,
        #[serde(rename = "minecraftServicesToken")]
        minecraft_services_token: String,
        #[serde(rename = "minecraftServicesValidUntil")]
        minecraft_services_valid_until: Timestamp,
    },
    Error {
        message: String,
    },
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Timestamp {
    Text(String),
    Integer(i64),
    Float(f64),
}

fn parse_message(line: &str) -> Result<HelperMessage> {
    serde_json::from_str(line)
        .map_err(|error| auth_error(format!("Prismarine Auth returned invalid JSON: {error}")))
}

fn build_credentials(
    user_hash: String,
    xsts_token: String,
    xsts_expires_on: Timestamp,
    minecraft_services_token: String,
    minecraft_services_valid_until: Timestamp,
) -> Result<PrismarineCredentials> {
    if user_hash.trim().is_empty()
        || xsts_token.trim().is_empty()
        || minecraft_services_token.trim().is_empty()
    {
        return Err(auth_error(
            "Prismarine Auth returned an empty credential".to_owned(),
        ));
    }
    let credentials = PrismarineCredentials {
        xbox: XboxAuthorization::new(
            user_hash,
            xsts_token,
            parse_timestamp(xsts_expires_on, "XSTS expiry")?,
        ),
        minecraft_services_token,
        minecraft_services_expires_at: parse_timestamp(
            minecraft_services_valid_until,
            "Minecraft services expiry",
        )?,
    };
    if !credentials.is_valid(OffsetDateTime::now_utc().unix_timestamp()) {
        return Err(auth_error(
            "Prismarine Auth returned credentials that are already expired".to_owned(),
        ));
    }
    Ok(credentials)
}

fn parse_timestamp(timestamp: Timestamp, field: &str) -> Result<i64> {
    match timestamp {
        Timestamp::Text(value) => {
            if let Ok(numeric) = value.parse::<i64>() {
                return Ok(normalize_unix_timestamp(numeric));
            }
            OffsetDateTime::parse(&value, &Rfc3339)
                .map(OffsetDateTime::unix_timestamp)
                .map_err(|error| {
                    auth_error(format!(
                        "Prismarine Auth returned an invalid {field}: {error}"
                    ))
                })
        }
        Timestamp::Integer(value) => Ok(normalize_unix_timestamp(value)),
        Timestamp::Float(value) if value.is_finite() =>
        {
            #[allow(clippy::cast_possible_truncation)]
            Ok(normalize_unix_timestamp(value as i64))
        }
        Timestamp::Float(_) => Err(auth_error(format!(
            "Prismarine Auth returned a non-finite {field}"
        ))),
    }
}

const fn normalize_unix_timestamp(value: i64) -> i64 {
    if value > 10_000_000_000 {
        value / 1_000
    } else {
        value
    }
}

async fn drain_stderr(mut stderr: ChildStderr) -> Result<()> {
    let mut buffer = [0_u8; 4096];
    let mut received = 0_usize;
    loop {
        let read = stderr.read(&mut buffer).await?;
        if read == 0 {
            return Ok(());
        }
        received = received.saturating_add(read);
        if received > MAX_STDERR_BYTES {
            return Err(auth_error(
                "Prismarine Auth produced too much diagnostic output".to_owned(),
            ));
        }
    }
}

fn find_module_directory() -> Result<PathBuf> {
    if let Some(directory) = env::var_os("RUST_NETHERNET_PRISMARINE_DIR") {
        let directory = PathBuf::from(directory);
        if prismarine_package_path(&directory).is_file() {
            return Ok(directory);
        }
        return Err(auth_error(format!(
            "RUST_NETHERNET_PRISMARINE_DIR does not contain node_modules/prismarine-auth: {}",
            directory.display()
        )));
    }

    let mut roots = Vec::new();
    roots.push(env::current_dir()?);
    if let Ok(executable) = env::current_exe()
        && let Some(parent) = executable.parent()
    {
        roots.push(parent.to_path_buf());
    }
    for root in roots {
        for ancestor in root.ancestors() {
            if prismarine_package_path(ancestor).is_file() {
                return Ok(ancestor.to_path_buf());
            }
        }
    }
    Err(auth_error(
        "Prismarine Auth is not installed; run `npm install` in the rust-nethernet repository"
            .to_owned(),
    ))
}

fn validate_installed_version(module_directory: &Path) -> Result<()> {
    #[derive(Deserialize)]
    struct PackageMetadata {
        version: String,
    }

    let path = prismarine_package_path(module_directory);
    let bytes = std::fs::read(&path)?;
    let package: PackageMetadata = serde_json::from_slice(&bytes)?;
    if package.version != PRISMARINE_AUTH_VERSION {
        return Err(auth_error(format!(
            "expected prismarine-auth {PRISMARINE_AUTH_VERSION}, found {}; run `npm install`",
            package.version
        )));
    }
    Ok(())
}

fn prismarine_package_path(directory: &Path) -> PathBuf {
    directory
        .join("node_modules")
        .join("prismarine-auth")
        .join("package.json")
}

fn absolute_from(current_directory: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        current_directory.join(path)
    }
}

#[cfg(unix)]
async fn prepare_cache_directory(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    tokio::fs::create_dir_all(path).await?;
    tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).await?;
    Ok(())
}

#[cfg(not(unix))]
async fn prepare_cache_directory(path: &Path) -> Result<()> {
    tokio::fs::create_dir_all(path).await?;
    Ok(())
}

fn auth_error(message: String) -> NetherNetError {
    NetherNetError::Authentication(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_device_code_ipc() {
        let message = parse_message(
            r#"{"type":"device_code","userCode":"ABCD-EFGH","verificationUri":"https://microsoft.com/link","message":"Sign in","expiresIn":900,"interval":5}"#,
        )
        .unwrap();
        assert!(matches!(
            message,
            HelperMessage::DeviceCode {
                user_code,
                expires_in: 900,
                interval: 5,
                ..
            } if user_code == "ABCD-EFGH"
        ));
    }

    #[test]
    fn credentials_are_redacted_and_millisecond_expiry_is_supported() {
        let future = OffsetDateTime::now_utc().unix_timestamp() + 3_600;
        let credentials = build_credentials(
            "user-hash".to_owned(),
            "secret-xsts".to_owned(),
            Timestamp::Integer(future * 1_000),
            "MCToken secret-services".to_owned(),
            Timestamp::Integer(future),
        )
        .unwrap();
        let debug = format!("{credentials:?}");
        assert!(!debug.contains("secret-xsts"));
        assert!(!debug.contains("secret-services"));
        assert_eq!(credentials.user_hash(), "user-hash");
    }

    #[test]
    fn flow_is_send_sync_and_static() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<PrismarineAuthFlow>();
    }
}
