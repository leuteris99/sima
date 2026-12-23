use crate::error::{Result, SimaError};
use crate::ssh::{ForwardRule, SSH_HANDSHAKE_TIMEOUT};
use crate::tunnel::{ForwardProtocol, Forwarder, ServiceTokenCredentials};
use russh::client::{self, ChannelOpenHandle, Handle};
use russh::keys::known_hosts::{check_known_hosts, learn_known_hosts};
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate, load_secret_key};
use russh::{Channel, ChannelMsg, Disconnect};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKeyPolicy {
    /// Reject unknown host keys with `SimaError::HostKeyUnknown` so CLI/TUI can prompt.
    Strict,
    /// Accept an unknown host key for this session only (still rejects mismatches!).
    TrustOnce,
    /// Accept an unknown host key and append it to `~/.ssh/known_hosts` under logical `<hostname>`.
    TrustAndSave,
}

#[derive(Debug, Clone)]
pub struct RusshConnectParams {
    pub hostname: String,
    pub user: String,
    pub password: Option<String>,
    pub key_passphrase: Option<String>,
    pub cols: u16,
    pub rows: u16,
    pub host_key_policy: HostKeyPolicy,
    pub service_token: Option<ServiceTokenCredentials>,
    pub check_access: bool,
}

#[derive(Debug, Clone)]
pub struct ActiveForward {
    pub id: usize,
    pub is_remote: bool,
    pub rule: ForwardRule,
    pub active: bool,
}

struct ForwardTask {
    info: ActiveForward,
    abort_handle: Option<JoinHandle<()>>,
}

#[derive(Clone)]
struct HostKeyState {
    logical_hostname: String,
    policy: HostKeyPolicy,
    unknown_key: Arc<Mutex<Option<(String, String)>>>,
    mismatch_line: Arc<Mutex<Option<usize>>>,
    remote_forwards: Arc<Mutex<HashMap<u32, (String, u16)>>>,
}

struct SimaSshHandler {
    state: HostKeyState,
}

impl client::Handler for SimaSshHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        let pubkey = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.clone(),
            PublicKeyOrCertificate::Certificate(cert) => cert.public_key().clone().into(),
        };

        match check_known_hosts(&self.state.logical_hostname, 22, &pubkey) {
            Ok(true) => Ok(true),
            Ok(false) => match self.state.policy {
                HostKeyPolicy::TrustOnce => Ok(true),
                HostKeyPolicy::TrustAndSave => {
                    let _ = learn_known_hosts(&self.state.logical_hostname, 22, &pubkey);
                    Ok(true)
                }
                HostKeyPolicy::Strict => {
                    let alg = pubkey.algorithm().to_string();
                    let fp = pubkey.fingerprint(HashAlg::Sha256).to_string();
                    *self.state.unknown_key.lock().unwrap() = Some((alg, fp));
                    Ok(false)
                }
            },
            Err(russh::keys::Error::KeyChanged { line }) => {
                *self.state.mismatch_line.lock().unwrap() = Some(line);
                Ok(false)
            }
            Err(_) => {
                // Unreadable/missing known_hosts -> treat as unknown host key
                match self.state.policy {
                    HostKeyPolicy::TrustOnce => Ok(true),
                    HostKeyPolicy::TrustAndSave => {
                        let _ = learn_known_hosts(&self.state.logical_hostname, 22, &pubkey);
                        Ok(true)
                    }
                    HostKeyPolicy::Strict => {
                        let alg = pubkey.algorithm().to_string();
                        let fp = pubkey.fingerprint(HashAlg::Sha256).to_string();
                        *self.state.unknown_key.lock().unwrap() = Some((alg, fp));
                        Ok(false)
                    }
                }
            }
        }
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<client::Msg>,
        _connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        let target = self
            .state
            .remote_forwards
            .lock()
            .unwrap()
            .get(&connected_port)
            .cloned();
        if let Some((host, port)) = target {
            reply.accept().await;
            tokio::spawn(async move {
                if let Ok(mut local) = TcpStream::connect((host.as_str(), port)).await {
                    let mut stream = channel.into_stream();
                    let _ = copy_bidirectional(&mut local, &mut stream).await;
                }
            });
        }
        Ok(())
    }
}

/// Active pure-Rust async SSH session backed by `russh` + `cloudflared` loopback forwarder,
/// with live interactive PTY I/O and dynamic `-L`/`-R` port forwarding.
pub struct RusshSession {
    pub hostname: String,
    pub user: String,
    pub local_forwarder_port: u16,
    _forwarder: Option<Forwarder>,
    handle: Arc<Handle<SimaSshHandler>>,
    remote_forwards: Arc<Mutex<HashMap<u32, (String, u16)>>>,
    stdin_tx: mpsc::UnboundedSender<PtyInput>,
    stdout_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    forwards: Vec<ForwardTask>,
    next_fwd_id: usize,
    _io_task: JoinHandle<()>,
}

enum PtyInput {
    Data(Vec<u8>),
    Resize(u16, u16),
}

impl RusshSession {
    /// Start a local `cloudflared access ssh` forwarder on an ephemeral loopback port,
    /// connect via `russh` with a 30s handshake timeout, verify host key against `<hostname>:22`,
    /// authenticate, and open an interactive PTY shell.
    pub async fn connect(params: RusshConnectParams) -> Result<Self> {
        let forwarder = Forwarder::start(
            ForwardProtocol::Ssh,
            &params.hostname,
            0,
            params.service_token.as_ref(),
            params.check_access,
        )
        .await?;
        let port = forwarder.local_port;
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        Self::connect_addr(addr, Some(forwarder), params).await
    }

    pub async fn connect_addr(
        addr: SocketAddr,
        forwarder: Option<Forwarder>,
        params: RusshConnectParams,
    ) -> Result<Self> {
        let cfg = Arc::new(client::Config {
            keepalive_interval: Some(Duration::from_secs(30)),
            keepalive_max: 3,
            ..Default::default()
        });

        let remote_forwards = Arc::new(Mutex::new(HashMap::new()));
        let hk_state = HostKeyState {
            logical_hostname: params.hostname.clone(),
            policy: params.host_key_policy,
            unknown_key: Arc::new(Mutex::new(None)),
            mismatch_line: Arc::new(Mutex::new(None)),
            remote_forwards: Arc::clone(&remote_forwards),
        };
        let handler = SimaSshHandler {
            state: hk_state.clone(),
        };

        let connect_fut = client::connect(cfg, addr, handler);
        let mut handle = match tokio::time::timeout(SSH_HANDSHAKE_TIMEOUT, connect_fut).await {
            Ok(Ok(h)) => h,
            Ok(Err(e)) => {
                if let Some(line) = *hk_state.mismatch_line.lock().unwrap() {
                    return Err(SimaError::HostKeyMismatch {
                        hostname: params.hostname,
                        line,
                    });
                }
                if let Some((algorithm, fingerprint)) = hk_state.unknown_key.lock().unwrap().take()
                {
                    return Err(SimaError::HostKeyUnknown {
                        hostname: params.hostname,
                        algorithm,
                        fingerprint,
                    });
                }
                return Err(SimaError::Ssh(format!(
                    "SSH handshake to {} failed: {e}",
                    params.hostname
                )));
            }
            Err(_) => {
                return Err(SimaError::Ssh(format!(
                    "SSH handshake to {} timed out after {}s (remote origin may be unreachable)",
                    params.hostname,
                    SSH_HANDSHAKE_TIMEOUT.as_secs()
                )));
            }
        };

        authenticate(
            &mut handle,
            &params.hostname,
            &params.user,
            params.password.as_deref(),
            params.key_passphrase.as_deref(),
        )
        .await?;

        let channel = handle
            .channel_open_session()
            .await
            .map_err(|e| SimaError::Ssh(format!("failed to open SSH session channel: {e}")))?;

        let (mut read_half, write_half) = channel.split();
        write_half
            .request_pty(
                true,
                "xterm-256color",
                u32::from(params.cols.max(20)),
                u32::from(params.rows.max(5)),
                0,
                0,
                &[],
            )
            .await
            .map_err(|e| SimaError::Ssh(format!("PTY request failed: {e}")))?;
        write_half
            .request_shell(true)
            .await
            .map_err(|e| SimaError::Ssh(format!("shell request failed: {e}")))?;

        let (stdin_tx, mut stdin_rx) = mpsc::unbounded_channel::<PtyInput>();
        let (stdout_tx, stdout_rx) = mpsc::unbounded_channel::<Vec<u8>>();

        let io_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    msg = read_half.wait() => {
                        match msg {
                            Some(ChannelMsg::Data { data }) => {
                                if stdout_tx.send(data.to_vec()).is_err() {
                                    break;
                                }
                            }
                            Some(ChannelMsg::ExtendedData { data, .. }) => {
                                if stdout_tx.send(data.to_vec()).is_err() {
                                    break;
                                }
                            }
                            Some(ChannelMsg::Eof | ChannelMsg::Close) | None => break,
                            _ => {}
                        }
                    }
                    input = stdin_rx.recv() => {
                        match input {
                            Some(PtyInput::Data(bytes)) => {
                                if write_half.data(&bytes[..]).await.is_err() {
                                    break;
                                }
                            }
                            Some(PtyInput::Resize(c, r)) => {
                                let _ = write_half
                                    .window_change(u32::from(c), u32::from(r), 0, 0)
                                    .await;
                            }
                            None => break,
                        }
                    }
                }
            }
        });

        let local_forwarder_port = forwarder
            .as_ref()
            .map(|f| f.local_port)
            .unwrap_or(addr.port());

        Ok(Self {
            hostname: params.hostname,
            user: params.user,
            local_forwarder_port,
            _forwarder: forwarder,
            handle: Arc::new(handle),
            remote_forwards,
            stdin_tx,
            stdout_rx,
            forwards: Vec::new(),
            next_fwd_id: 1,
            _io_task: io_task,
        })
    }

    pub fn send_bytes(&self, bytes: Vec<u8>) {
        let _ = self.stdin_tx.send(PtyInput::Data(bytes));
    }

    pub fn resize(&self, cols: u16, rows: u16) {
        let _ = self.stdin_tx.send(PtyInput::Resize(cols, rows));
    }

    /// Non-blocking drain of all newly arrived PTY stdout/stderr chunks.
    pub fn drain_output(&mut self) -> Vec<Vec<u8>> {
        let mut chunks = Vec::new();
        while let Ok(chunk) = self.stdout_rx.try_recv() {
            chunks.push(chunk);
        }
        chunks
    }

    pub fn is_closed(&self) -> bool {
        self.handle.is_closed() || self._io_task.is_finished()
    }

    pub fn forwards(&self) -> Vec<ActiveForward> {
        self.forwards.iter().map(|f| f.info.clone()).collect()
    }

    /// Open a live `-L` local TCP port forward (`direct-tcpip`) mid-session.
    pub async fn add_local_forward(&mut self, rule: ForwardRule) -> Result<usize> {
        let listener = TcpListener::bind(("127.0.0.1", rule.bind_port))
            .await
            .map_err(|e| {
                SimaError::Ssh(format!(
                    "failed to bind local forward 127.0.0.1:{}: {e}",
                    rule.bind_port
                ))
            })?;
        let actual_port = listener.local_addr()?.port();
        let handle = Arc::clone(&self.handle);
        let target_host = rule.target_host.clone();
        let target_port = u32::from(rule.target_port);

        let task = tokio::spawn(async move {
            loop {
                let Ok((mut tcp, peer)) = listener.accept().await else {
                    break;
                };
                let h = Arc::clone(&handle);
                let host = target_host.clone();
                tokio::spawn(async move {
                    if let Ok(ch) = h
                        .channel_open_direct_tcpip(
                            host,
                            target_port,
                            "127.0.0.1",
                            u32::from(peer.port()),
                        )
                        .await
                    {
                        let mut stream = ch.into_stream();
                        let _ = copy_bidirectional(&mut tcp, &mut stream).await;
                    }
                });
            }
        });

        let id = self.next_fwd_id;
        self.next_fwd_id += 1;
        let mut bound_rule = rule;
        bound_rule.bind_port = actual_port;
        self.forwards.push(ForwardTask {
            info: ActiveForward {
                id,
                is_remote: false,
                rule: bound_rule,
                active: true,
            },
            abort_handle: Some(task),
        });
        Ok(id)
    }

    /// Open a live `-R` remote TCP port forward (`tcpip-forward`) mid-session.
    pub async fn add_remote_forward(&mut self, rule: ForwardRule) -> Result<usize> {
        let bound = self
            .handle
            .tcpip_forward("127.0.0.1", u32::from(rule.bind_port))
            .await
            .map_err(|e| SimaError::Ssh(format!("remote forward failed: {e}")))?;
        let remote_port = if bound == 0 {
            u32::from(rule.bind_port)
        } else {
            bound
        };
        self.remote_forwards
            .lock()
            .unwrap()
            .insert(remote_port, (rule.target_host.clone(), rule.target_port));

        let id = self.next_fwd_id;
        self.next_fwd_id += 1;
        let mut bound_rule = rule;
        bound_rule.bind_port = remote_port as u16;
        self.forwards.push(ForwardTask {
            info: ActiveForward {
                id,
                is_remote: true,
                rule: bound_rule,
                active: true,
            },
            abort_handle: None,
        });
        Ok(id)
    }

    /// Close a live `-L` or `-R` forward by ID.
    pub async fn remove_forward(&mut self, id: usize) -> Result<bool> {
        let Some(pos) = self.forwards.iter().position(|f| f.info.id == id) else {
            return Ok(false);
        };
        let task = self.forwards.remove(pos);
        if let Some(h) = task.abort_handle {
            h.abort();
        }
        if task.info.is_remote {
            let port = u32::from(task.info.rule.bind_port);
            self.remote_forwards.lock().unwrap().remove(&port);
            let _ = self.handle.cancel_tcpip_forward("127.0.0.1", port).await;
        }
        Ok(true)
    }

    pub async fn disconnect(self) {
        for f in self.forwards {
            if let Some(h) = f.abort_handle {
                h.abort();
            }
        }
        let _ = self
            .handle
            .disconnect(Disconnect::ByApplication, "closed by sima", "en")
            .await;
    }
}

async fn authenticate(
    handle: &mut Handle<SimaSshHandler>,
    hostname: &str,
    user: &str,
    password: Option<&str>,
    key_passphrase: Option<&str>,
) -> Result<()> {
    let rsa_hash = handle
        .best_supported_rsa_hash()
        .await
        .ok()
        .flatten()
        .flatten();

    // 1. Try SSH agent (`SSH_AUTH_SOCK`, works with ssh-agent & 1Password SSH agent)
    #[cfg(unix)]
    if let Ok(mut agent) = russh::keys::agent::client::AgentClient::connect_env().await
        && let Ok(identities) = agent.request_identities().await
    {
        for id in identities {
            match id {
                russh::keys::agent::AgentIdentity::PublicKey { key, .. } => {
                    let hash = if key.algorithm().is_rsa() {
                        rsa_hash
                    } else {
                        None
                    };
                    if let Ok(res) = handle
                        .authenticate_publickey_with(user, key, hash, &mut agent)
                        .await
                        && res.success()
                    {
                        return Ok(());
                    }
                }
                russh::keys::agent::AgentIdentity::Certificate { certificate, .. } => {
                    let hash = if certificate.algorithm().is_rsa() {
                        rsa_hash
                    } else {
                        None
                    };
                    if let Ok(res) = handle
                        .authenticate_certificate_with(user, certificate, hash, &mut agent)
                        .await
                        && res.success()
                    {
                        return Ok(());
                    }
                }
            }
        }
    }

    // 2. Try default private keys in ~/.ssh/ (using key_passphrase if provided)
    for path in default_private_key_paths() {
        if !path.exists() {
            continue;
        }
        if let Ok(key) = load_secret_key(&path, key_passphrase) {
            let hash = if key.algorithm().is_rsa() {
                rsa_hash
            } else {
                None
            };
            let with_alg = PrivateKeyWithHashAlg::new(Arc::new(key), hash);
            if let Ok(res) = handle.authenticate_publickey(user, with_alg).await
                && res.success()
            {
                return Ok(());
            }
        }
    }

    // 3. Fallback to explicit password if supplied
    if let Some(pw) = password
        && let Ok(res) = handle.authenticate_password(user, pw).await
        && res.success()
    {
        return Ok(());
    }

    if password.is_none() && key_passphrase.is_none() {
        return Err(SimaError::SshAuthRequired {
            hostname: hostname.to_string(),
            user: user.to_string(),
        });
    }

    Err(SimaError::Ssh(format!(
        "SSH authentication failed for {user}@{hostname}"
    )))
}

fn default_private_key_paths() -> Vec<PathBuf> {
    let Some(base) = directories::BaseDirs::new() else {
        return Vec::new();
    };
    let ssh_dir = base.home_dir().join(".ssh");
    ["id_ed25519", "id_ecdsa", "id_rsa"]
        .into_iter()
        .map(|f| ssh_dir.join(f))
        .collect()
}

pub fn default_ssh_username() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "root".into())
}
