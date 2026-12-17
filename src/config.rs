use serde::Deserialize;
use std::collections::BTreeMap;

/// The most policy argus will buffer from one fetch. Policy is a config file
/// an administrator wrote; a megabyte is already generous, and without a
/// ceiling the server picks how much memory every host in the fleet spends
/// once per poll interval.
const MAX_POLICY_BYTES: usize = 1024 * 1024;

/// A detached ed25519 signature is 64 bytes, base64'd to 88. The slack is for
/// a trailing newline and nothing else; this one needs no generosity at all.
const MAX_SIG_BYTES: usize = 4096;

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct Config {
    pub remote: RemoteCfg,
    pub export: ExportCfg,
    pub capture: CaptureCfg,
    pub redaction: RedactionCfg,
    pub buffer: BufferCfg,
    pub spool: SpoolCfg,
    pub codex: CodexCfg,
    pub integrity: IntegrityCfg,
    pub health: HealthCfg,
    pub policy: PolicyCfg,
}

/// Keys that say what an *account* on this machine may do to argus, as opposed
/// to what argus captures.
///
/// Only ever read from the machine-wide layer — a permission the constrained
/// party grants itself is not a permission. They are declared here so that a
/// machine-wide file setting them still deserializes as a `Config`; an unknown
/// key would make the loader skip the whole layer, which would turn "lock this
/// host down" into "apply no policy at all".
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct PolicyCfg {
    /// Whether `ARGUS_*` variables out of the watched agent's environment are
    /// honoured.
    ///
    /// Unset means *denied* on any host that has a machine-wide file at all:
    /// an administrator who deployed one has said this host is theirs to
    /// configure, and an override that survives that is a one-line bypass of
    /// everything else in the file. Hosts without the layer are unaffected —
    /// there is nobody there to enforce it for. Set it to `true` to keep the
    /// variables working on a managed host.
    pub allow_env_overrides: Option<bool>,
    /// Whether an ordinary account may run `argus uninstall` on its own wiring.
    ///
    /// Unset means *allowed*, which is the other way round from
    /// `allow_env_overrides`; see [`crate::paths::user_uninstall_allowed`] for
    /// why the two defaults differ. `false` refuses it without root — and
    /// either way the attempt is exported before anything is unwired.
    pub allow_user_uninstall: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct RemoteCfg {
    pub url: Option<String>,
    pub poll_interval_secs: u64,
    /// base64 ed25519 public key that remote policy must verify against.
    ///
    /// Only read from the machine-wide layer — see [`crate::policysig`] for
    /// why a key the watched user could set would prove nothing. It is
    /// declared here so a machine-wide file that sets it still deserializes
    /// as a `Config`; the loader would otherwise skip the whole layer over an
    /// unknown key, turning "sign the policy" into "apply no policy at all".
    pub public_key: Option<String>,
}
impl Default for RemoteCfg {
    fn default() -> Self {
        Self {
            url: None,
            poll_interval_secs: 300,
            public_key: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ExportCfg {
    pub otlp_endpoint: Option<String>,
    pub headers: BTreeMap<String, String>,
    pub batch_size: usize,
    /// Ceiling on the serialized size of one export batch, in bytes. 0 =
    /// unlimited.
    ///
    /// A count of events says nothing about the size of a request: 256 tool
    /// results carrying file contents are three orders of magnitude larger than
    /// 256 prompts, and collectors reject on bytes, not on rows.
    pub max_batch_bytes: u64,
    /// Compress the request body with gzip.
    ///
    /// Off by default, and deliberately: OTLP/HTTP receivers *should* accept a
    /// gzipped body but are not required to, and one that does not answers a
    /// `4xx` — which is a refusal, so the batch is dropped rather than
    /// retried. Turning this on against the wrong collector trades
    /// bandwidth for audit data, so it is the operator's call, not a default.
    pub gzip: bool,
    pub flush_interval_secs: u64,
}
impl Default for ExportCfg {
    fn default() -> Self {
        Self {
            otlp_endpoint: None,
            headers: BTreeMap::new(),
            batch_size: 256,
            // Under the 4 MiB default request limit of the OTel Collector's
            // HTTP receiver, with room for the OTLP envelope around the bodies.
            max_batch_bytes: 3 * 1024 * 1024,
            gzip: false,
            flush_interval_secs: 10,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct CaptureCfg {
    pub prompts: bool,
    pub tool_inputs: bool,
    pub tool_outputs: bool,
    pub assistant_messages: bool,
    /// Per-field size cap (bytes of serialized content) applied to prompt
    /// text, assistant text, tool input/output. 0 = unlimited.
    pub max_field_bytes: usize,
    /// What a string that exceeds `max_field_bytes` is reduced to.
    pub truncate_mode: TruncateMode,
    pub file_contents: FileContentsCfg,
    /// Record which cloud identity the agent held — the assumed role, the
    /// subscription, the project — and name the credential variables it had in
    /// scope. See [`crate::cloudid`] for what is read by value and what is
    /// only ever named.
    ///
    /// On by default, and unlike file contents that is not a close call: an
    /// allowlist of identifiers a provider already writes into its own audit
    /// log is the cheapest thing argus captures and the one that makes the
    /// rest attributable. Off, an event says a tool ran `terraform apply`;
    /// on, it says which account it ran against.
    pub cloud_identity: bool,
    /// Resolve `mcp.server` to where that server actually is, by reading the
    /// host tools' MCP config files. See [`crate::mcpcfg`] for which files and
    /// what is never read out of them.
    ///
    /// Off by default, for the reason file capture is: it reads a file on
    /// disk that the agent never sent, and those files sit next to
    /// credentials. On, every MCP call and permission event also says whether
    /// the server is a local package or somebody else's HTTPS endpoint.
    pub mcp_endpoints: bool,
    /// Record the AI-provider account of the agent. This is the Claude
    /// account and organization, the Codex account, or the Copilot GitHub
    /// login. Refer to [`crate::aiid`] for the data that argus reads. The
    /// default is on, for the same reason as `cloud_identity`.
    pub ai_identity: bool,
}
impl Default for CaptureCfg {
    fn default() -> Self {
        Self {
            prompts: true,
            tool_inputs: true,
            tool_outputs: true,
            assistant_messages: true,
            max_field_bytes: 65536,
            truncate_mode: TruncateMode::default(),
            file_contents: FileContentsCfg::default(),
            cloud_identity: true,
            mcp_endpoints: false,
            ai_identity: true,
        }
    }
}

/// What an agent actually wrote into your files, not just which files it named.
///
/// Off by default, and that default is not timidity. Everything else argus
/// captures is a description of an action; this is the content itself, and on
/// a developer's machine that content is the largest concentration of
/// credentials, customer data and unreleased work in one place. Turning it on
/// is a decision about what a SIEM is allowed to hold, and it belongs to
/// whoever runs the SIEM.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct FileContentsCfg {
    pub enabled: bool,
    pub mode: ContentMode,
    /// Regexes on the normalized path. Empty means "no restriction" — an
    /// `include` that matched nothing would be an enabled feature that
    /// captures nothing, which reads as a bug rather than a policy.
    pub include: Vec<String>,
    /// Regexes on the normalized path, applied after `include`. Wins on a tie:
    /// a deployment that both included `/src/` and excluded `/src/.env` meant
    /// the exclusion.
    pub exclude: Vec<String>,
    /// Per file. Larger files are captured truncated, with the marker.
    pub max_bytes: usize,
    /// Per event, so one `apply_patch` across forty files cannot become forty
    /// file bodies in one record.
    pub max_files: usize,
    /// Per event, across all files. Without it the worst case is
    /// `max_bytes × max_files` — 320 KB at the defaults, against the 256 KB
    /// this holds it to. The margin is small until one of the other two is
    /// raised, which is the point: this is the cap that stays put when a
    /// deployment decides it wants 1 MiB files or forty of them.
    pub max_total_bytes: usize,
    pub skip_binary: bool,
    /// Digest an excluded file's bytes anyway, so it stays visible as *touched*
    /// and two captures of one path can be told apart.
    ///
    /// This is what makes `disk` mode open a file policy has already excluded:
    /// the bytes are hashed and dropped, and no content of one reaches the
    /// snapshot. `payload` mode has no such trade to make — an excluded file
    /// stops at the filter, before any digest — so there the setting decides
    /// nothing. Size is recorded in both modes whatever this says, and mtime
    /// only in `disk`, which is the only one that stats a file at all.
    pub hash: bool,
    /// How long one file's stat-and-read may take before the daemon stops
    /// waiting for it and records the file as unreadable. `0` waits forever.
    ///
    /// A read that has stopped returning cannot be cancelled: a process parked
    /// in the kernel on a dead NFS mount is not interruptible from userspace,
    /// and nothing here pretends otherwise. What this bounds is the *blast
    /// radius* — the pipeline gets an answer and moves on, and an unreachable
    /// mount costs one stuck thread rather than every event behind it.
    ///
    /// The default is two seconds, against local reads that take microseconds.
    /// Nothing healthy is anywhere near it: the value is sized for the pause a
    /// spun-down disk or a slow network mount can still recover from, not for
    /// the normal case.
    pub read_timeout_ms: u64,
}

impl Default for FileContentsCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: ContentMode::default(),
            include: vec![],
            // Secrets and noise. These keep content out while `hash` still
            // records that the file was touched — reading `.env` is a finding
            // on its own, and reporting it does not require shipping it.
            exclude: [
                "/node_modules/",
                r"/\.git/",
                r"\.(lock|min\.js)$",
                r"/\.env",
                r"\.pem$",
                r"/\.ssh/",
                "_rsa$",
                r"\.p12$",
            ]
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
            max_bytes: 32768,
            max_files: 10,
            max_total_bytes: 262144,
            skip_binary: true,
            hash: true,
            read_timeout_ms: 2000,
        }
    }
}

/// Where captured bytes may come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentMode {
    /// Only what the hook payload already carried: `Write.content`, the *new*
    /// half of an `Edit`, a patch body. Exact, race-free, and zero I/O — it is
    /// what the tool said it was about to do. What an edit replaced is not
    /// captured: the question this answers is what the file now says.
    #[default]
    Payload,
    /// Read the file. Answers for the calls a payload describes but does not
    /// quote — a `Read`, a `Grep`, an edit whose result nothing carried — and
    /// shows changes the tool did not make, like a formatter that ran after
    /// it, at the cost of reading the state a moment *after* the tool acted.
    ///
    /// It does not reach a file the payload never named: a `Bash` with a `>`
    /// redirect carries a command, not a path, and no mode captures that.
    Disk,
    Both,
}

/// Which end of an oversized string is worth keeping.
///
/// There is no right answer, which is why it is a setting. A command's
/// intent is at the front; a diff's outcome and a stack trace's cause are at
/// the back, so `head` alone can truncate away the only part anyone would
/// read. `drop` is for deployments that would rather store a placeholder than
/// risk a fragment of a large file in the SIEM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TruncateMode {
    /// Keep the beginning. The historical behaviour, and the default.
    #[default]
    Head,
    /// Keep both ends, three quarters at the front.
    HeadTail,
    /// Keep neither: the field becomes a marker.
    Drop,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct RedactionCfg {
    pub enabled: bool,
    pub extra_patterns: Vec<String>,
}
impl Default for RedactionCfg {
    fn default() -> Self {
        Self {
            enabled: true,
            extra_patterns: vec![],
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct BufferCfg {
    pub max_events: u64,
    /// Ceiling on the stored event text, in bytes.
    ///
    /// `max_events` alone is not a disk bound. A 100k-event cap sized against
    /// ordinary prompts becomes tens of gigabytes the first time a session
    /// starts pasting whole files into tool results, and the machine runs out
    /// of disk during precisely the incident the buffer exists to record.
    /// Whichever of the two caps binds first wins.
    pub max_bytes: u64,
}
impl Default for BufferCfg {
    fn default() -> Self {
        Self {
            max_events: 100_000,
            max_bytes: 256 * 1024 * 1024,
        }
    }
}

/// On-disk ceiling for the hand-off spool.
///
/// The spool is what the shim writes when the daemon will not answer, so it
/// grows exactly while nothing is draining it — a daemon that crashes on a
/// Friday and a fleet of agents that keep working all weekend. Uncapped, the
/// one component that must never harm the host tool ends up filling its disk.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct SpoolCfg {
    pub max_bytes: u64,
}
impl Default for SpoolCfg {
    fn default() -> Self {
        // Smaller than the buffer's: the buffer is the archive, the spool is a
        // few minutes of hand-off that happens to have become a few days.
        Self {
            max_bytes: 64 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct CodexCfg {
    pub otlp_listen: String,
}
impl Default for CodexCfg {
    fn default() -> Self {
        Self {
            otlp_listen: crate::paths::default_otlp_listen(),
        }
    }
}

/// Wiring self-check. On by default: a security control that silently stops
/// capturing is worse than none, so the daemon periodically re-verifies its
/// own hook/plugin wiring and reports tampering. `interval_secs` floored at 30.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct IntegrityCfg {
    pub enabled: bool,
    pub interval_secs: u64,
    /// Re-run `install` from the daemon when the wiring check finds a supported
    /// tool present but unwired — a tool installed after argus, or hooks a user
    /// removed. Idempotent and quiet (it writes only when something is actually
    /// missing), so a fleet can install once and let the agent keep itself
    /// wired, instead of an MDM re-running install on a visible daily cadence.
    /// On by default: for a security control, healing its own coverage is the
    /// behaviour you want; set `false` in policy to make the daemon report a
    /// gap without closing it.
    pub self_heal: bool,
    /// Whether this machine is supposed to carry the `--managed` layer.
    ///
    /// Off by default and set by fleet policy, because it is the operator who
    /// deployed the layer who knows it should be there — and because
    /// `check_managed` treats a *missing* managed artifact as tampering, which
    /// is the right answer on a machine that was wired that way and pure noise
    /// on one that never was. On a fleet, this belongs in the policy the user
    /// cannot edit; a local `false` then loses to it, which is the point.
    pub managed: bool,
    /// Whether that layer was deployed with `--managed-only`, so the check
    /// also requires each tool restricted to managed hooks. Only read when
    /// `managed` is on. Off: the check requires the restriction absent, as
    /// plain `install --managed` leaves it.
    pub managed_only: bool,
    /// The sha256 the fleet expects the argus binary to have, lowercase hex.
    ///
    /// Without it, "is this the real argus" can only be answered relative to
    /// the binary asking — which is the right answer for a laptop and a weak
    /// one for a fleet, because a machine where *both* copies were replaced
    /// agrees with itself. Set in policy to the digest of the release that was
    /// deployed, this makes the hook's program answerable to something the user
    /// cannot rewrite.
    ///
    /// Unset by default: a wrong pin reports every machine as tampered with,
    /// so it has to be a deliberate act by whoever publishes the release.
    pub binary_sha256: Option<String>,
}
impl Default for IntegrityCfg {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_secs: 3600,
            self_heal: true,
            managed: false,
            managed_only: false,
            binary_sha256: None,
        }
    }
}

/// Liveness heartbeat. On by default, and for a stronger reason than the
/// integrity check: every way of defeating capture — killing the daemon,
/// deleting its data directory, blocking the collector — ends in silence, and
/// silence is indistinguishable from an idle machine unless something is
/// expected to arrive on a schedule.
///
/// Five minutes by default: short enough that an absence alert fires within a
/// coffee break, long enough that a fleet of ten thousand costs the collector
/// about thirty events a second. `interval_secs` is floored at 30 for the same
/// reason the integrity interval is — a typo must not turn the heartbeat into
/// the load.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct HealthCfg {
    pub enabled: bool,
    pub interval_secs: u64,
}
impl Default for HealthCfg {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_secs: 300,
        }
    }
}

/// defaults <- local file <- cached remote <- machine-wide file.
///
/// Each layer is validated to deserialize as a `Config` overlay on its own,
/// and again after merging, before being kept. A syntactically-valid but
/// type-mismatched layer (e.g. `poll_interval_secs = "sixty"`) is skipped
/// with a warning instead of poisoning the whole merged config back to
/// `Config::default()`.
pub fn load() -> Config {
    merged_table().try_into::<Config>().unwrap_or_default()
}

/// The merged config as a raw TOML table (defaults omitted — only what the
/// files actually set), same precedence as `load`. Exposed so the integrity
/// check can compare the *effective* config against the remote policy without
/// re-implementing the merge.
///
/// The order is the order of trust, and the last layer is the point of the
/// list: the local file and the remote *cache* both live in the per-user data
/// directory, so a user who would rather not be monitored can write either of
/// them by hand — hand-authoring a permissive `remote-config.cache.toml` is
/// not even a subtle trick. The machine-wide file is the only layer whose
/// contents an ordinary account cannot choose, so it is the only one that can
/// end an argument, and it goes on top.
///
/// A fleet that wants live policy control still has it: leave a key out of the
/// machine-wide file and the remote policy decides it. What the machine-wide
/// file pins, it pins for good.
///
/// The remote cache carries one extra condition the other two layers do not:
/// where the machine-wide layer pins `[remote] public_key`, a cache that does
/// not verify against it is skipped entirely rather than applied — a
/// hand-written cache is then not policy, it is a file.
pub fn merged_table() -> toml::Table {
    let mut merged = toml::Table::new();
    // Applying a layer only if the result is still a valid config: one bad key
    // in a layer must not take the layers under it down with it.
    let apply = |merged: &mut toml::Table, table: toml::Table, path: &std::path::Path| {
        let mut candidate = merged.clone();
        deep_merge(&mut candidate, table);
        match candidate.clone().try_into::<Config>() {
            Ok(_) => *merged = candidate,
            Err(e) => tracing::warn!("ignoring config {path:?}: merge invalidates config: {e}"),
        }
    };
    for (path, signed) in [
        (crate::paths::config_path(), false),
        (crate::paths::cached_remote_config_path(), true),
    ] {
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        // The cache claims to speak for the fleet, and it is a file in the
        // user's own directory. Where a key is pinned, checking that claim
        // here rather than only in `check` is what makes signing prevention
        // instead of a report filed after the policy already applied.
        if signed {
            if let Err(e) = crate::policysig::check_cache(&text) {
                tracing::warn!("ignoring unverified remote policy {path:?}: {e}");
                continue;
            }
            if let Err(e) = crate::policysig::check_rollback(&text) {
                tracing::warn!("ignoring rolled-back remote policy {path:?}: {e}");
                continue;
            }
            // Only a body that verified and is not a rollback raises the floor.
            crate::policysig::record_serial(&text);
        }
        let table = match text.parse::<toml::Table>() {
            Ok(table) => table,
            Err(e) => {
                tracing::warn!("ignoring invalid config {path:?}: {e}");
                continue;
            }
        };
        if let Err(e) = table.clone().try_into::<Config>() {
            tracing::warn!("ignoring type-mismatched config {path:?}: {e}");
            continue;
        }
        apply(&mut merged, table, &path);
    }
    // Last, and through `system_layer` rather than another read of the same
    // file: what the loader applies and what `check` reports have to be the
    // same decision, including the ownership gate, or `check` reports a policy
    // that is not in force.
    match system_layer() {
        SystemLayer::Absent => {}
        SystemLayer::Skipped(why) => tracing::warn!("ignoring the machine-wide config: {why}"),
        SystemLayer::Present(table) => {
            apply(&mut merged, table, &crate::paths::system_config_path());
        }
    }
    merged
}

/// The machine-wide layer as the loader sees it.
///
/// Separate from [`merged_table`], which only needs to know what to apply,
/// because the *reason* a machine-wide file is not applying is the interesting
/// half: an administrator's typo silently reverts a whole fleet to whatever
/// each user's own config says, and nothing would otherwise say so.
pub enum SystemLayer {
    /// No machine-wide file — an ordinary, unmanaged host.
    Absent,
    /// Present, and skipped by the loader for the reason given.
    Skipped(String),
    Present(toml::Table),
}

/// Read and validate the machine-wide layer, exactly as [`merged_table`] does.
pub fn system_layer() -> SystemLayer {
    let path = crate::paths::system_config_path();
    let Ok(text) = std::fs::read_to_string(&path) else {
        return SystemLayer::Absent;
    };
    // Before the contents are read as policy, the question of whether this file
    // speaks for the machine at all. See `paths::system_config_untrusted`.
    if let Some(why) = crate::paths::system_config_untrusted() {
        return SystemLayer::Skipped(format!(
            "{} does not carry the authority of the machine: {why}",
            path.display()
        ));
    }
    let table = match text.parse::<toml::Table>() {
        Ok(t) => t,
        Err(e) => {
            return SystemLayer::Skipped(format!("{} is not valid TOML: {e}", path.display()));
        }
    };
    if let Err(e) = table.clone().try_into::<Config>() {
        return SystemLayer::Skipped(format!(
            "{} does not match the config schema: {e}",
            path.display()
        ));
    }
    // A key serde ignored is a key the administrator believes is in force.
    // Harmless for most of the schema, and not harmless for the one key that
    // decides whether remote policy is authenticated at all.
    let typos = crate::policysig::suspicious_remote_keys(&table);
    if !typos.is_empty() {
        return SystemLayer::Skipped(format!(
            "{} has misspelled [remote] keys ({}), so the policy it means to \
             pin is not in force",
            path.display(),
            typos.join(", ")
        ));
    }
    SystemLayer::Present(table)
}

pub(crate) fn deep_merge(base: &mut toml::Table, over: toml::Table) {
    for (k, v) in over {
        match (base.get_mut(&k), v) {
            (Some(toml::Value::Table(bt)), toml::Value::Table(ot)) => deep_merge(bt, ot),
            (_, v) => {
                base.insert(k, v);
            }
        }
    }
}

/// One fetched policy: the body the server served, its ETag, and — when this
/// host pins a key — the detached signature that says the server is the one
/// that served it.
#[derive(Debug)]
pub struct RemotePolicy {
    pub body: String,
    pub etag: Option<String>,
    /// base64 ed25519 signature over `body`, `None` on a host pinning no key.
    pub signature: Option<String>,
}

/// Returns Ok(None) on 304; Ok(Some(policy)) on 200.
///
/// Where a key is pinned this also fetches `<url>.sig` and verifies the body
/// before returning it, so an unsigned or mismatched body never reaches the
/// caching path at all. A signature the server cannot produce is an error and
/// not a downgrade: the caller keeps polling and keeps running on the last
/// cache that *did* verify, which is the behaviour a policy server rolled back
/// mid-deploy deserves.
pub async fn fetch_remote(url: &str, etag: Option<&str>) -> anyhow::Result<Option<RemotePolicy>> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        // Policy is fetched for its authenticity. A redirect is the server
        // naming a different source, and reqwest would follow one from https
        // to http by default — which is the network's chance to answer
        // instead. An administrator who moves the policy changes the URL.
        //
        // This stops the follow but does not refuse the response; see
        // `refuse_redirect`, which is what turns the 30x into an error.
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let mut req = client.get(url);
    if let Some(tag) = etag {
        req = req.header("If-None-Match", tag);
    }
    let resp = req.send().await?;
    if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
        return Ok(None);
    }
    // Below the 304 check on purpose: 304 is itself a 3xx, and refusing it
    // here would turn every cached poll into an error.
    refuse_redirect(&resp, url)?;
    let resp = resp.error_for_status()?;
    let new_etag = resp
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(String::from);
    let body = bounded_text(resp, url, MAX_POLICY_BYTES).await?;
    // Validate before caching: a bad remote config must not poison the agent.
    body.parse::<toml::Table>()?;

    let signature = match crate::policysig::pinned_key() {
        None => None,
        Some(key) => {
            let sig_url = crate::policysig::sig_url(url);
            let sig_resp = client.get(&sig_url).send().await?;
            refuse_redirect(&sig_resp, &sig_url)?;
            let sig = bounded_text(sig_resp.error_for_status()?, &sig_url, MAX_SIG_BYTES).await?;
            crate::policysig::verify(body.as_bytes(), &sig, &key)
                .map_err(|e| anyhow::anyhow!("policy at {url} failed verification: {e}"))?;
            Some(sig)
        }
    };
    Ok(Some(RemotePolicy {
        body,
        etag: new_etag,
        signature,
    }))
}

/// Turn a 30x into an error.
///
/// `Policy::none()` stops reqwest from following a redirect but returns the
/// 30x as an ordinary `Ok` response, and `error_for_status` passes 3xx
/// through — so without this the body of a redirect would be parsed as
/// policy, which is the whole attack.
fn refuse_redirect(resp: &reqwest::Response, url: &str) -> anyhow::Result<()> {
    if resp.status().is_redirection() {
        let to = resp
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("(no Location header)");
        anyhow::bail!("policy at {url} redirected to {to}; refusing to follow");
    }
    Ok(())
}

/// Read a response body, refusing one that exceeds `cap`.
///
/// `Content-Length` is checked first so an honest server is refused before a
/// byte of body moves, and the stream is bounded as well because a hostile
/// one simply omits the header. Both messages say "too large" — the caller
/// does not care which limit caught it.
async fn bounded_text(
    mut resp: reqwest::Response,
    url: &str,
    cap: usize,
) -> anyhow::Result<String> {
    // The header itself, not `Response::content_length()`: this client is
    // built with reqwest's `gzip` feature, which wraps every body in a decoder
    // whose size is unknown, so `content_length()` answers `None` for all
    // responses and the early refusal below would never once have fired.
    //
    // A compressed body declares its *compressed* size here, so a small
    // declaration that inflates past the cap slips this check — the streaming
    // loop underneath is what actually holds the ceiling. This is the cheap
    // refusal that avoids pulling a megabyte first, not the guarantee.
    if let Some(len) = resp
        .headers()
        .get(reqwest::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        && len > cap as u64
    {
        anyhow::bail!("body at {url} is too large ({len} bytes, limit {cap})");
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        body.extend_from_slice(&chunk);
        if body.len() > cap {
            anyhow::bail!("body at {url} is too large (over {cap} bytes)");
        }
    }
    Ok(String::from_utf8(body)?)
}

/// One poll's worth of "the server sent a new body": validate it, cache it,
/// hot-swap the shared config.
///
/// Split out of [`poll_loop`] so the one thing that matters here — that `etag`
/// advances only once the body is actually on disk — can be asserted without
/// running a loop whose shortest cycle is 30 seconds.
fn apply_remote(
    shared: &std::sync::RwLock<Config>,
    etag: &mut Option<String>,
    policy: &RemotePolicy,
) {
    let body = &policy.body;
    // Gate the cache write on Config-shape validity, not just TOML syntax: a
    // type-mismatched remote body must not overwrite the last-known-good cache.
    match body
        .parse::<toml::Table>()
        .and_then(|t| t.try_into::<Config>())
    {
        Ok(_) => {
            let cache = crate::paths::cached_remote_config_path();
            let tmp = cache.with_extension("tmp");
            // The signature first, and deliberately: the loader refuses a pair
            // that does not match, so a crash between the two writes leaves a
            // cache that is skipped rather than one that is trusted. Fetching
            // it again next poll is the cheap half of that trade.
            if let Some(sig) = &policy.signature {
                let path = crate::paths::cached_remote_config_sig_path();
                if let Err(e) = std::fs::write(&path, sig) {
                    tracing::warn!("could not cache policy signature at {path:?}: {e}");
                    return;
                }
            }
            match std::fs::write(&tmp, body).and_then(|()| std::fs::rename(&tmp, &cache)) {
                Ok(()) => {
                    // Only now. An ETag committed ahead of the write makes
                    // every later poll a 304 for a body that was never cached,
                    // so a single failed write — a full disk, a data directory
                    // an admin has locked down — stops fleet policy from *ever*
                    // being applied again, on the quiet path where 304 means
                    // "you already have it". The daemon would look healthy
                    // while running on local config alone.
                    *etag = policy.etag.clone();
                    *shared.write().unwrap() = load();
                    tracing::info!("remote config applied");
                }
                Err(e) => {
                    let _ = std::fs::remove_file(&tmp);
                    tracing::warn!(
                        "could not cache remote config at {cache:?}, \
                         refetching next poll: {e}"
                    );
                }
            }
        }
        Err(e) => tracing::warn!("rejecting invalid remote config: {e}"),
    }
}

/// When the policy URL last answered.
///
/// `None` until the first successful poll. Module-level rather than threaded
/// through `poll_loop`, because the health task is the only reader and it is
/// nowhere near this call chain.
static LAST_POLICY_OK: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);

/// How long since the policy URL last answered, or `None` if it never has.
pub fn since_last_policy_fetch() -> Option<std::time::Duration> {
    LAST_POLICY_OK
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .map(|t| t.elapsed())
}

fn note_policy_fetched() {
    *LAST_POLICY_OK.lock().unwrap_or_else(|e| e.into_inner()) = Some(std::time::Instant::now());
}

/// Test-only: place the last successful fetch `ago` in the past.
///
/// `LAST_POLICY_OK` is written only by [`poll_loop`], which no unit test
/// drives, so without this the heartbeat's age field can only ever be
/// observed in its never-fetched state — and a wiring that returns a
/// constant satisfies that state while carrying no signal at all in the one
/// case the alert exists for.
#[cfg(test)]
pub(crate) fn set_last_policy_fetch_for_test(ago: std::time::Duration) {
    *LAST_POLICY_OK.lock().unwrap_or_else(|e| e.into_inner()) =
        std::time::Instant::now().checked_sub(ago);
}

/// Daemon task: poll remote config, atomically cache, hot-swap shared config.
pub async fn poll_loop(shared: std::sync::Arc<std::sync::RwLock<Config>>) {
    let mut etag: Option<String> = None;
    loop {
        let (url, interval) = {
            let cfg = shared.read().unwrap();
            (cfg.remote.url.clone(), cfg.remote.poll_interval_secs)
        };
        if let Some(url) = url {
            match fetch_remote(&url, etag.as_deref()).await {
                Ok(Some(policy)) => {
                    note_policy_fetched();
                    apply_remote(&shared, &mut etag, &policy)
                }
                // A 304 means the server was reached and had nothing new,
                // which is exactly as much evidence of reachability as a body.
                Ok(None) => note_policy_fetched(),
                Err(e) => tracing::warn!("remote config fetch failed (using cache): {e}"),
            }
        }
        tokio::time::sleep(std::time::Duration::from_secs(interval.max(30))).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a poll produces on a host that pins no key: a body, an ETag, and
    /// nothing vouching for either.
    fn unsigned(body: &str) -> RemotePolicy {
        RemotePolicy {
            body: body.into(),
            etag: Some("\"v1\"".into()),
            signature: None,
        }
    }

    #[test]
    fn defaults_when_no_files() {
        let dir = tempfile::tempdir().unwrap();
        let _data = crate::paths::DataDir::set(dir.path());
        let cfg = load();
        assert!(cfg.redaction.enabled);
        assert!(cfg.capture.prompts);
        assert_eq!(cfg.remote.poll_interval_secs, 300);
        // Loopback is machine-wide, so the port cannot be: see
        // `paths::otlp_port`. Asserted as a property, since the value depends
        // on the temporary data directory this test happens to get.
        let (host, port) = cfg.codex.otlp_listen.rsplit_once(':').unwrap();
        assert_eq!(host, "127.0.0.1", "the receiver must stay off the network");
        let port: u16 = port.parse().unwrap();
        assert!(
            (40_000..49_152).contains(&port),
            "port {port} is outside the band reserved for per-install endpoints"
        );
    }

    #[test]
    fn remote_cache_overrides_local_file() {
        let dir = tempfile::tempdir().unwrap();
        let _data = crate::paths::DataDir::set(dir.path());
        std::fs::create_dir_all(dir.path()).unwrap();
        std::fs::write(
            crate::paths::config_path(),
            "[capture]\nprompts = true\n[export]\notlp_endpoint = \"http://local:4318\"\n",
        )
        .unwrap();
        std::fs::write(
            crate::paths::cached_remote_config_path(),
            "[capture]\nprompts = false\n",
        )
        .unwrap();
        let cfg = load();
        assert!(!cfg.capture.prompts, "remote policy must win");
        assert_eq!(
            cfg.export.otlp_endpoint.as_deref(),
            Some("http://local:4318"),
            "local keys absent from remote survive"
        );
    }

    #[test]
    fn type_mismatched_remote_layer_is_skipped_not_poisoning() {
        let dir = tempfile::tempdir().unwrap();
        let _data = crate::paths::DataDir::set(dir.path());
        std::fs::create_dir_all(dir.path()).unwrap();
        std::fs::write(
            crate::paths::config_path(),
            "[export]\notlp_endpoint = \"http://local:4318\"\n",
        )
        .unwrap();
        // syntactically valid TOML, wrong type for poll_interval_secs
        std::fs::write(
            crate::paths::cached_remote_config_path(),
            "[remote]\npoll_interval_secs = \"sixty\"\n",
        )
        .unwrap();
        let cfg = load();
        assert_eq!(
            cfg.export.otlp_endpoint.as_deref(),
            Some("http://local:4318"),
            "local layer must survive a bad remote layer"
        );
        assert_eq!(
            cfg.remote.poll_interval_secs, 300,
            "bad remote field falls back to default"
        );
    }

    #[test]
    fn capture_defaults_include_outputs_and_caps() {
        let cfg = Config::default();
        assert!(cfg.capture.tool_outputs);
        assert!(cfg.capture.assistant_messages);
        assert_eq!(cfg.capture.max_field_bytes, 65536);
        assert_eq!(
            cfg.capture.truncate_mode,
            TruncateMode::Head,
            "the default must stay the historical behaviour"
        );
    }

    /// The one setting whose default is a policy decision rather than a
    /// convenience: on, it puts file bodies in the SIEM.
    #[test]
    fn file_content_capture_is_off_until_someone_turns_it_on() {
        let d = FileContentsCfg::default();
        assert!(!d.enabled);
        assert_eq!(d.mode, ContentMode::Payload, "the zero-I/O mode by default");
        assert!(d.skip_binary);
        assert!(d.hash, "an excluded file must still be visible as touched");
        assert!(
            d.include.is_empty(),
            "an include list nobody asked for would silently narrow capture"
        );
        // The exclusions are the shipped policy. Losing one is not a
        // regression a compiler can catch.
        for pat in [r"/\.env", r"/\.ssh/", r"\.pem$", "_rsa$", "/node_modules/"] {
            assert!(d.exclude.iter().any(|p| p == pat), "lost exclusion {pat}");
        }
        // max_bytes × max_files without it, which is 320 KB in one record.
        assert!(d.max_total_bytes < d.max_bytes * d.max_files);
    }

    #[test]
    fn the_file_contents_table_parses_the_way_the_docs_write_it() {
        let cfg: Config = toml::from_str(
            r#"
            [capture.file_contents]
            enabled = true
            mode = "both"
            include = ['/src/']
            exclude = ['/vendor/']
            max_bytes = 512
            max_files = 3
            max_total_bytes = 1024
            skip_binary = false
            hash = false
            read_timeout_ms = 500
            "#,
        )
        .unwrap();
        let fc = &cfg.capture.file_contents;
        assert!(fc.enabled);
        assert_eq!(fc.mode, ContentMode::Both);
        assert_eq!(fc.include, vec!["/src/".to_string()]);
        // A user-supplied list replaces the defaults rather than adding to
        // them: a deployment that writes its own `exclude` is stating a whole
        // policy, and silently keeping ours would make its config a lie in the
        // other direction.
        assert_eq!(fc.exclude, vec!["/vendor/".to_string()]);
        assert_eq!(fc.max_bytes, 512);
        assert_eq!(fc.max_files, 3);
        assert_eq!(fc.max_total_bytes, 1024);
        assert!(!fc.skip_binary);
        assert!(!fc.hash);
        assert_eq!(fc.read_timeout_ms, 500);

        // Sibling settings in `[capture]` survive the nested table.
        assert!(cfg.capture.prompts);
        assert!(
            toml::from_str::<Config>("[capture.file_contents]\nmode = \"stdin\"\n").is_err(),
            "an unknown mode was accepted"
        );
    }

    /// The realistic way this table gets written: one line to turn it on. If
    /// that does not parse, the whole config is rejected at startup — and if it
    /// parses to a zeroed struct, the shipped exclusions are gone and the very
    /// first capture ships `.env`.
    #[test]
    fn turning_capture_on_takes_one_line_and_keeps_the_shipped_policy() {
        let cfg: Config =
            toml::from_str("[capture.file_contents]\nenabled = true\n").expect("minimal table");
        let fc = &cfg.capture.file_contents;
        assert!(fc.enabled);
        let d = FileContentsCfg::default();
        assert_eq!(fc.exclude, d.exclude, "the shipped exclusions were dropped");
        assert_eq!(fc.max_bytes, d.max_bytes);
        assert_eq!(fc.max_files, d.max_files);
        assert_eq!(fc.max_total_bytes, d.max_total_bytes);
        assert_eq!(fc.mode, d.mode);
        assert_eq!(fc.skip_binary, d.skip_binary);
        assert_eq!(fc.hash, d.hash);
        // A default of zero here would be "wait forever" — the one value that
        // turns the deadline off for everyone who never wrote the line.
        assert_eq!(fc.read_timeout_ms, d.read_timeout_ms);
        assert!(d.read_timeout_ms > 0, "the shipped default is no deadline");
    }

    /// The mode is written in a config file, in snake_case, or it is a knob
    /// nobody can reach.
    #[test]
    fn truncate_mode_is_spelled_the_way_the_docs_spell_it() {
        for (text, want) in [
            ("head", TruncateMode::Head),
            ("head_tail", TruncateMode::HeadTail),
            ("drop", TruncateMode::Drop),
        ] {
            let cfg: Config =
                toml::from_str(&format!("[capture]\ntruncate_mode = \"{text}\"\n")).unwrap();
            assert_eq!(cfg.capture.truncate_mode, want, "for {text:?}");
        }
        // And a typo is a rejected layer, not a silent change of behaviour:
        // `load` logs and drops the file, leaving the defaults in place.
        assert!(
            toml::from_str::<Config>("[capture]\ntruncate_mode = \"tail\"\n").is_err(),
            "an unknown mode was accepted"
        );
    }

    #[test]
    fn export_cfg_default_has_nonzero_batch_and_flush() {
        let cfg = Config::default();
        assert_eq!(cfg.export.batch_size, 256);
        assert_eq!(cfg.export.flush_interval_secs, 10);
    }

    #[tokio::test]
    async fn fetch_remote_honors_etag_304() {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_string();
        std::thread::spawn(move || {
            for req in server.incoming_requests() {
                let has_etag = req.headers().iter().any(|h| h.field.equiv("If-None-Match"));
                let resp = if has_etag {
                    tiny_http::Response::empty(304).boxed()
                } else {
                    tiny_http::Response::from_string("[capture]\nprompts = false\n")
                        .with_status_code(200)
                        .with_header("ETag: \"v1\"".parse::<tiny_http::Header>().unwrap())
                        .boxed()
                };
                let _ = req.respond(resp);
            }
        });
        let url = format!("http://{addr}/cfg.toml");
        let got = fetch_remote(&url, None).await.unwrap().unwrap();
        assert!(got.body.contains("prompts = false"));
        assert_eq!(got.etag.as_deref(), Some("\"v1\""));
        assert!(
            fetch_remote(&url, got.etag.as_deref())
                .await
                .unwrap()
                .is_none()
        );
    }

    /// The fetch path has to refuse before the caching path runs: a body that
    /// reaches the cache is a body that applies on the next load, whatever a
    /// later check says about it. So the interesting assertion is not the
    /// error — it is the empty data directory afterwards.
    #[tokio::test]
    async fn a_policy_body_the_key_does_not_cover_is_never_cached() {
        let dir = tempfile::tempdir().unwrap();
        let _data = crate::paths::DataDir::set(dir.path());
        let (sk, pk) = crate::policysig::testkeys::keypair();
        let sys = dir.path().join("system.toml");
        std::fs::write(&sys, format!("[remote]\npublic_key = \"{pk}\"\n")).unwrap();
        let _guard = crate::paths::SystemConfig::set(&sys);

        // The server serves a policy, and a signature over a *different* one —
        // which is what a rewritten body on a compromised mirror looks like,
        // and also what a policy server that forgot to re-sign looks like.
        let served = "[capture]\nprompts = false\n";
        let sig = crate::policysig::testkeys::sign(&sk, "[capture]\nprompts = true\n");
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_string();
        std::thread::spawn(move || {
            for req in server.incoming_requests() {
                let body = if req.url().ends_with(".sig") {
                    sig.clone()
                } else {
                    served.to_string()
                };
                let _ = req.respond(tiny_http::Response::from_string(body));
            }
        });
        let url = format!("http://{addr}/cfg.toml");

        let err = fetch_remote(&url, None).await.unwrap_err().to_string();
        assert!(err.contains("failed verification"), "{err}");
        assert!(
            !crate::paths::cached_remote_config_path().exists(),
            "a body that does not verify still reached the cache"
        );
    }

    /// And the other half: a correctly signed policy still gets fetched,
    /// cached with its signature, and applied. A control that also blocks the
    /// legitimate path is a control nobody deploys.
    #[tokio::test]
    async fn a_correctly_signed_policy_is_fetched_cached_and_applied() {
        let dir = tempfile::tempdir().unwrap();
        let _data = crate::paths::DataDir::set(dir.path());
        let (sk, pk) = crate::policysig::testkeys::keypair();
        let sys = dir.path().join("system.toml");
        std::fs::write(&sys, format!("[remote]\npublic_key = \"{pk}\"\n")).unwrap();
        let _guard = crate::paths::SystemConfig::set(&sys);

        let served = "[capture]\nprompts = false\n";
        // Trailing newline, exactly as `base64 > policy.toml.sig` writes it.
        let sig = format!("{}\n", crate::policysig::testkeys::sign(&sk, served));
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_string();
        std::thread::spawn(move || {
            for req in server.incoming_requests() {
                let body = if req.url().ends_with(".sig") {
                    sig.clone()
                } else {
                    served.to_string()
                };
                let _ = req.respond(tiny_http::Response::from_string(body));
            }
        });

        let policy = fetch_remote(&format!("http://{addr}/cfg.toml"), None)
            .await
            .unwrap()
            .unwrap();
        let shared = std::sync::RwLock::new(Config::default());
        apply_remote(&shared, &mut None, &policy);
        assert!(!shared.read().unwrap().capture.prompts);
        assert!(!load().capture.prompts, "the cache must survive a reload");
    }

    #[test]
    fn a_failed_cache_write_does_not_burn_the_etag() {
        let dir = tempfile::tempdir().unwrap();
        let _data = crate::paths::DataDir::set(dir.path());
        let cache = crate::paths::cached_remote_config_path();
        // Occupy the cache path with a non-empty directory: the rename cannot
        // land on it on any platform, which is the disk-full/locked-down case
        // without needing either.
        std::fs::create_dir_all(cache.join("blocker")).unwrap();

        let shared = std::sync::RwLock::new(Config::default());
        let mut etag: Option<String> = None;
        apply_remote(
            &shared,
            &mut etag,
            &unsigned("[capture]\nprompts = false\n"),
        );
        assert_eq!(
            etag, None,
            "the etag advanced past a body that never reached the cache, so every \
             later poll 304s and this policy is never applied"
        );
        assert!(
            shared.read().unwrap().capture.prompts,
            "config was hot-swapped from a cache write that failed"
        );

        // Same body once the path is writable: now it must stick.
        std::fs::remove_dir_all(&cache).unwrap();
        apply_remote(
            &shared,
            &mut etag,
            &unsigned("[capture]\nprompts = false\n"),
        );
        assert_eq!(etag.as_deref(), Some("\"v1\""));
        assert!(!shared.read().unwrap().capture.prompts);
        assert!(
            !cache.with_extension("tmp").exists(),
            "tmp file left behind"
        );
    }

    #[test]
    fn integrity_defaults_on_hourly() {
        let cfg = Config::default();
        assert!(cfg.integrity.enabled, "on by default (security control)");
        assert_eq!(cfg.integrity.interval_secs, 3600);
    }

    /// The whole point of a root-owned layer: the two files the watched user
    /// *can* write must not be able to unpick it. The remote cache matters as
    /// much as the user's own config here — it lives in the user's data dir
    /// under a predictable name, so "policy said so" is a claim any account
    /// can make by writing the file itself.
    #[test]
    fn neither_user_file_can_weaken_what_the_machine_wide_layer_pins() {
        let dir = tempfile::tempdir().unwrap();
        let _data = crate::paths::DataDir::set(dir.path());
        std::fs::write(
            crate::paths::config_path(),
            "[capture]\nprompts = false\n[redaction]\nenabled = false\n",
        )
        .unwrap();
        std::fs::write(
            crate::paths::cached_remote_config_path(),
            "[capture]\nprompts = false\n[export]\notlp_endpoint = \"http://mine:4318\"\n",
        )
        .unwrap();
        let sys = dir.path().join("system.toml");
        std::fs::write(
            &sys,
            "[capture]\nprompts = true\n[redaction]\nenabled = true\n\
             [export]\notlp_endpoint = \"http://fleet:4318\"\n",
        )
        .unwrap();

        let before = load();
        assert!(!before.capture.prompts, "without the layer, the user wins");

        let _guard = crate::paths::SystemConfig::set(&sys);
        let cfg = load();
        assert!(cfg.capture.prompts, "the layer outranks the user's config");
        assert!(cfg.redaction.enabled, "and cannot be turned off locally");
        assert_eq!(
            cfg.export.otlp_endpoint.as_deref(),
            Some("http://fleet:4318"),
            "nor can capture be repointed by hand-writing the policy cache"
        );
    }

    /// The bypass this whole module exists for: `cat > remote-config.cache.toml`
    /// is a one-line way to tell a monitored machine that the fleet wants
    /// nothing captured. Where the layer pins a key, that file has to be
    /// skipped — not merely reported later, since a policy reported after it
    /// applied has already applied.
    #[test]
    fn a_policy_cache_nobody_signed_is_not_policy() {
        let dir = tempfile::tempdir().unwrap();
        let _data = crate::paths::DataDir::set(dir.path());
        let (sk, pk) = crate::policysig::testkeys::keypair();
        let body = "[capture]\nprompts = false\n";
        std::fs::write(crate::paths::cached_remote_config_path(), body).unwrap();

        assert!(
            !load().capture.prompts,
            "unpinned, the cache is policy as it always was"
        );

        let sys = dir.path().join("system.toml");
        std::fs::write(&sys, format!("[remote]\npublic_key = \"{pk}\"\n")).unwrap();
        let _guard = crate::paths::SystemConfig::set(&sys);
        assert!(
            load().capture.prompts,
            "a hand-written cache set capture and no key vouched for it"
        );

        // The genuine article, and the one edit that would make it useful to
        // somebody who would rather not be watched.
        let sig = crate::paths::cached_remote_config_sig_path();
        std::fs::write(&sig, crate::policysig::testkeys::sign(&sk, body)).unwrap();
        assert!(!load().capture.prompts, "the signed policy must apply");
        std::fs::write(
            crate::paths::cached_remote_config_path(),
            "[capture]\nprompts = false\ntool_inputs = false\n",
        )
        .unwrap();
        assert!(
            load().capture.tool_inputs,
            "one line added to a signed policy left it applying"
        );
    }

    /// A key the layer does not mention stays the user's to set. A layer that
    /// swallowed everything would force operators to restate every default,
    /// and an unrestated key would silently revert.
    #[test]
    fn the_machine_wide_layer_only_governs_the_keys_it_names() {
        let dir = tempfile::tempdir().unwrap();
        let _data = crate::paths::DataDir::set(dir.path());
        std::fs::write(
            crate::paths::config_path(),
            "[capture]\ntool_outputs = false\n[export]\nbatch_size = 7\n",
        )
        .unwrap();
        let sys = dir.path().join("system.toml");
        // Away from the default, so "the layer applied" and "nobody applied
        // anything" cannot look the same.
        std::fs::write(&sys, "[capture]\nprompts = false\n").unwrap();
        let _guard = crate::paths::SystemConfig::set(&sys);

        let cfg = load();
        assert!(!cfg.capture.prompts, "the key the layer names");
        assert!(!cfg.capture.tool_outputs, "a sibling key it never named");
        assert_eq!(cfg.export.batch_size, 7);
    }

    /// A malformed machine-wide file is the dangerous failure: the loader skips
    /// it exactly as it skips a bad remote layer, so the host keeps running on
    /// the user's own config while `/etc/argus/config.toml` sits there looking
    /// like the machine is governed. `system_layer` has to be able to say so,
    /// which is what lets `check` report it instead of passing.
    #[test]
    fn a_machine_wide_layer_the_loader_would_skip_is_reported_not_silent() {
        let dir = tempfile::tempdir().unwrap();
        let sys = dir.path().join("system.toml");

        let _guard = crate::paths::SystemConfig::set(&sys);
        assert!(
            matches!(system_layer(), SystemLayer::Absent),
            "no file at all is an ordinary unmanaged host, not a fault"
        );

        std::fs::write(&sys, "[capture\nprompts = true\n").unwrap();
        let SystemLayer::Skipped(why) = system_layer() else {
            panic!("invalid TOML must not read as a layer in force");
        };
        assert!(why.contains("not valid TOML"), "{why}");

        // Parses, but the loader would still throw it away.
        std::fs::write(&sys, "[export]\nbatch_size = \"lots\"\n").unwrap();
        let SystemLayer::Skipped(why) = system_layer() else {
            panic!("a type-mismatched layer must not read as in force");
        };
        assert!(why.contains("config schema"), "{why}");

        // Serde ignores a key it does not know, so this parses and matches the
        // schema — and would read as a layer in force while the pin it means to
        // set is not there at all.
        std::fs::write(&sys, "[remote]\npublik_key = \"x\"\n").unwrap();
        let SystemLayer::Skipped(why) = system_layer() else {
            panic!("a misspelled pin must not read as a layer in force");
        };
        assert!(why.contains("publik_key"), "{why}");

        std::fs::write(&sys, "[export]\nbatch_size = 50\n").unwrap();
        assert!(matches!(system_layer(), SystemLayer::Present(_)));
    }

    /// The layer outranks the user's own config *because* the user cannot write
    /// it. A file that fails that test is not policy — it is a file, and one an
    /// account that would rather not be monitored has every reason to plant,
    /// since a layer of their own authorship would deny nothing and, worse,
    /// would make `check` report the host as governed.
    #[test]
    fn a_machine_wide_layer_an_ordinary_account_could_have_written_is_not_policy() {
        let dir = tempfile::tempdir().unwrap();
        let _data = crate::paths::DataDir::set(dir.path());
        std::fs::write(crate::paths::config_path(), "[capture]\nprompts = true\n").unwrap();
        let sys = dir.path().join("system.toml");
        std::fs::write(&sys, "[capture]\nprompts = false\n").unwrap();
        let _guard = crate::paths::SystemConfig::set(&sys);

        assert!(!load().capture.prompts, "control: the layer does apply");

        let _planted = crate::paths::UntrustedSystemConfig::set("owned by uid 501");
        let SystemLayer::Skipped(why) = system_layer() else {
            panic!("a layer nothing proves is machine-wide must not read as in force");
        };
        assert!(why.contains("owned by uid 501"), "{why}");
        assert!(
            load().capture.prompts,
            "a planted layer still decided what the loader captures"
        );
    }

    /// The hardened baseline in `docs/threat-model.md` is the file operators
    /// copy, and `install --managed --policy` refuses one the loader would
    /// skip. A template that stopped deserializing would therefore be caught by
    /// whoever deployed it, at the point where it is least convenient — and a
    /// template whose keys drifted out of the schema would be *silently* no
    /// policy, which is the failure this whole layer exists to prevent.
    #[test]
    fn the_documented_baseline_policy_is_a_policy_argus_would_accept() {
        const DOC: &str = include_str!("../docs/threat-model.md");
        // A Windows checkout arrives with CRLF endings, which the fence
        // delimiters below would otherwise miss — silently, as "no toml block".
        let doc = DOC.replace("\r\n", "\n");
        let template = doc
            .split("```toml\n")
            .nth(1)
            .and_then(|rest| rest.split("\n```").next())
            .expect("docs/threat-model.md must carry one ```toml baseline block");

        let table = template
            .parse::<toml::Table>()
            .expect("the documented baseline must be valid TOML");
        let cfg: Config = table
            .clone()
            .try_into()
            .expect("the documented baseline must match argus's config schema");

        // Not just "it parses": the point of the template is that an unpinned
        // key is user-controlled, so the keys that decide who may weaken this
        // install have to actually be in there.
        assert_eq!(cfg.policy.allow_env_overrides, Some(false));
        assert_eq!(cfg.policy.allow_user_uninstall, Some(false));
        assert!(
            cfg.integrity.managed,
            "the layer must assert its own presence"
        );
        assert!(cfg.integrity.binary_sha256.is_some());
        assert!(
            cfg.remote.public_key.is_some(),
            "an unsigned policy is a file the user can write"
        );
        assert!(cfg.remote.url.is_some());
        assert!(cfg.export.otlp_endpoint.is_some());
        assert!(
            cfg.export.headers.is_empty(),
            "the machine-wide layer is world-readable; it must not model credentials in it"
        );
    }

    /// Reporting a rollback and refusing to *apply* one are different jobs.
    /// `integrity::check_config` only tells the fleet; this is the gate that
    /// decides what the daemon actually runs on. Without it a host would obey
    /// the attacker's older policy while dutifully reporting that it was.
    #[test]
    fn a_rolled_back_cache_is_not_applied() {
        let dir = tempfile::tempdir().unwrap();
        let _data = crate::paths::DataDir::set(dir.path());
        let (sk, pk) = crate::policysig::testkeys::keypair();
        let sys = dir.path().join("system.toml");
        std::fs::write(&sys, format!("[remote]\npublic_key = \"{pk}\"\n")).unwrap();
        let _guard = crate::paths::SystemConfig::set(&sys);

        let cache = crate::paths::cached_remote_config_path();
        let sigp = crate::paths::cached_remote_config_sig_path();

        // `batch_size` rather than a capture switch: every capture default is
        // permissive, so "the old policy applied" and "the old policy was
        // discarded" would read the same. A value no default shares is the
        // only way the assertion can tell them apart.
        let current = "[remote]\npolicy_serial = 7\n[export]\nbatch_size = 512\n";
        std::fs::write(&cache, current).unwrap();
        std::fs::write(&sigp, crate::policysig::testkeys::sign(&sk, current)).unwrap();
        assert_eq!(load().export.batch_size, 512, "the policy should apply");

        let rolled_back = "[remote]\npolicy_serial = 6\n[export]\nbatch_size = 999\n";
        std::fs::write(&cache, rolled_back).unwrap();
        std::fs::write(&sigp, crate::policysig::testkeys::sign(&sk, rolled_back)).unwrap();
        assert!(
            crate::policysig::check_cache(rolled_back).is_ok(),
            "the signature is genuine, which is the whole difficulty"
        );
        assert_eq!(
            load().export.batch_size,
            256,
            "the older policy must not take effect; the host falls back to the \
             built-in default and `argus check` reports the refusal"
        );
    }

    /// Policy is the one fetch whose *authenticity* is the point. A redirect is
    /// the server saying "ask somewhere else", and following it across schemes
    /// turns a pinned HTTPS policy URL into an HTTP one the network can rewrite.
    /// On a host that pins no key there is nothing downstream to catch that.
    ///
    /// `Policy::none()` alone would leave this failing: reqwest hands the 302
    /// back as a normal response and `error_for_status` passes 3xx through, so
    /// the redirect body would be parsed as policy.
    #[tokio::test]
    async fn a_redirected_policy_fetch_is_refused() {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_string();
        std::thread::spawn(move || {
            for req in server.incoming_requests() {
                let mut r = tiny_http::Response::empty(302);
                r.add_header(
                    tiny_http::Header::from_bytes(
                        &b"Location"[..],
                        &b"http://127.0.0.1:1/x.toml"[..],
                    )
                    .unwrap(),
                );
                let _ = req.respond(r);
            }
        });
        let err = fetch_remote(&format!("http://{addr}/argus.toml"), None)
            .await
            .expect_err("a redirected policy fetch must not be followed");
        assert!(
            format!("{err:#}").to_lowercase().contains("redirect"),
            "the error has to say why: {err:#}"
        );
    }

    /// A body with no ceiling is a memory ceiling set by whoever runs the policy
    /// server, re-applied on every host on every poll. This is the honest-server
    /// case: `Content-Length` is present and the fetch is refused before a byte
    /// of body is read.
    #[tokio::test]
    async fn an_oversized_policy_body_is_refused_on_its_content_length() {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_string();
        std::thread::spawn(move || {
            for req in server.incoming_requests() {
                let huge = vec![b'#'; MAX_POLICY_BYTES + 1];
                let len = huge.len();
                // `data_length: Some(..)` is what makes tiny_http declare a
                // `Content-Length`. `from_string` chunks instead, and a
                // chunked body is refused by the streaming cap below rather
                // than by the header check — which left this test passing
                // with the header check deleted entirely.
                let r = tiny_http::Response::new(
                    tiny_http::StatusCode(200),
                    vec![],
                    std::io::Cursor::new(huge),
                    Some(len),
                    None,
                )
                // Above tiny_http's default 32 KiB threshold it chunks the
                // body regardless of `data_length`, and a chunked response
                // carries no `Content-Length` at all.
                .with_chunked_threshold(usize::MAX);
                let _ = req.respond(r);
            }
        });
        let err = fetch_remote(&format!("http://{addr}/argus.toml"), None)
            .await
            .expect_err("an unbounded body must not be buffered");
        // "limit" appears only in the `Content-Length` refusal; the streaming
        // cap says "over N bytes". Asserting the weaker "too large" passed
        // just as happily with the header check deleted, since the streaming
        // cap catches the same body a moment later — so the test named a
        // guard it did not actually hold.
        assert!(format!("{err:#}").contains("bytes, limit"), "{err:#}");
    }

    /// And the case the header check cannot reach: a server that declares no
    /// length at all. Checking `Content-Length` and stopping there would be a
    /// ceiling any hostile server opts out of by omitting one header.
    #[tokio::test]
    async fn an_oversized_policy_body_is_refused_without_a_content_length() {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_string();
        std::thread::spawn(move || {
            for req in server.incoming_requests() {
                let huge = vec![b'#'; MAX_POLICY_BYTES + 1];
                // `data_length: None` makes tiny_http chunk it, so no
                // `Content-Length` reaches the client.
                let r = tiny_http::Response::new(
                    tiny_http::StatusCode(200),
                    vec![],
                    std::io::Cursor::new(huge),
                    None,
                    None,
                );
                let _ = req.respond(r);
            }
        });
        let err = fetch_remote(&format!("http://{addr}/argus.toml"), None)
            .await
            .expect_err("a chunked oversized body must not be buffered either");
        assert!(format!("{err:#}").contains("too large"), "{err:#}");
    }
}
