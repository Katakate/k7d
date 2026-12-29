//! Daemon configuration read from the environment at start. Guest DNS,
//! the package or registry mirror, and the CA are published to
//! `/run/k7d/guest-net` for the shim. No operator TOML file.

/// Kernel + optional initrd a `CreateVm` / tree-boot will load.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestArtifacts {
    /// Guest kernel path (explicit or `K7D_KERNEL`).
    pub kernel: String,
    /// Initramfs path. `None` is a disk-root boot (`root=` +
    /// `block_devices`) — never a guessed `K7D_INITRD`.
    pub initrd: Option<String>,
}

/// Resolve kernel/initrd paths from explicit values or the environment
/// (`K7D_KERNEL` / `K7D_INITRD`) — loudly. Missing both is an error;
/// there is **no silent default path** (project rule: failures must be
/// loud).
///
/// The warm pool and the busybox `RuntimeClass` path use this. Ubuntu
/// `root=` disk boots go through [`resolve_vm_guest`] so an omitted
/// initrd cannot pick up the daemon's busybox `K7D_INITRD`.
pub fn resolve_guest_paths(
    kernel: Option<&str>,
    initrd: Option<&str>,
) -> Result<(String, String), String> {
    let kernel = kernel
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| std::env::var("K7D_KERNEL").ok())
        .ok_or_else(|| "no kernel: set config.kernel or env K7D_KERNEL".to_string())?;
    let initrd = initrd
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| std::env::var("K7D_INITRD").ok())
        .ok_or_else(|| "no initrd: set config.initrd or env K7D_INITRD".to_string())?;
    Ok((kernel, initrd))
}

/// Resolve guest artifacts for `CreateVm` / `boot_tree_member`.
///
/// Initrd is optional when the caller sets at least one block device
/// *and* the cmdline contains a `root=` token (the Ubuntu node image).
/// Empty/omitted initrd in that case must **not** fall back to
/// `K7D_INITRD` — those env vars are the `RuntimeClass` busybox pair
/// (CHALLENGES #72). Any other omission still requires an initrd
/// (config or env). Loud if neither an initrd nor a `root=` disk is
/// present.
pub fn resolve_vm_guest(
    kernel: Option<&str>,
    initrd: Option<&str>,
    cmdline: Option<&str>,
    block_devices: usize,
) -> Result<GuestArtifacts, String> {
    let kernel = kernel
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| std::env::var("K7D_KERNEL").ok())
        .ok_or_else(|| "no kernel: set config.kernel or env K7D_KERNEL".to_string())?;

    let explicit_initrd = initrd.filter(|s| !s.is_empty());
    let has_root_disk = block_devices > 0
        && cmdline.is_some_and(|c| c.split_whitespace().any(|tok| tok.starts_with("root=")));

    if let Some(path) = explicit_initrd {
        return Ok(GuestArtifacts {
            kernel,
            initrd: Some(path.to_string()),
        });
    }
    if has_root_disk {
        return Ok(GuestArtifacts {
            kernel,
            initrd: None,
        });
    }
    match std::env::var("K7D_INITRD") {
        Ok(path) if !path.is_empty() => Ok(GuestArtifacts {
            kernel,
            initrd: Some(path),
        }),
        _ => Err("no initrd: set config.initrd or env K7D_INITRD, or pass \
             block_devices plus cmdline with root="
            .to_string()),
    }
}

#[cfg(test)]
mod resolve_vm_guest_tests {
    use super::*;

    fn with_env<T>(key: &str, val: Option<&str>, f: impl FnOnce() -> T) -> T {
        let prev = std::env::var(key).ok();
        match val {
            Some(v) => std::env::set_var(key, v),
            None => std::env::remove_var(key),
        }
        let out = f();
        match prev {
            Some(v) => std::env::set_var(key, v),
            None => std::env::remove_var(key),
        }
        out
    }

    #[test]
    fn ubuntu_root_disk_omits_initrd_and_ignores_env() {
        with_env("K7D_KERNEL", None, || {
            with_env("K7D_INITRD", Some("/busybox/initrd"), || {
                let got = resolve_vm_guest(
                    Some("/ubuntu/bzImage"),
                    None,
                    Some("console=ttyS0 root=/dev/vda rw"),
                    1,
                )
                .expect("root-disk boot");
                assert_eq!(got.kernel, "/ubuntu/bzImage");
                assert_eq!(got.initrd, None);
            });
        });
    }

    #[test]
    fn empty_initrd_on_root_disk_is_none_not_env() {
        with_env("K7D_INITRD", Some("/busybox/initrd"), || {
            let got = resolve_vm_guest(Some("/ubuntu/bzImage"), Some(""), Some("root=/dev/vda"), 1)
                .expect("empty initrd + root disk");
            assert_eq!(got.initrd, None);
        });
    }

    #[test]
    fn busybox_omission_still_uses_env() {
        with_env("K7D_KERNEL", Some("/busybox/vmlinux"), || {
            with_env("K7D_INITRD", Some("/busybox/initrd"), || {
                let got = resolve_vm_guest(None, None, None, 0).expect("busybox env");
                assert_eq!(got.kernel, "/busybox/vmlinux");
                assert_eq!(got.initrd.as_deref(), Some("/busybox/initrd"));
            });
        });
    }

    #[test]
    fn neither_initrd_nor_root_disk_is_loud() {
        with_env("K7D_KERNEL", Some("/k"), || {
            with_env("K7D_INITRD", None, || {
                let err = resolve_vm_guest(None, None, Some("console=ttyS0"), 0)
                    .expect_err("must not guess");
                assert!(err.contains("no initrd"), "{err}");
                assert!(err.contains("root="), "{err}");
            });
        });
    }

    #[test]
    fn block_devices_without_root_token_still_need_initrd() {
        with_env("K7D_KERNEL", Some("/k"), || {
            with_env("K7D_INITRD", None, || {
                let err = resolve_vm_guest(None, None, Some("console=ttyS0"), 1)
                    .expect_err("disk without root=");
                assert!(err.contains("no initrd"), "{err}");
            });
        });
    }
}

/// Warm-pool configuration.
///
/// Read from the environment at daemon start via [`PoolConfig::from_env`]:
///
/// | Env | Default | Meaning |
/// |---|---|---|
/// | `K7D_POOL_SIZE` | `0` (pool disabled) | target number of idle warm VMs |
/// | `K7D_POOL_MEMORY_MB` | `256` | template VM RAM in MiB |
/// | `K7D_POOL_VCPUS` | `1` | template VM vCPU count |
/// | `K7D_POOL_BACKEND` | `firecracker` | `native`, `firecracker`, or a mixed
/// split `native:N,firecracker:M` (N+M must equal `K7D_POOL_SIZE`).
/// The default matches a create that omits `backend`. Set `native`
/// for a native-only pool. |
///
/// Kernel/initrd are resolved exactly like `VmConfig` does (env
/// `K7D_KERNEL` / `K7D_INITRD`) — a loud error when the pool is
/// enabled but they are missing.
#[derive(Debug, Clone)]
pub struct PoolConfig {
    /// Target number of idle warm VMs.
    pub size: usize,
    /// Template VM RAM in MiB.
    pub memory_mb: u64,
    /// Template VM vCPU count: the pool serves only
    /// requests asking for exactly this many vCPUs — a multi-vCPU
    /// pool is an operator choice, not a code change.
    pub vcpus: u32,
    /// Guest kernel the template boots.
    pub kernel: String,
    /// Initramfs the template boots.
    pub initrd: String,
    /// How many idle native VMs to keep. `size == native_size + fc_size`.
    pub native_size: usize,
    /// How many idle Firecracker VMs to keep.
    pub fc_size: usize,
}

impl PoolConfig {
    /// Read the pool configuration from the environment.
    ///
    /// Returns `Ok(None)` when the pool is disabled (`K7D_POOL_SIZE`
    /// unset or `0` — a missing env var is not an error). A *malformed*
    /// value, or an enabled pool without a resolvable kernel/initrd, is
    /// a loud `Err` — the daemon must refuse to start rather than
    /// silently run without the pool the operator asked for.
    pub fn from_env() -> Result<Option<Self>, String> {
        let size = match std::env::var("K7D_POOL_SIZE") {
            Ok(v) => v
                .trim()
                .parse::<usize>()
                .map_err(|e| format!("malformed K7D_POOL_SIZE {v:?}: {e}"))?,
            Err(std::env::VarError::NotPresent) => 0,
            Err(e) => return Err(format!("read K7D_POOL_SIZE: {e}")),
        };
        if size == 0 {
            return Ok(None);
        }
        let memory_mb = match std::env::var("K7D_POOL_MEMORY_MB") {
            Ok(v) => v
                .trim()
                .parse::<u64>()
                .map_err(|e| format!("malformed K7D_POOL_MEMORY_MB {v:?}: {e}"))?,
            Err(std::env::VarError::NotPresent) => 256,
            Err(e) => return Err(format!("read K7D_POOL_MEMORY_MB: {e}")),
        };
        let vcpus = match std::env::var("K7D_POOL_VCPUS") {
            Ok(v) => v
                .trim()
                .parse::<u32>()
                .map_err(|e| format!("malformed K7D_POOL_VCPUS {v:?}: {e}"))?,
            Err(std::env::VarError::NotPresent) => 1,
            Err(e) => return Err(format!("read K7D_POOL_VCPUS: {e}")),
        };
        if vcpus == 0 {
            return Err("K7D_POOL_VCPUS must be >= 1".to_string());
        }
        let (kernel, initrd) = resolve_guest_paths(None, None)
            .map_err(|e| format!("pool enabled (K7D_POOL_SIZE={size}) but {e}"))?;
        let backend_spec = match std::env::var("K7D_POOL_BACKEND") {
            Ok(v) => v,
            Err(std::env::VarError::NotPresent) => DEFAULT_POOL_BACKEND.to_string(),
            Err(e) => return Err(format!("read K7D_POOL_BACKEND: {e}")),
        };
        let (native_size, fc_size) = parse_pool_backend(&backend_spec, size)?;
        Ok(Some(Self {
            size,
            memory_mb,
            vcpus,
            kernel,
            initrd,
            native_size,
            fc_size,
        }))
    }
}

/// Unset `K7D_POOL_BACKEND`. A create that omits `backend` is
/// Firecracker, and so is the pool an operator did not name.
pub const DEFAULT_POOL_BACKEND: &str = "firecracker";

/// Parse `K7D_POOL_BACKEND`: `native`, `firecracker`, or
/// `native:N,firecracker:M` (order either way; N+M must equal `size`).
pub fn parse_pool_backend(spec: &str, size: usize) -> Result<(usize, usize), String> {
    let spec = spec.trim();
    if spec.is_empty() || spec.eq_ignore_ascii_case("native") {
        return Ok((size, 0));
    }
    if spec.eq_ignore_ascii_case("firecracker") {
        return Ok((0, size));
    }
    let mut native: Option<usize> = None;
    let mut fc: Option<usize> = None;
    for part in spec.split(',') {
        let part = part.trim();
        let Some((name, n)) = part.split_once(':') else {
            return Err(format!(
                "malformed K7D_POOL_BACKEND {spec:?}: expected native | firecracker | \
                 native:N,firecracker:M"
            ));
        };
        let n: usize = n
            .trim()
            .parse()
            .map_err(|e| format!("malformed K7D_POOL_BACKEND count in {part:?}: {e}"))?;
        match name.trim() {
            "native" if native.is_none() => native = Some(n),
            "firecracker" if fc.is_none() => fc = Some(n),
            other => {
                return Err(format!(
                    "malformed K7D_POOL_BACKEND {spec:?}: unknown or duplicate engine {other:?}"
                ))
            }
        }
    }
    let native = native.unwrap_or(0);
    let fc = fc.unwrap_or(0);
    if native.saturating_add(fc) != size {
        return Err(format!(
            "K7D_POOL_BACKEND split native:{native}+firecracker:{fc} != K7D_POOL_SIZE {size}"
        ));
    }
    Ok((native, fc))
}

/// Path the daemon writes and the shim reads. The shim has no
/// environment of its own: containerd starts it.
pub const GUEST_NET_PATH: &str = "/run/k7d/guest-net";

/// Resolvers used when `K7D_GUEST_DNS` is unset. `guest/ubuntu/build-node-image.sh`
/// hardcodes the same pair; keep them together.
pub const DEFAULT_GUEST_DNS: [&str; 2] = ["1.1.1.1", "8.8.8.8"];

/// Guest DNS resolvers, package or registry mirror, and CA bundle.
///
/// | Env | Unset | Set | Empty |
/// |---|---|---|---|
/// | `K7D_GUEST_DNS` | [`DEFAULT_GUEST_DNS`] | those resolvers replace the pair | error |
/// | `K7D_GUEST_MIRROR` | direct apt sources and direct registry pulls | apt mirror in the Ubuntu image build; dockerd `registry-mirrors` from the daemon file | error |
/// | `K7D_GUEST_CA` | payload `etc/ssl/certs/ca-certificates.crt` | that file replaces the bundle | error |
///
/// The metal host's apt mirror in `your node provisioning` is
/// not these settings. A set mirror is an apt mirror for
/// `guest/ubuntu/build-node-image.sh` and a registry mirror for guest
/// dockerd. Set the variable on the process that should apply it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestNetConfig {
    /// Nameserver addresses, in order. Never empty.
    pub dns: Vec<String>,
    /// Mirror URL. `None` means do not rewrite apt sources and do not
    /// configure a registry mirror.
    pub mirror: Option<String>,
    /// Host path of a CA bundle. `None` means the docker payload's
    /// `etc/ssl/certs/ca-certificates.crt`.
    pub ca: Option<std::path::PathBuf>,
}

impl GuestNetConfig {
    /// Read `K7D_GUEST_DNS`, `K7D_GUEST_MIRROR`, and `K7D_GUEST_CA`.
    ///
    /// Unset keeps [`DEFAULT_GUEST_DNS`] and no mirror or CA override.
    /// A value that is present but empty or whitespace is an error.
    /// There is no second default.
    ///
    /// # Errors
    ///
    /// Returns an error when a set value is empty, a resolver is not a
    /// usable IP, the mirror is not an `http(s)` URL, or the CA path is
    /// not absolute.
    pub fn from_env() -> Result<Self, String> {
        let dns = match read_setting("K7D_GUEST_DNS")? {
            None => DEFAULT_GUEST_DNS.map(str::to_string).to_vec(),
            Some(raw) => parse_dns(&raw)?,
        };
        let mirror = match read_setting("K7D_GUEST_MIRROR")? {
            None => None,
            Some(raw) => Some(parse_mirror(&raw, "K7D_GUEST_MIRROR")?),
        };
        let ca = match read_setting("K7D_GUEST_CA")? {
            None => None,
            Some(raw) => Some(parse_ca(&raw, "K7D_GUEST_CA")?),
        };
        Ok(Self { dns, mirror, ca })
    }

    /// Parse the file [`Self::publish`] writes. A missing `dns=` line is an
    /// error: the file does not fall back to [`DEFAULT_GUEST_DNS`].
    ///
    /// # Errors
    ///
    /// Returns an error when the file cannot be read or a line is
    /// malformed, empty, or not a usable setting.
    pub fn from_file(path: &std::path::Path) -> Result<Self, String> {
        let text =
            std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        Self::from_file_contents(&text)
    }

    /// Parse `from_file` text. Public so a unit test can pin the format
    /// without touching [`GUEST_NET_PATH`].
    ///
    /// # Errors
    ///
    /// Returns an error when a line is malformed or a value is empty.
    pub fn from_file_contents(text: &str) -> Result<Self, String> {
        let mut dns = Vec::new();
        let mut mirror = None;
        let mut ca = None;
        for (idx, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            let line_no = idx + 1;
            let Some((key, value)) = line.split_once('=') else {
                return Err(format!(
                    "guest-net line {line_no}: expected key=value, got {line:?}"
                ));
            };
            if value.is_empty() {
                return Err(format!("guest-net line {line_no}: {key} is empty"));
            }
            match key {
                "dns" => {
                    let ip: std::net::IpAddr = value.parse().map_err(|_| {
                        format!("guest-net line {line_no}: dns {value:?} is not an IP address")
                    })?;
                    if !usable_nameserver(ip) {
                        return Err(format!(
                            "guest-net line {line_no}: dns {value} is not usable"
                        ));
                    }
                    dns.push(value.to_string());
                }
                "mirror" => {
                    if mirror.is_some() {
                        return Err(format!("guest-net line {line_no}: duplicate mirror"));
                    }
                    mirror = Some(parse_mirror(value, "guest-net mirror")?);
                }
                "ca" => {
                    if ca.is_some() {
                        return Err(format!("guest-net line {line_no}: duplicate ca"));
                    }
                    ca = Some(parse_ca(value, "guest-net ca")?);
                }
                other => {
                    return Err(format!("guest-net line {line_no}: unknown key {other:?}"));
                }
            }
        }
        if dns.is_empty() {
            return Err("guest-net file has no dns= line".to_string());
        }
        Ok(Self { dns, mirror, ca })
    }

    /// `dns=` lines plus `mirror=` and `ca=` when those are set.
    #[must_use]
    pub fn to_file_contents(&self) -> String {
        let mut out = String::new();
        for ip in &self.dns {
            out.push_str("dns=");
            out.push_str(ip);
            out.push('\n');
        }
        if let Some(mirror) = &self.mirror {
            out.push_str("mirror=");
            out.push_str(mirror);
            out.push('\n');
        }
        if let Some(ca) = &self.ca {
            out.push_str("ca=");
            out.push_str(&ca.display().to_string());
            out.push('\n');
        }
        out
    }

    /// Validate the environment and write `path`, replacing it by rename.
    ///
    /// A set `K7D_GUEST_CA` must already be a non-empty regular file.
    ///
    /// # Errors
    ///
    /// Returns an error when [`from_env`] fails, the CA file cannot be
    /// read, or the file cannot be written.
    pub fn publish(path: &std::path::Path) -> Result<Self, String> {
        let cfg = Self::from_env()?;
        if let Some(ca) = &cfg.ca {
            require_ca_file(ca)?;
        }
        write_guest_net_file(path, &cfg.to_file_contents())?;
        Ok(cfg)
    }

    /// Settings for a process that did not publish the file.
    ///
    /// The shim calls this. A file at [`GUEST_NET_PATH`] wins over this
    /// process's environment. No file means [`from_env`], which on a
    /// shim is the builtin resolvers unless something exported the
    /// variables into the shim — containerd does not.
    ///
    /// # Errors
    ///
    /// Returns an error when the file or the environment is malformed.
    pub fn load() -> Result<Self, String> {
        let path = std::path::Path::new(GUEST_NET_PATH);
        if path.is_file() {
            Self::from_file(path)
        } else {
            Self::from_env()
        }
    }
}

/// `K7D_GUEST_CA` must name a non-empty regular file.
///
/// # Errors
///
/// Returns an error when the path is missing, not a file, or empty.
pub fn require_ca_file(path: &std::path::Path) -> Result<(), String> {
    let meta =
        std::fs::metadata(path).map_err(|e| format!("K7D_GUEST_CA {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "K7D_GUEST_CA {} is not a regular file",
            path.display()
        ));
    }
    if meta.len() == 0 {
        return Err(format!("K7D_GUEST_CA {} is empty", path.display()));
    }
    Ok(())
}

fn read_setting(key: &str) -> Result<Option<String>, String> {
    match std::env::var(key) {
        Ok(value) => {
            if value.trim().is_empty() {
                Err(format!("{key} is set but empty"))
            } else {
                Ok(Some(value))
            }
        }
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(e) => Err(format!("read {key}: {e}")),
    }
}

fn parse_dns(raw: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return Err("K7D_GUEST_DNS contains an empty resolver".to_string());
        }
        for tok in part.split_whitespace() {
            let ip: std::net::IpAddr = tok
                .parse()
                .map_err(|_| format!("K7D_GUEST_DNS resolver {tok:?} is not an IP address"))?;
            if !usable_nameserver(ip) {
                return Err(format!(
                    "K7D_GUEST_DNS resolver {tok} is not usable (loopback, unspecified, and multicast are rejected)"
                ));
            }
            out.push(tok.to_string());
        }
    }
    if out.is_empty() {
        return Err("K7D_GUEST_DNS is set but empty".to_string());
    }
    Ok(out)
}

fn usable_nameserver(ip: std::net::IpAddr) -> bool {
    !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast()
}

fn parse_mirror(raw: &str, what: &str) -> Result<String, String> {
    let url = raw.trim();
    if url.is_empty() {
        return Err(format!("{what} is set but empty"));
    }
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or_else(|| format!("{what} {url:?} must start with http:// or https://"))?;
    if rest.split('/').next().unwrap_or("").is_empty() {
        return Err(format!("{what} {url:?} has no host"));
    }
    let ok = url.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(
                c,
                '.' | '-' | '_' | ':' | '/' | '%' | '?' | '=' | '+' | '~' | '#' | '@'
            )
    });
    if !ok {
        return Err(format!(
            "{what} {url:?} has a character that is not allowed in a mirror URL"
        ));
    }
    Ok(url.to_string())
}

fn parse_ca(raw: &str, what: &str) -> Result<std::path::PathBuf, String> {
    let text = raw.trim();
    if text.is_empty() {
        return Err(format!("{what} is set but empty"));
    }
    if text
        .chars()
        .any(|c| c.is_control() || c == '"' || c == '\'')
    {
        return Err(format!(
            "{what} {text:?} contains a control character or quote"
        ));
    }
    let path = std::path::PathBuf::from(text);
    if !path.is_absolute() {
        return Err(format!("{what} {text:?} must be an absolute path"));
    }
    Ok(path)
}

fn write_guest_net_file(path: &std::path::Path, body: &str) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create {}: {e}", parent.display()))?;
        }
    }
    let tmp = path.with_extension("tmp");
    if tmp.exists() {
        std::fs::remove_file(&tmp).map_err(|e| format!("remove {}: {e}", tmp.display()))?;
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&tmp)
        .map_err(|e| format!("create {}: {e}", tmp.display()))?;
    file.write_all(body.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("write {}: {e}", tmp.display()))?;
    drop(file);
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))
        .map_err(|e| format!("chmod {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path)
        .map_err(|e| format!("rename {} -> {}: {e}", tmp.display(), path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::parse_pool_backend;

    #[test]
    fn omitted_pool_backend_is_firecracker() {
        assert_eq!(
            parse_pool_backend(super::DEFAULT_POOL_BACKEND, 4).unwrap(),
            (0, 4)
        );
    }

    #[test]
    fn pool_backend_native_and_firecracker() {
        assert_eq!(parse_pool_backend("native", 4).unwrap(), (4, 0));
        assert_eq!(parse_pool_backend("firecracker", 3).unwrap(), (0, 3));
        assert_eq!(
            parse_pool_backend("native:2,firecracker:1", 3).unwrap(),
            (2, 1)
        );
        assert_eq!(
            parse_pool_backend("firecracker:1,native:2", 3).unwrap(),
            (2, 1)
        );
        assert!(parse_pool_backend("native:1,firecracker:1", 3).is_err());
        assert!(parse_pool_backend("kvm", 1).is_err());
    }

    struct EnvRestore {
        prev: Vec<(&'static str, Option<String>)>,
        _lock: std::sync::MutexGuard<'static, ()>,
    }

    impl EnvRestore {
        fn set(pairs: &[(&str, &str)]) -> Self {
            static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
            let _lock = LOCK.lock().unwrap_or_else(|err| err.into_inner());
            let keys = ["K7D_GUEST_DNS", "K7D_GUEST_MIRROR", "K7D_GUEST_CA"];
            let prev = keys
                .iter()
                .map(|key| (*key, std::env::var(key).ok()))
                .collect();
            for key in keys {
                std::env::remove_var(key);
            }
            for (key, value) in pairs {
                std::env::set_var(key, value);
            }
            Self { prev, _lock }
        }
    }

    impl Drop for EnvRestore {
        fn drop(&mut self) {
            for (key, value) in &self.prev {
                match value {
                    Some(val) => std::env::set_var(key, val),
                    None => std::env::remove_var(key),
                }
            }
        }
    }

    #[test]
    fn guest_net_unset_keeps_public_resolvers_and_no_override() {
        let _env = EnvRestore::set(&[]);
        let cfg = super::GuestNetConfig::from_env().unwrap();
        assert_eq!(cfg.dns, ["1.1.1.1", "8.8.8.8"]);
        assert_eq!(cfg.mirror, None);
        assert_eq!(cfg.ca, None);
        let text = cfg.to_file_contents();
        let back = super::GuestNetConfig::from_file_contents(&text).unwrap();
        assert_eq!(back, cfg);
    }

    #[test]
    fn guest_net_set_replaces_and_empty_fails() {
        let _env = EnvRestore::set(&[("K7D_GUEST_DNS", "9.9.9.9, 2001:4860:4860::8888")]);
        let cfg = super::GuestNetConfig::from_env().unwrap();
        assert_eq!(cfg.dns, ["9.9.9.9", "2001:4860:4860::8888"]);
        drop(_env);

        for (key, value) in [
            ("K7D_GUEST_DNS", ""),
            ("K7D_GUEST_DNS", "   "),
            ("K7D_GUEST_DNS", "127.0.0.1"),
            ("K7D_GUEST_DNS", "0.0.0.0"),
            ("K7D_GUEST_DNS", "224.0.0.1"),
            ("K7D_GUEST_DNS", "::0"),
            ("K7D_GUEST_DNS", "0::1"),
            ("K7D_GUEST_DNS", "ff02::1"),
            ("K7D_GUEST_DNS", "1:2:3:4:5:6:7:8:9"),
            ("K7D_GUEST_DNS", "not-an-ip"),
            ("K7D_GUEST_DNS", "1.1.1.1,,8.8.8.8"),
            ("K7D_GUEST_MIRROR", ""),
            ("K7D_GUEST_MIRROR", "ftp://mirror.example/ubuntu"),
            ("K7D_GUEST_MIRROR", "https://mirror.example/ubuntu&x"),
            ("K7D_GUEST_CA", ""),
            ("K7D_GUEST_CA", "relative.crt"),
        ] {
            let _env = EnvRestore::set(&[(key, value)]);
            let err = super::GuestNetConfig::from_env().expect_err(key);
            assert!(
                err.contains("empty")
                    || err.contains("not")
                    || err.contains("usable")
                    || err.contains("absolute")
                    || err.contains("http"),
                "{key}={value:?} -> {err}"
            );
        }
    }

    #[test]
    fn guest_net_file_has_no_silent_default() {
        let err =
            super::GuestNetConfig::from_file_contents("mirror=https://mirror.example/ubuntu\n")
                .unwrap_err();
        assert!(err.contains("no dns"), "{err}");
        let err = super::GuestNetConfig::from_file_contents("dns=\n").unwrap_err();
        assert!(err.contains("empty"), "{err}");
        let cfg = super::GuestNetConfig::from_file_contents(
            "dns=9.9.9.9\nmirror=https://mirror.example/ubuntu\nca=/etc/ssl/corp.crt\n",
        )
        .unwrap();
        assert_eq!(cfg.dns, ["9.9.9.9"]);
        assert_eq!(cfg.mirror.as_deref(), Some("https://mirror.example/ubuntu"));
        assert_eq!(
            cfg.ca.as_deref(),
            Some(std::path::Path::new("/etc/ssl/corp.crt"))
        );
    }

    #[test]
    fn guest_net_publish_roundtrip() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("k7d-guest-net-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ca = dir.join("ca.crt");
        std::fs::write(&ca, b"test-ca\n").unwrap();
        let ca_s = ca.to_string_lossy().into_owned();
        let dest = dir.join("guest-net");
        let _env = EnvRestore::set(&[
            ("K7D_GUEST_DNS", "9.9.9.9"),
            ("K7D_GUEST_MIRROR", "https://mirror.example/ubuntu"),
            ("K7D_GUEST_CA", &ca_s),
        ]);
        let cfg = super::GuestNetConfig::publish(&dest).unwrap();
        let back = super::GuestNetConfig::from_file(&dest).unwrap();
        assert_eq!(back, cfg);
        let mode = std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn print_guest_net(pairs: &[(&str, &str)]) -> std::process::Output {
        let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../guest/ubuntu/build-node-image.sh");
        // `env -u` clears a setting before a later `KEY=value` replaces it.
        let mut cmd = crate::spawner::command("env");
        for key in ["K7D_GUEST_DNS", "K7D_GUEST_MIRROR", "K7D_GUEST_CA"] {
            cmd.arg("-u").arg(key);
        }
        for (key, value) in pairs {
            cmd.arg(format!("{key}={value}"));
        }
        cmd.arg("bash").arg(&script).arg("--print-guest-net");
        cmd.output().expect("run build-node-image.sh")
    }

    #[test]
    fn guest_net_script_unset_keeps_public_resolvers() {
        let out = print_guest_net(&[]);
        let stdout = String::from_utf8(out.stdout).unwrap();
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(out.status.success(), "{stderr}\n{stdout}");
        assert!(stdout.contains("nameserver 1.1.1.1\n"), "{stdout}");
        assert!(stdout.contains("nameserver 8.8.8.8\n"), "{stdout}");
        assert!(stdout.contains("mirror=-\n"), "{stdout}");
        assert!(stdout.contains("ca=-\n"), "{stdout}");
    }

    #[test]
    fn guest_net_script_set_replaces_and_empty_fails() {
        let out = print_guest_net(&[("K7D_GUEST_DNS", "9.9.9.9")]);
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(stdout.starts_with("nameserver 9.9.9.9\n"), "{stdout}");
        assert!(!stdout.contains("1.1.1.1"), "{stdout}");

        let out = print_guest_net(&[("K7D_GUEST_DNS", "2001:4860:4860::8888")]);
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            stdout.starts_with("nameserver 2001:4860:4860::8888\n"),
            "{stdout}"
        );

        let out = print_guest_net(&[("K7D_GUEST_MIRROR", "https://mirror.example/ubuntu")]);
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            stdout.contains("mirror=https://mirror.example/ubuntu\n"),
            "{stdout}"
        );
        assert!(stdout.contains("nameserver 1.1.1.1\n"), "{stdout}");

        let dir = std::env::temp_dir().join(format!("k7d-guest-ca-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ca = dir.join("ca.crt");
        std::fs::write(&ca, b"bundle\n").unwrap();
        let ca_s = ca.to_string_lossy().into_owned();
        let out = print_guest_net(&[("K7D_GUEST_CA", &ca_s)]);
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            stdout.contains(&format!("ca={}\n", ca.display())),
            "{stdout}"
        );
        let _ = std::fs::remove_dir_all(&dir);

        for pairs in [
            &[("K7D_GUEST_DNS", "")][..],
            &[("K7D_GUEST_MIRROR", "")],
            &[("K7D_GUEST_CA", "")],
            &[("K7D_GUEST_CA", "/no/such/k7d-ca.crt")],
            &[("K7D_GUEST_DNS", "127.0.0.1")],
            &[("K7D_GUEST_DNS", "::1")],
            &[("K7D_GUEST_DNS", "::0")],
            &[("K7D_GUEST_DNS", "0::1")],
            &[("K7D_GUEST_DNS", "ff02::1")],
            &[("K7D_GUEST_DNS", "1:2:3:4:5:6:7:8:9")],
        ] {
            let out = print_guest_net(pairs);
            let stderr = String::from_utf8(out.stderr).unwrap();
            assert!(!out.status.success(), "{pairs:?} succeeded: {stderr}");
            assert!(!stderr.is_empty(), "{pairs:?}");
        }
    }
}
