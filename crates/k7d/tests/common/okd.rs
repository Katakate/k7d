//! Single-node OKD 4.22 (CentOS Stream CoreOS 10, public `quay.io/okd`
//! images, no pull secret), shared by the native (`test_okd_sno.rs`)
//! and Firecracker (`test_fc_okd_sno.rs`) runs: pinned artifacts, the
//! bootstrap-in-place Ignition patched for a firmware-less VMM, and the
//! host-side `oc` poll. Only the VMM and its kargs differ between them.

use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde_json::{json, Value};

use super::coreos::{base64, fetch, heartbeat_unit_every, ignition, probe_script, unit};

pub const CACHE_DIR: &str = "/var/cache/k7d-okd";

/// OKD release: installer and client from the project's GitHub
/// releases (open source, no Red Hat account), payload on `quay.io/okd`.
pub const OKD_RELEASE: &str = "4.22.0-okd-scos.9";
const OKD_MIRROR: &str = "https://github.com/okd-project/okd/releases/download/4.22.0-okd-scos.9";
pub const INSTALLER: (&str, &str) = (
    "openshift-install-linux-4.22.0-okd-scos.9.tar.gz",
    "97d3aa143f6f9f06a5657ca49a9252a57267d09e34f34b6779e7d30413042974",
);
pub const CLIENT: (&str, &str) = (
    "openshift-client-linux-4.22.0-okd-scos.9.tar.gz",
    "388fd080e2006fb1277ff0d37a16172fa084bd90d1caf120e056eb8d72850bc9",
);

/// The machine OS that release's `stream.json` points at: CentOS
/// Stream CoreOS 10.0.20251103-0, live PXE artifacts.
pub const SCOS_MIRROR: &str =
    "https://rhcos.mirror.openshift.com/art/storage/prod/streams/c10s/builds/10.0.20251103-0/x86_64";
pub const KERNEL: (&str, &str) = (
    "scos-10.0.20251103-0-live-kernel.x86_64",
    "8e179034e341e611bb806f63749053f1956d4afcf57c38f9ef336a3419376921",
);
pub const INITRAMFS: (&str, &str) = (
    "scos-10.0.20251103-0-live-initramfs.x86_64.img",
    "e3e7db3e3c866bb42a21e9e55f1d240a29aa63413fcfd8ce62c63eba74f156f8",
);
pub const ROOTFS: (&str, &str) = (
    "scos-10.0.20251103-0-live-rootfs.x86_64.img",
    "839292fe670cfadfb07a46caa0905138d48ead3938176fed91303e54855573be",
);

/// OKD's single-node floor: 8 vCPUs, 16 GiB, 120 GiB. The disk is
/// sparse; the install and the node image write ~15 GiB of it.
pub const VCPUS: u32 = 8;
pub const MEMORY_MB: u64 = 16 * 1024;
pub const DISK_BYTES: u64 = 120 << 30;

pub const CLUSTER: &str = "okd";
pub const DOMAIN: &str = "k7d.test";
pub const HOSTNAME: &str = "okd";
/// `{"auths":{"fake":{"auth":"aWQ6cGFzcwo="}}}` — OKD's documented
/// placeholder; the installer insists on the field, no registry sees it.
const PULL_SECRET: &str = r#"{\"auths\":{\"fake\":{\"auth\":\"aWQ6cGFzcwo=\"}}}"#;

/// The live boot carries an 850 MiB initrd and pulls the node image
/// before the probe runs; about 90 s of guest time on the Ryzen 5 node.
pub const BOOT_CEILING: Duration = Duration::from_secs(900);
/// Bootstrap: pull the release payload and the node image, run the
/// bootstrap control plane, install to disk.
pub const BOOTSTRAP_CEILING: Duration = Duration::from_secs(60 * 60);
/// From the first boot off the disk to node `Ready` + a running pod,
/// across however many reboots the node gives itself.
pub const CLUSTER_CEILING: Duration = Duration::from_secs(60 * 60);
pub const MAX_DISK_BOOTS: usize = 6;

pub fn gateway() -> Ipv4Addr {
    Ipv4Addr::new(10, 200, 0, 1)
}

/// The static address and resolver every OKD boot needs (nothing on
/// the bridge hands those out), after the VMM-specific `vmm_kargs`.
///
/// `systemd.mask=serial-getty@ttyS0.service` is applied on every boot,
/// including the installed BLS entry. The probe MachineConfig also
/// masks that unit, but bootkube could not create it until late in the
/// live install, and the rebased disk boot was the one that lost its
/// heartbeat. The kernel command line does not depend on that render.
pub fn kargs(vmm_kargs: &str, guest_ip: Ipv4Addr) -> String {
    format!(
        "console=ttyS0,115200 systemd.mask=serial-getty@ttyS0.service {vmm_kargs} net.ifnames=0 \
         ip={guest_ip}::{}:255.255.255.0:{HOSTNAME}:eth0:none nameserver=1.1.1.1",
        gateway()
    )
}

/// Unpack `binary` from the release tarball into the cache once.
pub fn okd_binary(tarball: (&str, &str), binary: &str) -> PathBuf {
    let dest = Path::new(CACHE_DIR).join(binary);
    let archive = fetch(CACHE_DIR, OKD_MIRROR, tarball);
    if !dest.is_file() {
        let status = Command::new("tar")
            .args(["xzf"])
            .arg(&archive)
            .args(["-C", CACHE_DIR, binary])
            .status()
            .expect("run tar");
        assert!(status.success(), "unpack {binary} from {}", tarball.0);
    }
    dest
}

pub fn run(cmd: &mut Command) -> String {
    let out = cmd
        .output()
        .unwrap_or_else(|e| panic!("spawn {cmd:?}: {e}"));
    assert!(
        out.status.success(),
        "{cmd:?} failed\n--- stdout ---\n{}\n--- stderr ---\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Decode an Ignition `data:` URL (base64 or percent-encoded).
fn data_url_decode(src: &str) -> Vec<u8> {
    let (meta, body) = src
        .strip_prefix("data:")
        .and_then(|s| s.split_once(','))
        .unwrap_or_else(|| panic!("not a data URL: {src}"));
    if meta.ends_with(";base64") {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = Vec::with_capacity(body.len() / 4 * 3);
        let mut acc = 0u32;
        let mut bits = 0;
        for c in body.bytes().filter(|c| *c != b'=') {
            let v = T.iter().position(|t| *t == c).expect("base64 alphabet") as u32;
            acc = (acc << 6) | v;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((acc >> bits) as u8);
            }
        }
        out
    } else {
        let b = body.as_bytes();
        let mut out = Vec::with_capacity(b.len());
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'%' && i + 2 < b.len() {
                let hex = std::str::from_utf8(&b[i + 1..i + 3]).expect("utf8");
                out.push(u8::from_str_radix(hex, 16).expect("percent escape"));
                i += 3;
            } else {
                out.push(b[i]);
                i += 1;
            }
        }
        out
    }
}

fn data_url(contents: &str) -> String {
    format!(
        "data:text/plain;charset=utf-8;base64,{}",
        base64(contents.as_bytes())
    )
}

/// Name resolution the cluster needs and this bridge does not offer:
/// `api.` and `api-int.` are the node itself.
fn hosts_file(guest_ip: Ipv4Addr) -> Value {
    json!({
        "path": "/etc/hosts",
        "overwrite": true,
        "mode": 420,
        "contents": {"source": data_url(&format!(
            "127.0.0.1 localhost localhost.localdomain\n::1 localhost\n\
             {guest_ip} api.{CLUSTER}.{DOMAIN} api-int.{CLUSTER}.{DOMAIN} {HOSTNAME}\n"
        ))}
    })
}

/// Units merged into both Ignition configs: no agetty on the probe
/// console, the PCI probe, a heartbeat, and a journal tail of the
/// services that carry the install forward.
fn probe_units(services: &str) -> Vec<Value> {
    let units = ignition(&[
        unit("k7d-probe.service", &probe_script(gateway(), "")),
        heartbeat_unit_every(10),
        unit(
            "k7d-progress.service",
            &format!("journalctl -f -o short-monotonic --no-hostname -u {services}"),
        ),
    ]);
    let mut v: Value = serde_json::from_str(&units).expect("units json");
    v["systemd"]["units"]
        .as_array_mut()
        .expect("units array")
        .clone()
}

/// A MachineConfig for the installed node: the same probe, plus
/// `/etc/hosts`. This is how the config reaches `master.ign`, which
/// bootkube renders on the live system from the manifests.
fn probe_machine_config(guest_ip: Ipv4Addr) -> Value {
    json!({
        "apiVersion": "machineconfiguration.openshift.io/v1",
        "kind": "MachineConfig",
        "metadata": {
            "name": "99-master-k7d-probe",
            "labels": {"machineconfiguration.openshift.io/role": "master"}
        },
        "spec": {"config": {
            "ignition": {"version": "3.2.0"},
            "storage": {"files": [hosts_file(guest_ip)]},
            "systemd": {"units": probe_units(
                "bootstrap-in-place-post-reboot.service -u node-image-pull.service \
                 -u crio.service"
            )}
        }}
    })
}

/// `openshift-install` end to end: install-config, manifests plus our
/// MachineConfig, the bootstrap-in-place Ignition. Returns that config
/// (with `kargs` persisted into the installed BLS entry) and the admin
/// kubeconfig.
pub fn generate_ignition(
    installer: &Path,
    dir: &Path,
    guest_ip: Ipv4Addr,
    kargs: &str,
) -> (Vec<u8>, PathBuf) {
    fs::create_dir_all(dir).expect("install dir");
    fs::write(
        dir.join("install-config.yaml"),
        format!(
            "apiVersion: v1\nbaseDomain: {DOMAIN}\nmetadata:\n  name: {CLUSTER}\n\
             compute:\n- name: worker\n  replicas: 0\n\
             controlPlane:\n  name: master\n  replicas: 1\n\
             networking:\n  clusterNetwork:\n  - cidr: 10.128.0.0/14\n    hostPrefix: 23\n  \
             machineNetwork:\n  - cidr: 10.200.0.0/24\n  networkType: OVNKubernetes\n  \
             serviceNetwork:\n  - 172.30.0.0/16\n\
             platform:\n  none: {{}}\n\
             bootstrapInPlace:\n  installationDisk: /dev/vda\n\
             pullSecret: \"{PULL_SECRET}\"\n"
        ),
    )
    .expect("write install-config");
    run(Command::new(installer)
        .args(["create", "manifests", "--dir"])
        .arg(dir));
    fs::write(
        dir.join("openshift/99-master-k7d-probe.yaml"),
        serde_json::to_string_pretty(&probe_machine_config(guest_ip)).expect("mc json"),
    )
    .expect("write machineconfig");
    run(Command::new(installer)
        .args(["create", "single-node-ignition-config", "--dir"])
        .arg(dir));

    let mut ign: Value = serde_json::from_slice(
        &fs::read(dir.join("bootstrap-in-place-for-live-iso.ign")).expect("read bip ignition"),
    )
    .expect("bip ignition json");
    // The installer's install-to-disk writes the live image's defaults
    // to the BLS entry; this VMM needs its own kargs there, and `-n`
    // keeps the live network config on top.
    let files = ign["storage"]["files"]
        .as_array_mut()
        .expect("storage.files");
    let script = files
        .iter_mut()
        .find(|f| f["path"] == "/usr/local/bin/install-to-disk.sh")
        .expect("install-to-disk.sh in the bip ignition");
    let text = String::from_utf8(data_url_decode(
        script["contents"]["source"].as_str().expect("source"),
    ))
    .expect("script utf8");
    let needle = "coreos-installer install -n -i /opt/openshift/master.ign /dev/vda";
    assert!(
        text.contains(needle),
        "install-to-disk.sh changed shape:\n{text}"
    );
    let extra = kargs
        .split_whitespace()
        .fold(String::new(), |s, k| s + " --append-karg " + k);
    script["contents"]["source"] =
        Value::String(data_url(&text.replace(needle, &format!("{needle}{extra}"))));
    files.push(hosts_file(guest_ip));
    ign["systemd"]["units"]
        .as_array_mut()
        .expect("systemd.units")
        .extend(probe_units(
            "release-image.service -u node-image-pull.service -u bootkube.service \
             -u install-to-disk.service",
        ));
    (
        serde_json::to_vec(&ign).expect("serialize ignition"),
        dir.join("auth/kubeconfig"),
    )
}

/// `oc` against the guest's API from wherever the bridge lives, with
/// the installer's admin kubeconfig. The server name on the cert is
/// `api.<cluster>.<domain>`, which only `/etc/hosts` in the guest knows.
pub struct Api<'a> {
    pub client: &'a Path,
    pub kubeconfig: PathBuf,
    pub netns: Option<PathBuf>,
    pub guest_ip: Ipv4Addr,
}

pub fn oc(api: &Api, args: &[&str]) -> Result<String, String> {
    let client = api.client;
    let mut cmd = match &api.netns {
        Some(ns) => {
            let mut c = Command::new("nsenter");
            c.arg(format!("--net={}", ns.display())).arg(client);
            c
        }
        None => Command::new(client),
    };
    cmd.arg("--kubeconfig")
        .arg(&api.kubeconfig)
        .arg(format!("--server=https://{}:6443", api.guest_ip))
        .arg(format!("--tls-server-name=api.{CLUSTER}.{DOMAIN}"))
        .arg("--request-timeout=20s")
        .args(args);
    let out = cmd.output().map_err(|e| format!("spawn oc: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// `Ready` node plus the running pods, once the API answers.
pub fn cluster_state(api: &Api) -> Result<(bool, Vec<String>), String> {
    let ready = oc(
        api,
        &[
            "get",
            "nodes",
            "-o",
            r#"jsonpath={range .items[*]}{.metadata.name} {.status.conditions[?(@.type=="Ready")].status}{"\n"}{end}"#,
        ],
    )?;
    let pods = oc(
        api,
        &[
            "get",
            "pods",
            "-A",
            "--field-selector=status.phase=Running",
            "--no-headers",
        ],
    )?;
    let node_ready = ready.lines().any(|l| l == format!("{HOSTNAME} True"));
    Ok((node_ready, pods.lines().map(str::to_string).collect()))
}

/// The bootstrap's progress lines out of the live console.
pub fn bootstrap_progress(out: &str) -> String {
    out.lines()
        .filter(|l| {
            l.contains("install-to-disk.sh[")
                || l.contains("bootkube.sh[")
                || l.contains("release-image.sh[")
        })
        .collect::<Vec<_>>()
        .join("\n")
}
