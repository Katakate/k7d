//! Dockerd, Kathará, and Batfish in `k7-fc` pods on
//! single-node OKD 4.22 (CRI-O), admitted as a non-admin user.
//!
//! Not part of `make check` (`test = false` in `Cargo.toml`). The guest
//! is the QEMU VM from the 0.10.0 proof (`/var/lib/okd-crio/okd.qcow2`,
//! stock hypervisor, nested KVM). `make test-crio-okd` runs this file.
//! There is no `#[ignore]`.
//!
//! `K7_CRIO_TGZ` installs that tarball. Otherwise `K7_CRIO_URL` is
//! fetched (default: the public v0.10.0 release). `K7_CRIO_LABEL` is
//! the release column (default `v0.10.0`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const OKD_DIR: &str = "/var/lib/okd-crio";
const DISK: &str = "/var/lib/okd-crio/okd.qcow2";
const OC_BIN: &str = "/var/cache/k7d-okd/oc";
const SSH_KEY: &str = "/var/lib/okd-crio/id_ed25519";
const NS: &str = "k7-crio-docker";
const TENANT: &str = "k7tenant";
const TENANT_PASS: &str = "k7tenant-crio";
const SETUP: &str = "qemu-nested-kvm";
const V010_URL: &str =
    "https://github.com/Katakate/k7d/releases/download/v0.10.0/k7d-v0.10.0-x86_64-linux.tar.gz";
const V010_SHA256: &str = "d2a43accf014160515b43a3d545feffffb25197a8644addb95d9264f15d66f8b";

const ALPINE: &str =
    "docker.io/library/alpine:3.20@sha256:c64c687cbea9300178b30c95835354e34c4e4febc4badfe27102879de0483b5e";
const DOCKER_CLI: &str = "docker.io/library/docker:27.4.1-cli@sha256:14fb2045b284b7c1267be8cf2cddc04ed69dbd03bd38f11964787f3409c3d872";
const PYTHON: &str = "docker.io/library/python:3.12.8-slim@sha256:8859bd6ca943079262c27e38b7119cdacede77c463139a15651dd340087a6cc9";
const FRR: &str =
    "docker.io/kathara/frr:10@sha256:4a5c569b087e2ec8a44e44bee294b1ea588d7403da42492b1502cce0358fece6";
const KATHARA_BASE: &str = "docker.io/kathara/base:latest@sha256:50dd2170572c47ea44d3c5d87733c69d264aa97b3fca4c41e835117dd4410f00";
const BATFISH: &str = "docker.io/batfish/allinone:latest@sha256:a8abaa304b22c13024e426ca1bdf158d0be258af44a5b538fb8f9ef74ac9d58f";
const KATHARA_PIP: &str = "3.8.4";
const PYBATFISH: &str = "2026.9.17.3748";

/// Installed after `pip install kathara`. See `a2`.
const KATHARA_WRAP: &str = r#"python3 - << 'PY'
import os, stat
src = r'''#!/usr/bin/env python3
import os, pwd, runpy, site, sys
real = pwd.getpwuid
def fake(u, real=real):
    try:
        return real(u)
    except KeyError:
        return pwd.struct_passwd(("k7", "x", u, os.getgid(), "", os.environ.get("HOME", "/tmp"), "/bin/sh"))
pwd.getpwuid = fake
path = os.path.join(site.getusersitepackages(), "kathara.py")
sys.argv[0] = "kathara"
runpy.run_path(path, run_name="__main__")
'''
bindir = os.path.join(os.environ.get("HOME", "/tmp"), ".local", "bin")
os.makedirs(bindir, exist_ok=True)
path = os.path.join(bindir, "kathara")
with open(path, "w") as f:
    f.write(src)
os.chmod(path, stat.S_IRWXU)
PY
touch /tmp/kathara-ready
sleep infinity
"#;
const BATFISH_EXAMPLE_TAG: &str = "v2026.08.27";
/// `nodeProperties()` on this tag's example snapshot. Thirteen of the
/// rows are routers; `host1` and `host2` are nodes too.
const EXAMPLE_DEVICES: usize = 15;

fn env_nonempty(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|s| !s.is_empty())
}

fn label() -> String {
    env_nonempty("K7_CRIO_LABEL").unwrap_or_else(|| "v0.10.0".into())
}

fn run(bin: &str, args: &[&str]) -> Output {
    Command::new(bin)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("{bin} {}: {e}", args.join(" ")))
}

fn output_text(out: &Output) -> String {
    format!(
        "status {}\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn must(out: Output, what: &str) -> String {
    assert!(out.status.success(), "{what} failed\n{}", output_text(&out));
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn oc(kubeconfig: &Path, args: &[&str]) -> Output {
    let kc = kubeconfig.to_str().expect("kubeconfig path");
    let mut full = vec![
        "--kubeconfig",
        kc,
        "--server=https://127.0.0.1:16443",
        "--tls-server-name=api.okd.k7d.test",
    ];
    full.extend_from_slice(args);
    run(OC_BIN, &full)
}

fn oc_ok(kubeconfig: &Path, args: &[&str]) -> String {
    let out = oc(kubeconfig, args);
    must(out, &format!("oc {}", args.join(" ")))
}

fn oc_apply(kubeconfig: &Path, yaml: &str) {
    let kc = kubeconfig.to_str().expect("kubeconfig path");
    let mut child = Command::new(OC_BIN)
        .args([
            "--kubeconfig",
            kc,
            "--server=https://127.0.0.1:16443",
            "--tls-server-name=api.okd.k7d.test",
            "apply",
            "-f",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("oc apply");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(yaml.as_bytes())
        .expect("write yaml");
    let out = child.wait_with_output().expect("oc apply wait");
    must(out, "oc apply");
}

fn node_sh(script: &str) -> Output {
    let mut child = Command::new("ssh")
        .args([
            "-i",
            SSH_KEY,
            "-p",
            "2222",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "LogLevel=ERROR",
            "-o",
            "ConnectTimeout=15",
            "core@127.0.0.1",
            "sudo",
            "bash",
            "-s",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("ssh to OKD node");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(script.as_bytes())
        .expect("ssh script");
    child.wait_with_output().expect("ssh wait")
}

fn node_ok(script: &str) -> String {
    must(node_sh(script), "ssh on the OKD node")
}

fn scp_to_node(src: &Path, dest: &str) {
    let out = run(
        "scp",
        &[
            "-i",
            SSH_KEY,
            "-P",
            "2222",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "LogLevel=ERROR",
            src.to_str().expect("path"),
            &format!("core@127.0.0.1:{dest}"),
        ],
    );
    must(out, "scp to OKD node");
}

fn qemu_running() -> bool {
    let out = run("ps", &["-eo", "args"]);
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .any(|l| l.contains("qemu-system-x86_64") && l.contains("-name okd-crio"))
}

fn ensure_qemu() {
    assert!(
        Path::new(DISK).is_file(),
        "OKD disk {DISK} is missing; the 0.10.0 proof disk is required"
    );
    if qemu_running() {
        eprintln!("okd-crio qemu is already running; not starting a second VM");
        return;
    }
    eprintln!("booting the 0.10.0 OKD disk (48 GiB, 12 vCPU, nested KVM)");
    // The node's k7-vmm-reaper kills any qemu whose parent is init.
    // A nohup shell stays the parent, so the VM survives the reaper
    // and this process exiting.
    let script = format!(
        r#"#!/bin/bash
exec qemu-system-x86_64 -name okd-crio -machine q35,accel=kvm -cpu host -smp 12 -m 49152 \
  -drive file={DISK},if=virtio,cache=unsafe,discard=unmap \
  -netdev user,id=n0,net=10.0.2.0/24,host=10.0.2.2,dns=10.0.2.3,hostfwd=tcp:127.0.0.1:16443-:6443,hostfwd=tcp:127.0.0.1:2222-:22 \
  -device virtio-net-pci,netdev=n0 -display none \
  -serial file:{OKD_DIR}/serial-disk-crio.log
"#
    );
    fs::write(format!("{OKD_DIR}/run-crio.sh"), script).expect("write run-crio.sh");
    let out = Command::new("bash")
        .args([
            "-c",
            &format!(
                "chmod 755 {OKD_DIR}/run-crio.sh; nohup bash -c '{OKD_DIR}/run-crio.sh >>{OKD_DIR}/qemu-crio.out 2>&1' >/dev/null 2>&1 & echo $!"
            ),
        ])
        .output()
        .expect("start qemu holder");
    assert!(
        out.status.success(),
        "qemu holder failed\n{}",
        output_text(&out)
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline && !qemu_running() {
        thread::sleep(Duration::from_millis(200));
    }
    assert!(qemu_running(), "qemu okd-crio did not stay up");
}

fn ensure_registry_proxy() {
    let path = format!("{OKD_DIR}/connect-proxy.py");
    fs::write(&path, CONNECT_PROXY).expect("write connect proxy");
    scp_to_node(Path::new(&path), "/tmp/connect-proxy.py");
    // Pod-network TLS to the public internet times out on this
    // user-net disk. HTTP to the node does not, and the node can do
    // TLS, so dockerd pulls through a CONNECT proxy here.
    let script = r#"
set -euo pipefail
if ss -ltn | grep -q ':8888 '; then
  echo proxy-already
  exit 0
fi
cp /tmp/connect-proxy.py /var/tmp/connect-proxy.py
setsid python3 /var/tmp/connect-proxy.py >/var/tmp/connect-proxy.log 2>&1 </dev/null &
for _ in 1 2 3 4 5 6 7 8 9 10; do
  if ss -ltn | grep -q ':8888 '; then
    echo proxy-up
    exit 0
  fi
  sleep 0.2
done
echo proxy-down >&2
cat /var/tmp/connect-proxy.log >&2 || true
exit 1
"#;
    eprintln!("{}", node_ok(script));
}

const CONNECT_PROXY: &str = r#"
import select, socket, threading

def pipe(a, b):
    try:
        while True:
            ready, _, _ = select.select([a, b], [], [], 120)
            if not ready:
                return
            for src in ready:
                dst = b if src is a else a
                data = src.recv(65536)
                if not data:
                    return
                dst.sendall(data)
    except OSError:
        return

def handle(client):
    try:
        data = b""
        while b"\r\n\r\n" not in data and len(data) < 8192:
            chunk = client.recv(4096)
            if not chunk:
                return
            data += chunk
        line = data.split(b"\r\n", 1)[0].decode("ascii", "replace")
        parts = line.split()
        if len(parts) < 2 or parts[0] != "CONNECT":
            client.sendall(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
            return
        host, port = parts[1].rsplit(":", 1)
        upstream = socket.create_connection((host, int(port)), 30)
        client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        pipe(client, upstream)
        upstream.close()
    except OSError:
        pass
    finally:
        client.close()

srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", 8888))
srv.listen(64)
while True:
    conn, _ = srv.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
"#;

fn wait_ssh_and_api(admin: &Path) {
    let deadline = Instant::now() + Duration::from_secs(25 * 60);
    let mut ssh_ok = false;
    while Instant::now() < deadline {
        if !ssh_ok && node_sh("true").status.success() {
            ssh_ok = true;
            eprintln!("OKD ssh is up");
        }
        if ssh_ok {
            let out = oc(admin, &["get", "nodes", "--no-headers"]);
            let text = String::from_utf8_lossy(&out.stdout);
            if out.status.success() && text.contains(" Ready") {
                eprintln!("OKD node is Ready\n{text}");
                return;
            }
        }
        thread::sleep(Duration::from_secs(10));
    }
    panic!("OKD API was not Ready within 25 min");
}

fn sha256_file(path: &Path) -> String {
    let out = run("sha256sum", &[path.to_str().expect("path")]);
    let text = must(out, "sha256sum");
    text.split_whitespace().next().expect("sha256").to_string()
}

fn ensure_tarball() -> PathBuf {
    if let Some(p) = env_nonempty("K7_CRIO_TGZ") {
        let path = PathBuf::from(p);
        assert!(path.is_file(), "K7_CRIO_TGZ {} is missing", path.display());
        return path;
    }
    let url = env_nonempty("K7_CRIO_URL").unwrap_or_else(|| V010_URL.into());
    let dest = PathBuf::from(format!("{OKD_DIR}/k7d-crio-payload.tar.gz"));
    if url == V010_URL && dest.is_file() && sha256_file(&dest) == V010_SHA256 {
        eprintln!("using cached {}", dest.display());
        return dest;
    }
    eprintln!("fetching {url}");
    let out = run(
        "curl",
        &["-fL", "--retry", "3", "-o", dest.to_str().unwrap(), &url],
    );
    must(out, "curl release tarball");
    if url == V010_URL {
        let got = sha256_file(&dest);
        assert_eq!(got, V010_SHA256, "v0.10.0 tarball sha256");
    }
    dest
}

fn install_k7d(tarball: &Path) {
    scp_to_node(tarball, "/tmp/k7d-crio.tgz");
    // The tarball's unit still has RuntimeDirectory=. The workspace
    // unit does not. Install that unit, or the guest's second
    // `systemctl restart` dies 233/RUNTIME_DIRECTORY (SELinux).
    let root = Path::new("/root/k7d/packaging");
    let unit = root.join("k7d.service.in");
    let installer = root.join("install.sh");
    assert!(unit.is_file(), "missing {}", unit.display());
    assert!(installer.is_file(), "missing {}", installer.display());
    scp_to_node(&unit, "/tmp/k7d.service.in");
    scp_to_node(&installer, "/tmp/k7d-install.sh");
    let script = r#"
set -euo pipefail
rm -rf /tmp/k7d-crio
mkdir -p /tmp/k7d-crio
tar -xzf /tmp/k7d-crio.tgz -C /tmp/k7d-crio --strip-components=1
cp /tmp/k7d.service.in /tmp/k7d-crio/k7d.service.in
cp /tmp/k7d-install.sh /tmp/k7d-crio/install.sh
chmod 755 /tmp/k7d-crio/install.sh
/tmp/k7d-crio/install.sh --with-crio
# v0.10.0 install.sh does not restorecon. CRI-O on SCOS refuses a
# shim whose label is still the staging context. Main's install.sh
# does this itself; running it again is idempotent.
if command -v restorecon >/dev/null 2>&1; then
  restorecon -v \
    /usr/local/bin/k7d \
    /usr/local/bin/containerd-shim-k7-v1 \
    /usr/local/bin/containerd-shim-k7-v2 \
    /usr/local/share/k7d/vmlinux \
    /usr/local/share/k7d/initramfs.cpio.gz \
    /opt/k7d/runc.amd64 || true
  systemctl restart crio
fi
# A truncated extract leaves this script at 0 bytes. bash then
# treats the empty file as a successful script, and systemd reports
# 203/EXEC (Exec format error) and hits the start limit.
bytes=$(wc -c < /usr/local/libexec/k7d-mount-disks)
echo "k7d-mount-disks bytes=$bytes"
test "$bytes" -gt 1000
modprobe kvm_amd || modprobe kvm_intel
test -c /dev/kvm
grep -q '^RuntimeDirectory=' /etc/systemd/system/k7d.service && {
  echo "installed unit still has RuntimeDirectory=" >&2
  exit 1
}
systemctl reset-failed k7d || true
systemctl restart k7d
/usr/local/bin/k7d --version
systemctl is-active k7d
systemctl is-active crio
"#;
    let text = node_ok(script);
    eprintln!("{text}");
}

fn ensure_htpasswd() {
    if Command::new("htpasswd").arg("-h").output().is_err() {
        let out = run("apt-get", &["install", "-y", "apache2-utils"]);
        must(out, "apt-get install apache2-utils");
    }
}

fn admin_kc() -> PathBuf {
    PathBuf::from(format!("{OKD_DIR}/install/auth/kubeconfig"))
}

fn tenant_kc() -> PathBuf {
    PathBuf::from(format!("{OKD_DIR}/tenant.kubeconfig"))
}

/// The proof forwards only 6443 and 22. `oc login` then follows
/// `https://oauth-openshift.apps.okd.k7d.test` (port 443), which the
/// host cannot resolve and QEMU does not forward. Inside the cluster
/// that name did not resolve either, so the authentication operator
/// stayed degraded and never mounted the htpasswd file.
fn ensure_oauth_client(admin: &Path) {
    let hosts = fs::read_to_string("/etc/hosts").unwrap_or_default();
    if !hosts.contains("oauth-openshift.apps.okd.k7d.test") {
        let mut f = OpenOptions::new()
            .append(true)
            .open("/etc/hosts")
            .expect("/etc/hosts");
        writeln!(f, "127.0.0.1 oauth-openshift.apps.okd.k7d.test").expect("hosts");
    }
    let listening = String::from_utf8_lossy(&run("ss", &["-lnt"]).stdout).to_string();
    if !listening.lines().any(|l| l.contains("127.0.0.1:443")) {
        let out = Command::new("ssh")
            .args([
                "-i",
                SSH_KEY,
                "-p",
                "2222",
                "-f",
                "-N",
                "-o",
                "ExitOnForwardFailure=yes",
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-o",
                "LogLevel=ERROR",
                "-L",
                "127.0.0.1:443:127.0.0.1:443",
                "core@127.0.0.1",
            ])
            .output()
            .expect("oauth tunnel");
        must(out, "forward the guest's port 443");
    }
    // 10.0.2.15 is this disk's QEMU user-net address (the node
    // InternalIP). dnsmasq answers only the apps zone.
    node_ok(
        r#"
if ! ss -lun | grep -q ':5353'; then
  nohup dnsmasq --address=/apps.okd.k7d.test/10.0.2.15 --port=5353 \
    --no-resolv --no-hosts --bind-interfaces --listen-address=10.0.2.15 \
    --pid-file=/tmp/k7-apps-dns.pid >/tmp/k7-apps-dns.log 2>&1 &
  i=0
  while [ "$i" -lt 25 ]; do
    ss -lun | grep -q ':5353' && break
    i=$((i+1))
    sleep 0.2
  done
fi
ss -lun | grep -q ':5353'
"#,
    );
    let names = oc_ok(
        admin,
        &[
            "get",
            "dns.operator.openshift.io",
            "default",
            "-o",
            "jsonpath={.spec.servers[*].name}",
        ],
    );
    if names.split_whitespace().any(|n| n == "apps") {
        return;
    }
    let raw = oc_ok(
        admin,
        &[
            "get",
            "dns.operator.openshift.io",
            "default",
            "-o",
            "jsonpath={.spec.servers}",
        ],
    );
    let patch = if raw.trim().is_empty() {
        r#"[{"op":"add","path":"/spec/servers","value":[{"name":"apps","zones":["apps.okd.k7d.test"],"forwardPlugin":{"upstreams":["10.0.2.15:5353"]}}]}]"#
    } else {
        r#"[{"op":"add","path":"/spec/servers/-","value":{"name":"apps","zones":["apps.okd.k7d.test"],"forwardPlugin":{"upstreams":["10.0.2.15:5353"]}}}]"#
    };
    oc_ok(
        admin,
        &[
            "patch",
            "dns.operator.openshift.io",
            "default",
            "--type=json",
            "-p",
            patch,
        ],
    );
    eprintln!("cluster DNS zone apps.okd.k7d.test added");
}

fn ensure_tenant(admin: &Path) -> PathBuf {
    ensure_oauth_client(admin);
    ensure_htpasswd();
    let htpasswd_path = format!("{OKD_DIR}/users.htpasswd");
    let line = must(run("htpasswd", &["-nbB", TENANT, TENANT_PASS]), "htpasswd");
    fs::write(&htpasswd_path, format!("{line}\n")).expect("htpasswd file");
    let yaml = must(
        Command::new(OC_BIN)
            .args([
                "--kubeconfig",
                admin.to_str().unwrap(),
                "--server=https://127.0.0.1:16443",
                "--tls-server-name=api.okd.k7d.test",
                "create",
                "secret",
                "generic",
                "k7tenant-htpasswd",
                &format!("--from-file=htpasswd={htpasswd_path}"),
                "-n",
                "openshift-config",
                "--dry-run=client",
                "-o",
                "yaml",
            ])
            .output()
            .expect("oc create secret"),
        "render htpasswd secret",
    );
    oc_apply(admin, &yaml);

    let names = oc_ok(
        admin,
        &[
            "get",
            "oauth",
            "cluster",
            "-o",
            "jsonpath={.spec.identityProviders[*].name}",
        ],
    );
    if !names.split_whitespace().any(|n| n == TENANT) {
        let patch = r#"{"spec":{"identityProviders":[{"name":"k7tenant","mappingMethod":"claim","type":"HTPasswd","htpasswd":{"fileData":{"name":"k7tenant-htpasswd"}}}]}}"#;
        if names.trim().is_empty() {
            oc_ok(
                admin,
                &["patch", "oauth", "cluster", "--type=merge", "-p", patch],
            );
        } else {
            let add = r#"[{"op":"add","path":"/spec/identityProviders/-","value":{"name":"k7tenant","mappingMethod":"claim","type":"HTPasswd","htpasswd":{"fileData":{"name":"k7tenant-htpasswd"}}}}]"#;
            oc_ok(
                admin,
                &["patch", "oauth", "cluster", "--type=json", "-p", add],
            );
        }
        eprintln!("oauth identity provider k7tenant added");
    }

    // `oc login` does not apply --tls-server-name, so the API cert
    // (SAN api.okd.k7d.test) does not match 127.0.0.1. Skip verify for
    // the login only. Later calls pass --tls-server-name.
    let tenant = tenant_kc();
    let deadline = Instant::now() + Duration::from_secs(8 * 60);
    while Instant::now() < deadline {
        let out = Command::new(OC_BIN)
            .args([
                "login",
                "https://127.0.0.1:16443",
                &format!("--kubeconfig={}", tenant.display()),
                "--insecure-skip-tls-verify",
                "-u",
                TENANT,
                "-p",
                TENANT_PASS,
            ])
            .output()
            .expect("oc login");
        if out.status.success() {
            eprintln!("tenant login ok");
            return tenant;
        }
        eprintln!(
            "tenant login not ready: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
        thread::sleep(Duration::from_secs(10));
    }
    panic!("tenant oc login did not succeed within 8 min");
}

fn ensure_namespace(admin: &Path) {
    let _ = oc(admin, &["create", "ns", NS]);
    oc_ok(
        admin,
        &[
            "label",
            "node",
            "--all",
            "katakate.org/k7d-ready=true",
            "--overwrite",
        ],
    );
    let yaml = r#"
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: k7-fc
handler: k7-fc
overhead:
  podFixed:
    memory: 64Mi
scheduling:
  nodeSelector:
    katakate.org/k7d-ready: "true"
"#;
    oc_apply(admin, yaml);
    oc_ok(
        admin,
        &[
            "adm",
            "policy",
            "add-role-to-user",
            "edit",
            TENANT,
            "-n",
            NS,
        ],
    );
    let who = oc_ok(
        admin,
        &[
            "get",
            "nodes",
            "-l",
            "katakate.org/k7d-ready=true",
            "--no-headers",
        ],
    );
    assert!(
        who.contains("Ready"),
        "node selector katakate.org/k7d-ready matched no Ready node:\n{who}"
    );
}

fn security_context() -> &'static str {
    r#"
  securityContext:
    runAsNonRoot: true
    seccompProfile:
      type: RuntimeDefault
"#
}

fn container_security() -> &'static str {
    r#"
    securityContext:
      runAsNonRoot: true
      allowPrivilegeEscalation: false
      capabilities:
        drop: ["ALL"]
      seccompProfile:
        type: RuntimeDefault
"#
}

fn pod_yaml(name: &str, image: &str, memory: &str, cpu: &str, disk: &str, command: &str) -> String {
    format!(
        r#"
apiVersion: v1
kind: Pod
metadata:
  name: {name}
  namespace: {NS}
  annotations:
    k7d.katakate.org/docker: "true"
    k7d.katakate.org/docker-disk: "{disk}"
    k7d.katakate.org/docker-https-proxy: "http://10.0.2.15:8888"
spec:
  runtimeClassName: k7-fc
  restartPolicy: Never
  terminationGracePeriodSeconds: 5
{sec}  containers:
  - name: app
    image: {image}
    imagePullPolicy: IfNotPresent
    command: ["sh", "-c", {command:?}]
    env:
    - name: HOME
      value: /tmp
    - name: PATH
      value: /tmp/.local/bin:/usr/local/bin:/usr/bin:/bin
    # Pod-network TLS to the public internet times out on this
    # user-net disk. pip and the Batfish snapshot download use the
    # node CONNECT proxy. 127.0.0.1 stays off it (Batfish).
    - name: http_proxy
      value: http://10.0.2.15:8888
    - name: https_proxy
      value: http://10.0.2.15:8888
    - name: no_proxy
      value: localhost,127.0.0.1
{csec}    resources:
      requests:
        memory: "{memory}"
        cpu: "{cpu}"
      limits:
        memory: "{memory}"
        cpu: "{cpu}"
"#,
        sec = security_context(),
        csec = container_security(),
    )
}

struct PodGuard {
    kc: PathBuf,
    name: String,
}

impl PodGuard {
    fn delete(&self) {
        let _ = oc(
            &self.kc,
            &[
                "delete",
                "pod",
                "-n",
                NS,
                &self.name,
                "--ignore-not-found",
                "--wait=true",
                "--timeout=180s",
                "--grace-period=5",
            ],
        );
    }
}

impl Drop for PodGuard {
    fn drop(&mut self) {
        self.delete();
    }
}

fn wait_ready(kc: &Path, name: &str, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        let phase = oc(
            kc,
            &[
                "get",
                "pod",
                "-n",
                NS,
                name,
                "-o",
                "jsonpath={.status.phase}",
            ],
        );
        let text = String::from_utf8_lossy(&phase.stdout);
        if text == "Running" {
            let ready = oc_ok(
                kc,
                &[
                    "get",
                    "pod",
                    "-n",
                    NS,
                    name,
                    "-o",
                    "jsonpath={.status.containerStatuses[0].ready}",
                ],
            );
            if ready == "true" {
                return;
            }
        }
        if text == "Failed" || Instant::now() >= deadline {
            let desc = oc(kc, &["describe", "pod", "-n", NS, name]);
            panic!(
                "pod {name} not Ready (phase {text})\n{}",
                String::from_utf8_lossy(&desc.stdout)
            );
        }
        thread::sleep(Duration::from_secs(5));
    }
}

/// Run `script` in the pod.
///
/// `oc exec -i -- sh` against this CRI-O vm runtime returned exit 0
/// and empty stdout: the shell saw a closed stdin and ran nothing.
/// `sh -c` carries the script in argv, which the exec path does deliver.
fn exec_sh(kc: &Path, pod: &str, script: &str) -> String {
    oc_ok(kc, &["exec", "-n", NS, pod, "--", "sh", "-c", script])
}

fn delete_pod(kc: &Path, name: &str) {
    let out = oc(
        kc,
        &[
            "delete",
            "pod",
            "-n",
            NS,
            name,
            "--wait=true",
            "--ignore-not-found=true",
        ],
    );
    assert!(
        out.status.success(),
        "oc delete {name} failed\n{}",
        output_text(&out)
    );
}

fn field(text: &str, key: &str) -> String {
    text.lines()
        .find_map(|l| l.strip_prefix(&format!("{key}=")))
        .unwrap_or_else(|| panic!("missing {key}= in:\n{text}"))
        .trim()
        .to_string()
}

fn scc_of(kc: &Path, pod: &str, yaml: &str) -> String {
    let scc = oc_ok(
        kc,
        &[
            "get",
            "pod",
            "-n",
            NS,
            pod,
            "-o",
            "jsonpath={.metadata.annotations.openshift\\.io/scc}",
        ],
    );
    if scc == "restricted-v2" {
        return scc;
    }
    let admin = admin_kc();
    let mut child = Command::new(OC_BIN)
        .args([
            "--kubeconfig",
            admin.to_str().unwrap(),
            "--server=https://127.0.0.1:16443",
            "--tls-server-name=api.okd.k7d.test",
            "adm",
            "policy",
            "scc-subject-review",
            "-f",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("scc-subject-review");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(yaml.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    panic!(
        "A4: pod {pod} admitted with SCC {scc:?}, not restricted-v2\n{}",
        output_text(&out)
    );
}

fn record(test: &str, wall: Duration, scc: &str, extra: &str) {
    let line = format!(
        "CRIO_RESULT\ttest={test}\trelease={}\tsetup={SETUP}\tresult=pass\twall_s={}\tscc={scc}\t{extra}",
        label(),
        wall.as_secs()
    );
    eprintln!("{line}");
    let path = format!("{OKD_DIR}/crio-results.tsv");
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .expect("results");
    writeln!(f, "{line}").expect("write results");
}

fn inventory() -> String {
    let script = r#"
set +e
echo "--fc--"
pgrep -a -x firecracker | sed 's/^[0-9]* //' | sort
pgrep -a jailer | sed 's/^[0-9]* //' | sort
echo "--disks--"
ls -1 /var/lib/k7d/disks/scratch-*-docker.img 2>/dev/null | xargs -n1 basename | sort
echo "--taps--"
{
  ip -o link
  ip -o netns list 2>/dev/null | awk '{print $1}' | while read -r ns; do
    ip -n "$ns" -o link
  done
} | awk '{gsub(/:/,"",$2); print $2}' | grep -E '^t[0-9a-f]{5}t' | sort -u
echo "--end--"
"#;
    node_ok(script)
}

fn wait_inventory_eq(before: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        let now = inventory();
        if now == *before || Instant::now() >= deadline {
            return now;
        }
        thread::sleep(Duration::from_secs(3));
    }
}

fn assert_same_host(before: &str, after: &str) {
    assert_eq!(
        before, after,
        "A1 cleanup: host VM/TAP/graph-disk inventory changed\nbefore:\n{before}\nafter:\n{after}"
    );
}

fn mem_qty(raw: &str) -> u64 {
    let s = raw.trim();
    let (num, mul): (&str, u64) = if let Some(n) = s.strip_suffix("Ki") {
        (n, 1024)
    } else if let Some(n) = s.strip_suffix("Mi") {
        (n, 1024 * 1024)
    } else if let Some(n) = s.strip_suffix("Gi") {
        (n, 1024 * 1024 * 1024)
    } else if let Some(n) = s.strip_suffix('K') {
        (n, 1000)
    } else if let Some(n) = s.strip_suffix('M') {
        (n, 1000 * 1000)
    } else if let Some(n) = s.strip_suffix('G') {
        (n, 1000 * 1000 * 1000)
    } else {
        (s, 1)
    };
    num.parse::<u64>()
        .unwrap_or_else(|_| panic!("bad memory quantity {raw}"))
        * mul
}

fn batfish_limit(admin: &Path) -> (String, u64) {
    let alloc = mem_qty(&oc_ok(
        admin,
        &[
            "get",
            "nodes",
            "-o",
            "jsonpath={.items[0].status.allocatable.memory}",
        ],
    ));
    let pods = oc(admin, &["get", "pods", "-A", "-o", "json"]);
    let json = String::from_utf8_lossy(&pods.stdout).to_string();
    fs::write("/tmp/k7-crio-pods.json", json.as_bytes()).expect("pods json");
    let sum = must(
        Command::new("python3")
            .args(["-c", PY_SUM_REQUESTS])
            .output()
            .expect("python"),
        "sum pod memory requests",
    );
    let used: u64 = sum.trim().parse().expect("used bytes");
    let want = 34 * 1024 * 1024 * 1024;
    let floor = 8 * 1024 * 1024 * 1024;
    let free = alloc
        .saturating_sub(used)
        .saturating_sub(1024 * 1024 * 1024);
    let chosen = want.min(free);
    assert!(
        chosen >= floor,
        "A3: node cannot fit 8Gi (allocatable {alloc}, requests {used}, free {free})"
    );
    let gib = chosen / (1024 * 1024 * 1024);
    (format!("{gib}Gi"), gib)
}

const PY_SUM_REQUESTS: &str = r#"
import json, re
data = json.load(open("/tmp/k7-crio-pods.json"))
def q(s):
    if not s:
        return 0
    m = re.match(r"^(\d+)(Ki|Mi|Gi|K|M|G)?$", s)
    if not m:
        raise SystemExit("bad qty " + s)
    n = int(m.group(1))
    mul = {"Ki": 1024, "Mi": 1024**2, "Gi": 1024**3, "K": 1000, "M": 1000**2, "G": 1000**3, None: 1}[m.group(2)]
    return n * mul
total = 0
for p in data["items"]:
    spec = p.get("spec") or {}
    for c in spec.get("containers") or []:
        total += q(((c.get("resources") or {}).get("requests") or {}).get("memory"))
print(total)
"#;

fn memtotal_close(kib: u64, limit_gi: u64) {
    let expect = (limit_gi * 1024 + 64) * 1024;
    let lo = expect * 95 / 100;
    let hi = expect * 105 / 100;
    assert!(
        (lo..=hi).contains(&kib),
        "guest MemTotal {kib} KiB is outside 5% of {limit_gi}Gi+64Mi ({expect} KiB)"
    );
}

fn a1(kc: &Path) {
    let started = Instant::now();
    let before = inventory();
    delete_pod(kc, "a1");
    let yaml = pod_yaml("a1", DOCKER_CLI, "4Gi", "2", "8Gi", "sleep infinity");
    oc_apply(kc, &yaml);
    let guard = PodGuard {
        kc: kc.to_path_buf(),
        name: "a1".into(),
    };
    wait_ready(kc, "a1", Duration::from_secs(15 * 60));
    let scc = scc_of(kc, "a1", &yaml);
    let meminfo = exec_sh(kc, "a1", "awk '/MemTotal:/ {print $2}' /proc/meminfo\n");
    let kib: u64 = meminfo
        .trim()
        .parse()
        .unwrap_or_else(|e| panic!("MemTotal parse {e}: {meminfo:?}"));
    memtotal_close(kib, 4);
    let script = format!(
        r#"
set -eu
deadline=$((SECONDS+180))
until docker info >/tmp/di 2>/tmp/de && grep -q 'Storage Driver: overlay2' /tmp/di; do
  if [ "$SECONDS" -ge "$deadline" ]; then echo "docker not ready"; cat /tmp/di /tmp/de; exit 1; fi
  sleep 2
done
psout=$(docker run --rm --pid host --network host {alpine} ps -o pid,ppid,comm)
echo "$psout" >/tmp/ps
ppid=$(echo "$psout" | awk '$3=="dockerd" {{print $2; exit}}')
echo "DOCKED_PPID=${{ppid:-missing}}"
echo "PID1=$(docker run --rm --pid host --network host {alpine} cat /proc/1/comm | tr -d '[:space:]')"
docker network rm t1 >/dev/null 2>&1 || true
docker network create t1 >/dev/null
i=1
while [ "$i" -le 10 ]; do
  docker run -d --name "c$i" --network t1 --network-alias "c$i" {alpine} sleep 300 >/dev/null
  i=$((i+1))
done
sleep 30
running=0
i=1
while [ "$i" -le 10 ]; do
  st=$(docker inspect -f '{{{{.State.Status}}}}' "c$i")
  if [ "$st" = running ]; then running=$((running+1)); fi
  i=$((i+1))
done
echo "RUNNING=$running"
ok=0
i=2
while [ "$i" -le 10 ]; do
  if docker exec c1 ping -c 1 -W 3 "c$i" >/dev/null 2>&1; then ok=$((ok+1)); fi
  i=$((i+1))
done
echo "PING_OK=$ok"
avail1=$(awk '/MemAvailable:/ {{print $2}}' /proc/meminfo)
docker run --rm {alpine} dd if=/dev/zero of=/big bs=1048576 count=1024 conv=fsync status=none
avail2=$(awk '/MemAvailable:/ {{print $2}}' /proc/meminfo)
echo "AVAIL_BEFORE=$avail1"
echo "AVAIL_AFTER=$avail2"
"#,
        alpine = ALPINE,
    );
    let out = exec_sh(kc, "a1", &script);
    eprintln!("{out}");
    assert_eq!(field(&out, "DOCKED_PPID"), "1", "A1: dockerd ppid");
    let pid1 = field(&out, "PID1");
    assert!(
        pid1.contains("k7-agent") || pid1.contains("k7d"),
        "A1: PID 1 is {pid1}, want the agent"
    );
    assert_eq!(field(&out, "RUNNING"), "10", "A1: ten containers");
    assert_eq!(field(&out, "PING_OK"), "9", "A1: ping by name");
    let before_kb: i64 = field(&out, "AVAIL_BEFORE").parse().unwrap();
    let after_kb: i64 = field(&out, "AVAIL_AFTER").parse().unwrap();
    let drop_kb = before_kb - after_kb;
    assert!(
        drop_kb < 256 * 1024,
        "A1: MemAvailable dropped {drop_kb} KiB, want < 256 MiB (graph disk, not RAM)"
    );
    let during = inventory();
    assert_ne!(before, during, "A1: pod did not create a VM or graph disk");
    drop(guard);
    let after = wait_inventory_eq(&before);
    assert_same_host(&before, &after);
    record(
        "A1",
        started.elapsed(),
        &scc,
        &format!("memtotal_kib={kib}"),
    );
}

fn a2(kc: &Path) {
    delete_pod(kc, "a2");
    let started = Instant::now();
    // Kathará 3.8.4's wheel ships `kathara.py` and no console script.
    // On Linux it calls `pwd.getpwuid` at import, which raises for the
    // uid `restricted-v2` assigns (it is not in the image's
    // /etc/passwd). The wrapper patches that lookup, then runs the CLI.
    let cmd = format!(
        "pip install --user 'kathara=={KATHARA_PIP}' >/tmp/pip.log 2>&1 || pip install --user --break-system-packages 'kathara=={KATHARA_PIP}' >/tmp/pip.log 2>&1\n{KATHARA_WRAP}"
    );
    let yaml = pod_yaml("a2", PYTHON, "8Gi", "4", "16Gi", &cmd);
    oc_apply(kc, &yaml);
    let guard = PodGuard {
        kc: kc.to_path_buf(),
        name: "a2".into(),
    };
    wait_ready(kc, "a2", Duration::from_secs(20 * 60));
    let scc = scc_of(kc, "a2", &yaml);
    let meminfo = exec_sh(kc, "a2", "awk '/MemTotal:/ {print $2}' /proc/meminfo\n");
    memtotal_close(meminfo.trim().parse().expect("MemTotal"), 8);
    let wait_cli = r#"
set -eu
i=0
while [ ! -f /tmp/kathara-ready ]; do
  i=$((i+1))
  if [ "$i" -gt 180 ]; then echo "pip did not finish"; cat /tmp/pip.log; exit 1; fi
  sleep 2
done
command -v kathara || { echo "no kathara"; ls -la /tmp/.local/bin || true; cat /tmp/pip.log; exit 1; }
kathara --version || kathara version
command -v docker
"#;
    let ver = exec_sh(kc, "a2", wait_cli);
    eprintln!("{ver}");
    let lab = format!(
        r#"
set -eu
rm -rf /tmp/labcrio
mkdir -p /tmp/labcrio
cd /tmp/labcrio
cat > lab.conf <<'EOF'
r1[0]="A"
r1[1]="B"
r2[0]="A"
r2[1]="C"
h1[0]="B"
h2[0]="C"
r1[image]="{frr}"
r2[image]="{frr}"
h1[image]="{base}"
h2[image]="{base}"
EOF
cat > r1.startup <<'EOF'
ip link set eth0 up
ip link set eth1 up
ip addr add 10.0.0.1/24 dev eth0
ip addr add 10.1.0.1/24 dev eth1
sed -i 's/^ospfd=.*/ospfd=yes/' /etc/frr/daemons
cat > /etc/frr/frr.conf <<'CFG'
hostname r1
router ospf
 ospf router-id 1.1.1.1
 network 10.0.0.0/24 area 0
 network 10.1.0.0/24 area 0
CFG
chown frr:frr /etc/frr/frr.conf || true
/usr/lib/frr/frrinit.sh start || service frr start
EOF
cat > r2.startup <<'EOF'
ip link set eth0 up
ip link set eth1 up
ip addr add 10.0.0.2/24 dev eth0
ip addr add 10.2.0.1/24 dev eth1
sed -i 's/^ospfd=.*/ospfd=yes/' /etc/frr/daemons
cat > /etc/frr/frr.conf <<'CFG'
hostname r2
router ospf
 ospf router-id 2.2.2.2
 network 10.0.0.0/24 area 0
 network 10.2.0.0/24 area 0
CFG
chown frr:frr /etc/frr/frr.conf || true
/usr/lib/frr/frrinit.sh start || service frr start
EOF
cat > h1.startup <<'EOF'
ip link set eth0 up
ip addr add 10.1.0.2/24 dev eth0
ip route replace default via 10.1.0.1
EOF
cat > h2.startup <<'EOF'
ip link set eth0 up
ip addr add 10.2.0.2/24 dev eth0
ip route replace default via 10.2.0.1
EOF
# Kathará 3.8.4 iterates registry `Platforms` for an image it does
# not have locally. A digest pin makes Docker Hub return Platforms
# null, so lstart dies before it pulls. Pull the pinned images
# first; lstart then reads the local Architecture field.
# The default settings open `/usr/bin/xterm`, which this image does
# not have. TMUX skips that check and we do not open terminals.
mkdir -p /tmp/.config
python3 - << 'PY'
import json, os
p = "/tmp/.config/kathara.conf"
cfg = {{}}
if os.path.exists(p):
    cfg = json.load(open(p))
cfg["terminal"] = "TMUX"
cfg["open_terminals"] = False
json.dump(cfg, open(p, "w"))
os.chmod(p, 0o600)
PY
docker pull {frr}
docker pull {base}
kathara lstart
echo LSTART_OK
i=0
ok=0
while [ "$i" -lt 60 ]; do
  # `-c` is an argparse option unless it comes after `--`.
  if kathara exec r1 -- vtysh -c 'show ip route' | grep -q '10.2.0.0/24'; then
    if kathara exec h1 -- ping -c 1 -W 2 10.2.0.2; then ok=1; break; fi
  fi
  i=$((i+2))
  sleep 2
done
echo "OSPF_PING=$ok"
kathara lclean
echo LCLEAN_OK
left=$(docker ps -a --format '{{{{.Names}}}}' | grep -E '^(r1|r2|h1|h2)$' || true)
echo "LEFT=${{left:-none}}"
nets=$(docker network ls --format '{{{{.Name}}}}' | grep -E 'labcrio|_A$|_B$|_C$' || true)
echo "NETS=${{nets:-none}}"
"#,
        frr = FRR,
        base = KATHARA_BASE,
    );
    let out = exec_sh(kc, "a2", &lab);
    eprintln!("{out}");
    assert!(out.contains("LSTART_OK"), "A2: lstart");
    assert_eq!(field(&out, "OSPF_PING"), "1", "A2: OSPF route and ping");
    assert!(out.contains("LCLEAN_OK"), "A2: lclean");
    assert_eq!(field(&out, "LEFT"), "none", "A2: containers remain");
    assert_eq!(field(&out, "NETS"), "none", "A2: bridges remain");
    drop(guard);
    record(
        "A2",
        started.elapsed(),
        &scc,
        &format!("kathara={KATHARA_PIP}"),
    );
}

fn a3(kc: &Path, admin: &Path) {
    delete_pod(kc, "a3");
    let started = Instant::now();
    let (limit, gib) = batfish_limit(admin);
    let heap_mib = gib.saturating_mul(1024).saturating_sub(4096).max(2048);
    eprintln!("A3 limit {limit} heap {heap_mib} MiB");
    let yaml = pod_yaml("a3", DOCKER_CLI, &limit, "8", "20Gi", "sleep infinity");
    oc_apply(kc, &yaml);
    let guard = PodGuard {
        kc: kc.to_path_buf(),
        name: "a3".into(),
    };
    wait_ready(kc, "a3", Duration::from_secs(20 * 60));
    let scc = scc_of(kc, "a3", &yaml);
    let meminfo = exec_sh(kc, "a3", "awk '/MemTotal:/ {print $2}' /proc/meminfo\n");
    memtotal_close(meminfo.trim().parse().expect("MemTotal"), gib);
    let script = format!(
        r#"
set -eu
deadline=$((SECONDS+180))
until docker info >/tmp/di 2>/tmp/de && grep -q overlay2 /tmp/di; do
  if [ "$SECONDS" -ge "$deadline" ]; then cat /tmp/di /tmp/de; exit 1; fi
  sleep 2
done
docker rm -f batfish >/dev/null 2>&1 || true
docker run -d --name batfish -p 9996:9996 -e JAVA_TOOL_OPTIONS=-Xmx{heap}m {image} >/tmp/bfid
echo BATFISH_STARTED
i=0
while [ "$i" -lt 180 ]; do
  if docker run --rm --network host {alpine} nc -z 127.0.0.1 9996; then echo PORT_OK; break; fi
  i=$((i+1))
  sleep 1
done
if [ "$i" -ge 180 ]; then echo PORT_FAIL; docker logs batfish | tail -40; exit 1; fi
cat > /tmp/bf.py << 'ENDPY'
import tarfile
import urllib.request
url = "https://github.com/batfish/batfish/archive/refs/tags/{tag}.tar.gz"
urllib.request.urlretrieve(url, "/tmp/bf.tgz")
tarfile.open("/tmp/bf.tgz").extractall("/tmp/src")
root = "/tmp/src/batfish-{tagver}/networks/example/live"
from pybatfish.client.session import Session
bf = Session(host="127.0.0.1")
bf.set_network("example")
bf.init_snapshot(root, name="ex", overwrite=True)
df = bf.q.nodeProperties().answer().frame()
col = "Node" if "Node" in df.columns else df.columns[0]
print("ROWS", len(df))
print("NODES", ",".join(str(x) for x in df[col].tolist()))
ENDPY
# The nested container does not inherit the pod proxy. Pod-network
# TLS to pypi and GitHub times out without it. 127.0.0.1 stays
# direct so pybatfish can reach the published Batfish port.
docker run --rm --network host -v /tmp/bf.py:/bf.py -e HOME=/tmp \
  -e http_proxy=http://10.0.2.15:8888 -e https_proxy=http://10.0.2.15:8888 \
  -e no_proxy=localhost,127.0.0.1 \
  {python} \
  sh -c 'pip install --disable-pip-version-check pybatfish=={py} && python /bf.py'
"#,
        heap = heap_mib,
        image = BATFISH,
        alpine = ALPINE,
        python = PYTHON,
        py = PYBATFISH,
        tag = BATFISH_EXAMPLE_TAG,
        tagver = BATFISH_EXAMPLE_TAG.trim_start_matches('v'),
    );
    let out = exec_sh(kc, "a3", &script);
    eprintln!("{out}");
    assert!(out.contains("PORT_OK"), "A3: port 9996");
    let rows: usize = out
        .lines()
        .find_map(|l| l.strip_prefix("ROWS "))
        .unwrap_or_else(|| panic!("A3: no ROWS line\n{out}"))
        .trim()
        .parse()
        .expect("ROWS");
    assert_eq!(
        rows, EXAMPLE_DEVICES,
        "A3: nodeProperties rows {rows}, example has {EXAMPLE_DEVICES} devices"
    );
    drop(guard);
    record(
        "A3",
        started.elapsed(),
        &scc,
        &format!("batfish_gib={gib} heap_mib={heap_mib} digest={BATFISH}"),
    );
}

#[test]
fn test_crio_okd_a1_a2_a3_and_scc() {
    assert!(
        Path::new(OC_BIN).is_file(),
        "oc client {OC_BIN} from the OKD cache is missing"
    );
    assert!(
        Path::new(SSH_KEY).is_file(),
        "OKD ssh key {SSH_KEY} is missing"
    );
    let admin = admin_kc();
    assert!(admin.is_file(), "kubeconfig {} missing", admin.display());
    ensure_qemu();
    wait_ssh_and_api(&admin);
    let tarball = ensure_tarball();
    install_k7d(&tarball);
    ensure_namespace(&admin);
    ensure_registry_proxy();
    let tenant = ensure_tenant(&admin);
    // edit was granted before login; the binding names the user.
    a1(&tenant);
    a2(&tenant);
    a3(&tenant, &admin);
    eprintln!("A1 A2 A3 A4 passed on {}", label());
}
