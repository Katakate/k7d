# Project logos

Icon marks used in the "Built on" diagram (`gen_platform.py`, section 3), and in the k7d README
diagrams and the org-profile stack diagram through `logo()` / `logo_img()` in `../common.py`. Each file was taken
from the official source below, then sanitized: scripts, metadata (including C2PA manifests and
editor data), `<style>` blocks (class rules inlined), `<title>`, embedded rasters and any
non-local reference were removed, so only shapes, gradients, clips, masks and filters remain.
PNGs keep only their image chunks. The generator embeds them as `data:` URIs, so rendering
needs no network access for the logos.

The logos are trademarks of their respective owners and are used here only to identify each
project. Their use does not imply endorsement by the projects, the CNCF or the Linux Foundation.
CNCF artwork is provided under the Linux Foundation trademark usage guidelines
(https://www.linuxfoundation.org/trademark-usage/, see the artwork repository's LICENSE.md).

| File | Project | Source | License / trademark note |
|---|---|---|---|
| containerd.svg | containerd | https://github.com/cncf/artwork/blob/acef155dbb7da76edabeedfd290e98f186104100/projects/containerd/icon/color/containerd-icon-color.svg | CNCF artwork, LF trademark guidelines |
| firecracker.svg | Firecracker | https://github.com/firecracker-microvm/firecracker/blob/389b9d58e0ccd9ae3868dc0de58e319a5b0fe0b8/docs/images/fc_logo_icon.svg | Repository is Apache-2.0; Firecracker name and logo are trademarks of Amazon.com, Inc. or its affiliates |
| fluent-bit.svg | Fluent Bit | https://github.com/fluent/fluent-bit/blob/da48bebbd878116853252914d9766491449e770f/snap/gui/fluent-bit.svg | Repository is Apache-2.0; Fluent Bit is a CNCF (Fluentd) sub-project, mark under LF trademark guidelines (not in cncf/artwork) |
| kubernetes.svg | Kubernetes | https://github.com/cncf/artwork/blob/acef155dbb7da76edabeedfd290e98f186104100/projects/kubernetes/icon/color/kubernetes-icon-color.svg | CNCF artwork, LF trademark guidelines |
| agent-sandbox.svg | agent-sandbox | https://github.com/kubernetes-sigs/agent-sandbox/blob/a0fbc556a23f871a42fa614fd4875088fff74eaf/site/assets/icons/logo.svg | Repository is Apache-2.0; Kubernetes SIG project, LF trademark guidelines. The white vector mark is used and drawn on a dark plate, because the repo's color_logo.svg only wraps a raster image |
| cilium.svg | Cilium | https://github.com/cncf/artwork/blob/acef155dbb7da76edabeedfd290e98f186104100/projects/cilium/icon/color/cilium_icon-color.svg | CNCF artwork, LF trademark guidelines |
| capsule.svg | Capsule | https://github.com/cncf/artwork/blob/acef155dbb7da76edabeedfd290e98f186104100/projects/capsule/icon/color/capsule-icon-color.svg | CNCF artwork, LF trademark guidelines |
| cloudnativepg.svg | CloudNativePG | https://github.com/cncf/artwork/blob/acef155dbb7da76edabeedfd290e98f186104100/projects/cloudnativepg/icon/color/cloudnativepg-icon-color.svg | CNCF artwork, LF trademark guidelines |
| dex.svg | Dex | https://github.com/cncf/artwork/blob/acef155dbb7da76edabeedfd290e98f186104100/projects/dex/icon/color/dex-icon-color.svg | CNCF artwork, LF trademark guidelines |
| envoy-gateway.svg | Envoy Gateway | https://github.com/cncf/artwork/blob/acef155dbb7da76edabeedfd290e98f186104100/projects/envoy/envoy-gateway/icon/color/envoy-gateway-icon-color.svg | CNCF artwork, LF trademark guidelines |
| cert-manager.svg | cert-manager | https://github.com/cncf/artwork/blob/acef155dbb7da76edabeedfd290e98f186104100/projects/cert-manager/icon/color/cert-manager-icon-color.svg | CNCF artwork, LF trademark guidelines |
| external-secrets.svg | External Secrets | https://github.com/cncf/artwork/blob/acef155dbb7da76edabeedfd290e98f186104100/projects/external-secrets-operator/icon/color/eso-icon-color.svg | CNCF artwork, LF trademark guidelines |
| prometheus.svg | Prometheus | https://github.com/cncf/artwork/blob/acef155dbb7da76edabeedfd290e98f186104100/projects/prometheus/icon/color/prometheus-icon-color.svg | CNCF artwork, LF trademark guidelines |
| loki.png | Loki | https://github.com/grafana/loki/blob/1e1f81f570f4d69f02e3c687afedf776542462c2/docs/sources/logo.png | PNG (no SVG mark in the repo). Repository is AGPL-3.0; Loki and its logo are trademarks of Grafana Labs |
| openmeter.png | OpenMeter | https://github.com/openmeterio/openmeter/blob/baf4b3fb544c24d11acc76b092fe7fb9bc7839f5/assets/logo.png | PNG (no SVG mark in the repo). Repository is Apache-2.0; OpenMeter name and logo are trademarks of their owner |
| lago.svg | Lago | https://github.com/getlago/lago-front/blob/5c1d71ddd275e102b32c5a4e3997d5ec0aeb7615/packages/configs/brand/lago-mark.svg | From Lago's own front-end repo (getlago/lago has no logo file). Repository is AGPL-3.0; Lago name and logo are trademarks of their owner |
| open-cluster-management.svg | Open Cluster Management | https://github.com/cncf/artwork/blob/acef155dbb7da76edabeedfd290e98f186104100/projects/open-cluster-management/icon/color/ocm-icon-color.svg | CNCF artwork, LF trademark guidelines |
| docker.svg | Docker | https://www.docker.com/app/uploads/brand/logo/docker-mark-ether.svg (linked from https://www.docker.com/company/newsroom/media-resources/) | Docker's brand page. Docker and the Docker logo are trademarks of Docker, Inc.; used per Docker's brand guidelines. Drawn on a white plate |
| mcp.svg | Model Context Protocol | https://github.com/modelcontextprotocol/modelcontextprotocol/blob/583690ba12fa3fd1c30a316495151226ac37f090/docs/favicon.svg | The project's own mark (black tile, white strokes). Repository is moving from MIT to Apache-2.0 (docs CC-BY-4.0); the MCP name and logo belong to the project. Drawn on a white plate |
| helm.svg | Helm | https://github.com/cncf/artwork/blob/acef155dbb7da76edabeedfd290e98f186104100/projects/helm/icon/color/helm-icon-color.svg | CNCF artwork, LF trademark guidelines. Drawn on a white plate |
| go.svg | Go | https://go.dev/images/go-logo-blue.svg (from https://go.dev/blog/go-brand; source repo golang/website at caa06478eed70a2f3345b3c50a9e2e41ef585257) | Go brand page. The Go logo is a trademark of Google LLC; used per the Go brand guidelines |
| e2b.png | E2B | https://github.com/e2b-dev/E2B/blob/9012acf1c7816512a677ce4deb9b99c4f4acdf7f/readme-assets/logo-circle.png | PNG (no SVG mark in the repo). Repository is Apache-2.0; E2B name and logo are trademarks of their owner Drawn on a white plate |
