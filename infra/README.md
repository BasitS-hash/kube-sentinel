# infra/ — CDKTF stack for the live-cluster integration check

This directory provisions the throwaway Kubernetes cluster that
`.github/workflows/cluster-integration.yml` scans. It is deliberately separate
from the Python package: nothing in `src/` imports it, and the main CI workflow
does not run it.

## What it does

A single CDKTF stack (`main.ts`) creates one `kind` cluster named
`kube-sentinel-ci` from a pinned node image, waits for the control plane to serve,
and writes its kubeconfig to the path given by `KUBE_SENTINEL_KUBECONFIG` (default:
`infra/kube-sentinel-ci.kubeconfig`). The provider is pinned to `tehcyx/kind@0.13.0`
and the node image to a specific Kubernetes version, so a new upstream release
cannot change what CI scans without a visible commit. The integration workflow then applies
`examples/insecure`, runs `kube-sentinel cluster`, and destroys the cluster.

`main.ts` documents why kind, why one node, and why this exists at all.

## Running it locally

Requires Docker, Node 20+, and Terraform on PATH.

```bash
cd infra
npm install
npm run get      # generates .gen/ provider bindings from tehcyx/kind
npm run synth    # type-checks and emits Terraform JSON, no Docker needed
npm run deploy   # creates the cluster
```

Then, from the repository root:

```bash
export KUBECONFIG="$PWD/infra/kube-sentinel-ci.kubeconfig"
kubectl apply -f examples/insecure
pip install -e ".[cluster]"
kube-sentinel cluster --sarif -o kube-sentinel-live.sarif --fail-on CRITICAL
```

Tear down with `cd infra && npm run destroy`.

## Note on `npm run synth`

`synth` is the cheap check and the one worth running in a pre-commit loop: it
compiles the TypeScript and renders the Terraform plan as JSON without touching
Docker or creating anything.
