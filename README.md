# kube-sentinel

> Kubernetes security posture scanner. Audit manifests and live clusters for misconfigurations against the **CIS Kubernetes Benchmark**, **Pod Security Standards**, and the **NSA/CISA Kubernetes Hardening Guide** — with a posture score, a letter grade, and SARIF output for GitHub code scanning.

[![CI](https://github.com/BasitS-hash/kube-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/BasitS-hash/kube-sentinel/actions/workflows/ci.yml)
[![Security](https://github.com/BasitS-hash/kube-sentinel/actions/workflows/security.yml/badge.svg)](https://github.com/BasitS-hash/kube-sentinel/actions/workflows/security.yml)
[![CodeQL](https://github.com/BasitS-hash/kube-sentinel/actions/workflows/codeql.yml/badge.svg)](https://github.com/BasitS-hash/kube-sentinel/actions/workflows/codeql.yml)
[![Live cluster](https://github.com/BasitS-hash/kube-sentinel/actions/workflows/cluster-integration.yml/badge.svg)](https://github.com/BasitS-hash/kube-sentinel/actions/workflows/cluster-integration.yml)
[![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)

---

## Why this matters

Most Kubernetes breaches do not start with a zero-day — they start with a misconfiguration. A container running as root with `privileged: true`, a service account bound to `cluster-admin`, a `hostPath` mount of `/`, a namespace with no NetworkPolicy: each is a stepping stone an attacker uses for container escape, lateral movement, and credential theft.

The three authoritative baselines everyone is measured against are:

- **[Pod Security Standards (PSS)](https://kubernetes.io/docs/concepts/security/pod-security-standards/)** — the three built-in profiles `privileged`, `baseline`, and `restricted`, enforced by Pod Security Admission.
- **[CIS Kubernetes Benchmark](https://www.cisecurity.org/benchmark/kubernetes)** — Section 5 (Policies) covers RBAC, Pod Security Standards, and Network Policies.
- **[NSA/CISA Kubernetes Hardening Guide](https://media.defense.gov/2022/Aug/29/2003066362/-1/-1/0/CTR_KUBERNETES_HARDENING_GUIDANCE_1.2_20220829.PDF)** — least-privilege pods, network separation, strong authentication/authorization, and scanning for misconfigurations.

**kube-sentinel** turns those baselines into a fast, pluggable rule pack you can run on a developer laptop, in CI, or against a live cluster — and it speaks SARIF, so findings land directly in the GitHub Security tab.

## Features

- **Static manifest scanning** — recursively parses multi-document YAML (Deployments, Pods, DaemonSets, StatefulSets, Jobs, CronJobs, RBAC, Services, NetworkPolicies).
- **23 data-driven rules** across workload security, RBAC, and networking — each mapped to CIS, PSS, NSA/CISA, and MITRE ATT&CK for Containers.
- **Cross-resource analysis** — two of those rules only have an answer with the whole set in view: a namespace that runs workloads but ships no NetworkPolicy, and a workload that mounts a ServiceAccount some binding has made admin-equivalent.
- **Optional live-cluster scanning** (`cluster` extra) — scans running workloads via your current kubeconfig context; exits cleanly with a clear message if no cluster is reachable, and **refuses to print a score** if it could not read the cluster completely (see [Live-cluster scans fail loudly](#live-cluster-scans-fail-loudly)).
- **`harden` command** — rewrites a manifest's **pod specs** to satisfy the restricted Pod Security Standard. It does not rewrite RBAC, Services, image tags or probes, so hardened output is not automatically a clean scan — see [What `harden` rewrites](#what-harden-rewrites) for the exact boundary, which CI pins against the rule pack.
- **Multiple outputs** — rich terminal table (default), `--json`, and valid **SARIF 2.1.0** for GitHub code scanning, with location-independent `partialFingerprints` so reformatting a manifest does not reopen every alert.
- **Posture score and grade** — a 0–100 score and an A+→F letter grade summarising overall posture.
- **Configurable failure gate** — `--fail-on {CRITICAL,HIGH,MEDIUM,LOW,INFO}` controls the CI exit code.

## Install

```bash
# Core install (manifest scanning, no cluster dependency)
pip install kube-sentinel

# With live-cluster support
pip install "kube-sentinel[cluster]"
```

From source:

```bash
git clone https://github.com/BasitS-hash/kube-sentinel.git
cd kube-sentinel
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev,cluster]"   # cluster extra: needed by the parity tests
```

## Usage

```bash
# Scan a directory of manifests
kube-sentinel scan ./manifests

# JSON or SARIF output
kube-sentinel scan ./manifests --json
kube-sentinel scan ./manifests --sarif -o results.sarif

# Fail the build only on CRITICAL findings
kube-sentinel scan ./manifests --fail-on CRITICAL

# Scan a live cluster (requires the [cluster] extra)
kube-sentinel cluster --context my-prod-context

# Emit a hardened version of a manifest
kube-sentinel harden deployment.yaml -o deployment.hardened.yaml

# List the rule catalog
kube-sentinel rules
```

Exit codes: `0` clean, `1` findings at/above the `--fail-on` threshold, `2` usage/runtime error (including an unreachable cluster).

### Insecure vs. hardened — the difference

The repo ships an `examples/insecure` set and a matching `examples/hardened` set.

```text
$ kube-sentinel scan examples/insecure
...
╭───────────────── Summary ─────────────────╮
│ Resources: 13   Findings: 48              │
│ CRITICAL: 8  HIGH: 15  MEDIUM: 21  LOW: 4 │
│                                           │
│ Posture score: 0/100   Grade: F           │
╰───────────────────────────────────────────╯
```

```text
$ kube-sentinel scan examples/hardened
╭─────────────────────── kube-sentinel ───────────────────────╮
│ No findings. Scanned 10 resource(s) with 23 rules.           │
╰──────────────────────────────────────────────────────────────╯
╭───────────── Summary ──────────────╮
│ Resources: 10   Findings: 0        │
│ clean                              │
│                                    │
│ Posture score: 100/100   Grade: A+ │
╰────────────────────────────────────╯
```

Each finding includes the file, resource kind/name, rule ID, severity, a remediation, and the CIS/PSS/NSA mapping. For example, the privileged container in the insecure Deployment produces:

```text
CRITICAL  KS-WL-001  Deployment/web (ns: demo)
          container 'web' runs in privileged mode
          → Remove 'privileged: true' from the container securityContext.
          CIS 5.2.5 · PSS baseline:Privileged Containers · MITRE T1611 Escape to Host
```

### The finding one resource at a time cannot produce

`examples/insecure/service-account-privilege.yaml` ships a Deployment that passes every per-resource workload rule: non-root, read-only root filesystem, all capabilities dropped, seccomp on, digest-pinned image, probes and limits set. It is still a cluster takeover, and only the correlation says so:

```text
CRITICAL  KS-RBAC-006  Deployment/ci-runner (ns: demo)
          Deployment/ci-runner mounts ServiceAccount 'ci-runner' (ns: demo),
          which ClusterRoleBinding/ci-runner-admin binds to the built-in
          cluster-admin ClusterRole
          → Bind the ServiceAccount to a narrowly scoped Role instead of
            cluster-admin, or set automountServiceAccountToken: false.
          CIS 5.1.1, 5.1.6 · MITRE T1098 Account Manipulation · T1528 Steal App Access Token
```

Scanned on their own, the binding is a `KS-RBAC-004` CRITICAL that may well be dead weight, and the mounted token is a `KS-WL-013` MEDIUM that is usually harmless. The pair is a direct path from one container compromise to control of the cluster. Invert either half — bind the SA to a least-privilege Role, or set `automountServiceAccountToken: false` — and `KS-RBAC-006` goes quiet; `examples/hardened/service-account-privilege.yaml` is the same workload wired up both ways.

The same scan also finds three pre-existing paths in the older example manifests, via the `default` ServiceAccount nobody named: `Deployment/web`, `Pod/debug-pod`, and `CronJob/backup` all inherit `demo`'s `default` SA, which `ClusterRoleBinding/dangerous-admin-binding` had already bound to `cluster-admin`. That is the class of mistake this rule exists to catch.

### What `harden` rewrites

A remediator and a detector in the same package should agree, so the two are run against each other in CI. `tests/fixtures/every-rule.yaml` is built to trip all 23 rules; `kube-sentinel harden` is run over it and the output is scanned again. 12 of the 23 rules go quiet, including the `KS-RBAC-006` correlation — the binding is untouched, but the token the workload needed to reach it is gone. The remaining 11 are listed below, and `tests/test_harden_boundary.py` asserts the surviving set is **exactly** that list, so a change that silently stopped setting `runAsNonRoot` fails CI instead of quietly shipping.

What it does rewrite, on every container including init and ephemeral ones: `privileged`, `allowPrivilegeEscalation`, `readOnlyRootFilesystem`, `runAsNonRoot`, `capabilities` (drops ALL, removes any `add`), and the seccomp profile. On the pod: a non-root security context, host namespace sharing removed, `hostPath` volumes replaced with `emptyDir`, `automountServiceAccountToken: false`, and a resources block for containers that have none. Values that are unsafe rather than merely a matter of taste — `runAsUser: 0`, `runAsNonRoot: false`, `seccompProfile: Unconfined` — are overridden at both levels rather than preserved; a deliberate non-zero UID is left alone.

One exception runs the other way. An explicit `automountServiceAccountToken: true` is the only signal in a pod spec that the workload genuinely calls the Kubernetes API, and stripping a token the app needs breaks it — so the field is set when absent and respected when present. For that one input, `KS-WL-013` and the `KS-RBAC-006` correlation behind it survive hardening by design.

#### What `harden` does not touch

- **Nothing outside a pod spec.** Roles, bindings and Services are passed through unchanged, so `KS-RBAC-001`, `KS-RBAC-002`, `KS-RBAC-003`, `KS-RBAC-004`, `KS-RBAC-005`, `KS-NET-001` and `KS-NET-002` still fire. `KS-NET-003` is reported against a Namespace no manifest declares, and `harden` cannot invent a NetworkPolicy for a namespace it was never given.
- **What restricted PSS does not govern.** It says nothing about image tags (`KS-WL-011`) or probes (`KS-WL-012`), and `harden` cannot know which tag you meant or invent a health endpoint.
- **A half-specified `resources` block** (`KS-WL-010`). An absent one gets conservative defaults; one that already sets a CPU request and no memory limit is left alone, because the author who wrote it may have meant it.

The practical consequence: `harden` output is a better manifest, not a passing build. On the fixture above it takes 49 findings to 15 — still grade F, because two `cluster-admin` bindings and an `externalIPs` Service are not a pod spec's problem to solve. Run `scan` on the result and read it.

## Rule catalog

| ID | Description | Severity | CIS | PSS | MITRE ATT&CK |
|----|-------------|----------|-----|-----|--------------|
| `KS-WL-001` | Privileged container | CRITICAL | 5.2.5 | baseline (Privileged Containers) | T1611 Escape to Host |
| `KS-WL-002` | `allowPrivilegeEscalation` not disabled | HIGH | 5.2.6 | restricted (Privilege Escalation) | T1548 Abuse Elevation Control |
| `KS-WL-003` | Container may run as root | HIGH | 5.2.6 | restricted (Running as Non-root) | T1610 Deploy Container |
| `KS-WL-004` | Root filesystem is writable | MEDIUM | 5.2.12 | restricted | T1222 File/Dir Permissions Mod |
| `KS-WL-005` | Capabilities not dropped (`drop: [ALL]`) | MEDIUM | 5.2.9 | restricted (Capabilities) | T1548 Abuse Elevation Control |
| `KS-WL-006` | Dangerous capability added | HIGH | 5.2.9 | baseline (Capabilities) | T1611 Escape to Host |
| `KS-WL-007` | Missing container `securityContext` | MEDIUM | 5.2.1 | restricted | T1610 Deploy Container |
| `KS-WL-008` | Host namespace sharing (`hostNetwork`/`hostPID`/`hostIPC`) | HIGH | 5.2.2–5.2.4 | baseline (Host Namespaces) | T1611 Escape to Host |
| `KS-WL-009` | `hostPath` volume mount | HIGH | 5.2.10 | baseline (HostPath) / restricted (Volume Types) | T1006 Direct Volume Access |
| `KS-WL-010` | Missing resource requests/limits | LOW | 5.7.3 | — | T1499 Endpoint DoS |
| `KS-WL-011` | Mutable or untagged image (`:latest`) | MEDIUM | — | — | T1525 Implant Internal Image |
| `KS-WL-012` | Missing liveness/readiness probe | LOW | — | — | — |
| `KS-WL-013` | Service account token auto-mounted | MEDIUM | 5.1.6 | — | T1528 Steal App Access Token |
| `KS-WL-014` | Missing or `Unconfined` seccomp profile | MEDIUM | 5.2.1 | baseline / restricted (Seccomp) | T1611 Escape to Host |
| `KS-RBAC-001` | Wildcard in RBAC rule | HIGH | 5.1.3 | — | T1078 Valid Accounts |
| `KS-RBAC-002` | Broad secrets access | HIGH | 5.1.2 | — | T1552 Unsecured Credentials |
| `KS-RBAC-003` | Pod `exec`/`attach` permission | MEDIUM | 5.1.4 | — | T1609 Container Admin Command |
| `KS-RBAC-004` | `cluster-admin` binding | CRITICAL | 5.1.1 | — | T1098 Account Manipulation |
| `KS-RBAC-005` | Binding to unauthenticated principal | CRITICAL | 5.1.1 | — | T1078 Valid Accounts |
| `KS-RBAC-006` | Workload mounts an admin-equivalent service account _(cross-resource)_ | CRITICAL | 5.1.1, 5.1.6 | — | T1098 Account Manipulation / T1528 Steal App Access Token |
| `KS-NET-001` | Broadly exposed Service (NodePort / open LoadBalancer) | MEDIUM | 5.3.2 | — | T1190 Exploit Public-Facing App |
| `KS-NET-002` | Service uses `externalIPs` | HIGH | 5.3.2 | — | T1190 Exploit Public-Facing App |
| `KS-NET-003` | Namespace without a NetworkPolicy _(cross-resource)_ | MEDIUM | 5.3.2 | — | T1046 Network Service Discovery |

Run `kube-sentinel rules` for the full mapping including the NSA/CISA themes.

### MITRE ATT&CK for Containers

kube-sentinel maps findings to the [MITRE ATT&CK for Containers](https://attack.mitre.org/matrices/enterprise/containers/) matrix so you can reason about real adversary behaviour rather than abstract checks. The headline techniques covered:

- **T1611 Escape to Host** — privileged containers, host namespaces, dangerous capabilities, unconfined seccomp.
- **T1610 Deploy Container** / **T1525 Implant Internal Image** — untrusted/mutable images and overly permissive pod specs.
- **T1078 Valid Accounts** / **T1098 Account Manipulation** — RBAC wildcards, `cluster-admin` bindings, anonymous bindings, and workloads that actually mount an admin-equivalent service account.
- **T1552 Unsecured Credentials** / **T1528 Steal Application Access Token** — broad secrets access, auto-mounted SA tokens.
- **T1190 Exploit Public-Facing Application** — over-exposed Services and `externalIPs`.

## CI / SARIF integration

Add kube-sentinel to your pipeline and publish findings to the GitHub Security tab:

```yaml
name: kube-sentinel
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install kube-sentinel
      - run: kube-sentinel scan ./manifests --sarif -o kube-sentinel.sarif --fail-on HIGH
      - if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: kube-sentinel.sarif
```

Each result carries a `partialFingerprints` entry derived from the rule, the resource, and the message — never the file path or line number. Without one, GitHub keys an alert on file + line + rule; kube-sentinel reports every finding at line 1, because parsed YAML does not hand line numbers back, so that fallback would collapse a file's findings into one alert and reopen all of them whenever a manifest moved. One consequence worth knowing: rewording a rule's message retires the old alert and opens a new one.

This repository **dogfoods itself**: the [`kube-sentinel-scan` workflow](.github/workflows/kube-sentinel-scan.yml) scans `examples/insecure` and keeps that SARIF as a downloadable artifact, gates the build on `examples/hardened` staying clean, and uploads the hardened SARIF to code scanning so the publish path above is exercised on every run.

The insecure findings are deliberately *not* filed as repository alerts. They are all intentional — that is what the fixture is for — so publishing them would leave the Security tab permanently full of expected findings and turn every pull request touching those fixtures red. A red X that is always red carries no information, and a security tool that trains people to ignore its own alerts has a worse problem than a missing integration demo.

## How it works

```
parser ─► resources ─► engine ─► rule pack ─► findings ─► renderer (table / json / sarif)
                          │
                          ├─ per-resource rules: run once per resource
                          └─ cross-resource rules: run once over a ScanContext
                             holding the whole set
```

- **Rules are data.** Each rule declares its ID, severity, remediation, and compliance mapping, plus a pure check function. New rule packs register themselves into a central registry — no engine changes required.
- **A rule carries exactly one check.** `check` sees a single resource; `cross_check` sees every resource at once, via a `ScanContext`. Risks that only exist as a combination need the second shape — a `cluster-admin` binding is inert until a workload mounts the bound ServiceAccount — and `Rule` rejects neither-or-both, so a rule cannot quietly never fire. Both shapes live in the same registry, which is why the reported rule count is one derived number instead of a constant someone has to remember to bump.
- **Inputs are decoupled from rules.** The same rule pack runs over parsed YAML and over live-cluster objects. This holds on one specific detail: `cluster.py` serialises client models with `ApiClient.sanitize_for_serialization`, which emits the camelCase API field names, and *not* with `to_dict()`, which returns the models' snake_case attribute names (`security_context`, `host_network`). The rules navigate camelCase, so swapping the two would make every rule match nothing on a live cluster — and report a clean posture rather than an error. `tests/test_cluster_parity.py` pins it: the same rule IDs must fire on a manifest and on the equivalent client object, across all three rule packs.
- **Outputs are pure functions** of the report, so every renderer is unit-tested without touching a terminal.

### Live-cluster scans fail loudly

A posture scanner that reads part of a cluster and prints a score has not failed safely — it has
reported a clean bill of health it never earned, and exit code 0 on a broken scan is worse than a
crash. Three paths in `cluster.py` therefore raise instead of returning:

- **Partial list responses.** Every `list_*` call is paged with an explicit `limit` and follows the
  API server's `continue` token to exhaustion. An unbounded list is the single response most likely
  to be rejected or time out on a large cluster; once you ask for pages, following the token is
  mandatory, because a bounded list whose token you ignored would scan the first page and then score
  the whole cluster. The paging loop is itself bounded, and exceeding that bound raises rather than
  spins — a hung scan is indistinguishable from a slow one.
- **An object that will not serialise.** Previously this became an empty dict, so the object reached
  the engine with no fields, every rule found nothing wrong with it, and the scan reported success
  for something it never read.
- **A scan that collected nothing at all.** A reachable cluster is never empty — kube-system alone
  guarantees pods. Zero resources means the scan did not see the cluster (credentials scoped to
  namespaces they cannot list, the wrong context, a proxy answering with empty lists), so reporting
  100/A+ would be the worst available outcome: indistinguishable from good news.

`cluster.py` is no longer excluded from the coverage gate. It previously was, which is how 145 lines
of the only code path that talks to a real cluster sat untested behind a 97% number.

### The live-cluster path is exercised against a real API server

Coverage on `cluster.py` proves the translation layer is tested; it does not prove the
`kubernetes` client reaches an API server and comes back with resources the rules can read.
`tests/test_cluster_parity.py` closes part of that gap by asserting a manifest scan and a cluster
scan agree on identical input, but both sides of that comparison are fed by the test. A scan that
silently reads nothing is the one failure the parity test cannot see, and it is also the failure
mode the section above is built to catch — so it is worth catching for real rather than in a fake.

`.github/workflows/cluster-integration.yml` therefore provisions a throwaway single-node `kind`
cluster with the CDKTF stack in [`infra/`](infra/), applies `examples/insecure`, runs
`kube-sentinel cluster`, and asserts the resulting SARIF is non-empty before tearing the cluster
down. An empty result set fails the job with the reason spelled out, because against deliberately
insecure fixtures "no findings" means the read path returned nothing, not that the cluster is clean.

It runs on changes to `infra/`, `cluster.py`, `k8s.py` or the insecure examples rather than on every
push: it needs Docker, Node and Terraform and takes minutes, and the path it covers changes rarely.
Like the self-scan workflow, it keeps its SARIF as a build artifact instead of filing intentional
fixture findings as repository alerts.

## Project layout

```
src/kube_sentinel/
├── cli.py          # typer CLI (scan / cluster / harden / rules)
├── parser.py       # multi-doc YAML parsing, recursive directory walk
├── k8s.py          # pod-spec / container navigation helpers
├── models.py       # frozen dataclasses: Severity, Finding, Resource, mappings
├── engine.py       # rule execution, cross-resource checks, scoring/grading
├── harden.py       # restricted-PSS manifest rewriting
├── report.py       # rich table, JSON, SARIF 2.1.0 renderers
├── cluster.py      # optional kubernetes-client live scanning (graceful)
└── rules/
    ├── base.py     # Rule abstraction (per-resource + cross-resource) + registry
    ├── workload.py # KS-WL-* (PSS baseline + restricted)
    ├── rbac.py     # KS-RBAC-* (incl. the RBAC↔workload correlation)
    └── networking.py # KS-NET-*

infra/              # CDKTF (TypeScript) stack: throwaway kind cluster for the
                    # live-cluster integration check. Nothing in src/ imports it.
```

## Development

```bash
pip install -e ".[dev,cluster]"   # cluster extra: needed by the parity tests
ruff check src tests          # lint
ruff format src tests         # format
mypy                          # type-check
pytest --cov=kube_sentinel    # tests + coverage
bandit -r src                 # SAST
pip-audit                     # dependency CVEs
```

The test suite asserts that the insecure examples trip the full range of rules, that the hardened examples produce **zero** findings, that malformed-but-valid manifests (e.g. a null `containers:` field) are handled without crashing, and that emitted SARIF validates against the official [SARIF 2.1.0 JSON schema](https://github.com/oasis-tcs/sarif-spec) (vendored under `tests/fixtures/` so the check runs offline).

It also asserts **input parity**: that a rule firing on a manifest fires on the equivalent live-cluster
object, for a privileged container, a `cluster-admin` ClusterRoleBinding, and a NodePort Service — one
case per rule pack, plus the three scanned together so the cross-resource rules are covered too. Those
fixtures are built as real `kubernetes` client model objects and pushed through `cluster.py`'s own
serialisation, so the expected shape comes from the library rather than from an assumption about it.
This is a shape check, not a cluster check: it cannot verify that the API server returns what the
client's models say it does, and no test here talks to a real cluster.

It also checks the rule catalog against itself: the rule table and the rule count in this README are compared to the registry, so a new rule nobody documented fails CI instead of quietly drifting the numbers apart.

And it runs `harden` against the rule pack, because the remediator claiming a fix the detector still flags would be this project's own defect class turned inward. A fixture built to trip all 23 rules is hardened and rescanned, and the set of rules that still fire must equal the allowlist under [What `harden` rewrites](#what-harden-rewrites) — exactly, not approximately, so a regression that stopped setting one field cannot hide behind a lower total. One assertion there cannot be made with a scan at all: `KS-WL-003` stops looking once `runAsNonRoot: true` is set, so a pod carrying both that and `runAsUser: 0` scans clean while the kubelet refuses to start it. That one reads the hardened document directly.

## Roadmap

- [ ] Configurable rule severity overrides and per-rule suppressions (inline annotations + config file).
- [ ] Helm chart and Kustomize overlay rendering before scanning.
- [ ] Additional rule packs: secrets-in-env, image registry allow-lists, PodDisruptionBudget coverage.
- [ ] Policy bundles for `baseline`-only vs. `restricted` enforcement.
- [ ] JUnit and Markdown report renderers.
- [ ] OCI image distribution and a pre-commit hook.

## References

- [Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
- [CIS Kubernetes Benchmark](https://www.cisecurity.org/benchmark/kubernetes)
- [NSA/CISA Kubernetes Hardening Guide (v1.2)](https://media.defense.gov/2022/Aug/29/2003066362/-1/-1/0/CTR_KUBERNETES_HARDENING_GUIDANCE_1.2_20220829.PDF)
- [MITRE ATT&CK for Containers](https://attack.mitre.org/matrices/enterprise/containers/)
- [SARIF 2.1.0 specification](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)

## License

[MIT](LICENSE) © kube-sentinel contributors
