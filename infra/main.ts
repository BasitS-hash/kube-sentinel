/**
 * Throwaway Kubernetes cluster for kube-sentinel's live-cluster integration check.
 *
 * Why this exists
 * ---------------
 * `kube-sentinel cluster` reads a live API server through kubeconfig, and until
 * now nothing in CI ran that path against a real one. The unit tests cover the
 * translation layer with fakes, and tests/test_cluster_parity.py asserts that a
 * manifest scan and a cluster scan agree on the same input, but neither proves the
 * `kubernetes` client actually talks to an API server and comes back with
 * resources the rules can read. This stack provisions one so that claim gets
 * tested rather than asserted.
 *
 * Why kind instead of EKS or AKS
 * ------------------------------
 * The thing under test is the client-to-API-server path, and a kind control plane
 * is a real API server. A managed cluster would add cloud credentials and per-run
 * spend to a public repository's CI for no extra coverage, and a long-lived
 * cluster would drift away from what the code expects. kind is created and
 * destroyed inside the job.
 *
 * Why one node
 * ------------
 * Every rule in the catalog is workload, RBAC, or networking posture. None of them
 * reads node topology or scheduling, so extra workers would add minutes to the job
 * and cover nothing.
 */
import * as path from "node:path";
import { Construct } from "constructs";
import { App, TerraformOutput, TerraformStack } from "cdktf";
import { KindProvider } from "./.gen/providers/kind/provider";
import { Cluster } from "./.gen/providers/kind/cluster";

/**
 * Where the cluster's kubeconfig lands.
 *
 * The provider treats this as an input, not just a computed attribute, so the
 * path is chosen here rather than discovered afterwards. CI sets
 * KUBE_SENTINEL_KUBECONFIG to a path in the workspace and points KUBECONFIG at
 * the same value, which means no step has to parse Terraform outputs to find it.
 * Left unset, kind would merge into ~/.kube/config and change the current
 * context, so a local run could scan whichever cluster was already selected.
 */
const kubeconfigPath =
  process.env.KUBE_SENTINEL_KUBECONFIG ??
  path.join(process.cwd(), "kube-sentinel-ci.kubeconfig");

/** Pinned so a kind release cannot silently change what CI scans. */
const NODE_IMAGE = "kindest/node:v1.31.4";
const CLUSTER_NAME = "kube-sentinel-ci";

class KubeSentinelCiCluster extends TerraformStack {
  constructor(scope: Construct, id: string) {
    super(scope, id);

    new KindProvider(this, "kind", {});

    const cluster = new Cluster(this, "cluster", {
      name: CLUSTER_NAME,
      nodeImage: NODE_IMAGE,
      kubeconfigPath,
      // The scan step is the next thing that runs, so there is no value in
      // handing back a cluster whose control plane is not serving yet.
      waitForReady: true,
      kindConfig: {
        kind: "Cluster",
        apiVersion: "kind.x-k8s.io/v1alpha4",
        // cdktf renames the provider's `node` block, because `node` is already
        // taken by every Construct.
        nodeAttribute: [{ role: "control-plane" }],
      },
    });

    // The Python step points KUBECONFIG at this rather than relying on a default
    // path, so the job never scans whatever cluster happened to be current.
    // Emitted for a human reading `cdktf output` locally. CI already knows the
    // path, because CI chose it.
    new TerraformOutput(this, "kubeconfig_path", {
      value: cluster.kubeconfigPath,
      description:
        "Path to the kubeconfig for the throwaway cluster. Export as KUBECONFIG before running kube-sentinel cluster.",
    });

    new TerraformOutput(this, "cluster_name", {
      value: cluster.name,
      description: "kind cluster name, used by the teardown step.",
    });
  }
}

const app = new App();
new KubeSentinelCiCluster(app, "kube-sentinel-ci");
app.synth();
