# Local development loop on the OrbStack cluster. Run `tilt up` from this directory.
#
# Tilt builds the image, deploys the chart with throwaway keys, runs lint and tests on every
# change, and runs a local `irohn-gate connect` so kubectl can reach the cluster through the
# tunnel: KUBECONFIG=.tilt/kubeconfig kubectl get pods -n irohn-gate-dev

NAMESPACE = "irohn-gate-dev"
RELEASE = "irohn-gate-dev"  # the chart names the Deployment and the RBAC after the release
LISTEN = "127.0.0.1:8001"
STATE = ".tilt"  # throwaway keys and generated files; git-ignored and docker-ignored

# Never let a stray current-context send this to a real cluster.
allow_k8s_contexts("orbstack")
if k8s_context() != "orbstack":
    fail("Tiltfile is for the orbstack context, not %s" % k8s_context())

# The keys must exist at load time because the chart needs the client's EndpointId.
local("mkdir -p %s" % STATE, quiet = True)
def endpoint_id(name):
    key = "%s/%s.key" % (STATE, name)
    cmd = "test -f {k} || uv run irohn-gate keygen --out {k} >/dev/null; uv run irohn-gate id --key-file {k}"
    return str(local(cmd.format(k = key), quiet = True)).strip()

gateway_id = endpoint_id("gateway")
client_id = endpoint_id("client")

# Written to a file, not passed with --set, so an all-digit id cannot turn into a number.
values = {
    "image": {"repository": "irohn-gate"},
    "logFormat": "text",
    "accessLog": True,
    "clients": [{
        "id": client_id,
        "name": "tilt",
        "user": "alice@example.com",
        "groups": ["irohn-gate-readonly"],
    }],
}
values_file = "%s/values.yaml" % STATE
# Rewrite it only when the content changes: Tilt watches this file, so an unconditional write
# would reload the Tiltfile forever.
local(
    "printf '%s' \"$VALUES\" > {f}.new && (cmp -s {f}.new {f} && rm {f}.new || mv {f}.new {f})".format(f = values_file),
    env = {"VALUES": str(encode_yaml(values))},
    quiet = True,
)

# Namespace, the ticker pod and the group role bindings. The ClusterRole, binding and service
# account in the fixtures file are for running the gateway by hand; the chart makes its own.
fixtures = read_yaml_stream("deploy/dev/orbstack-fixtures.yaml")
k8s_yaml(encode_yaml_stream([
    d for d in fixtures
    if d["kind"] in ("Namespace", "RoleBinding") or (d["kind"] == "Pod" and d["metadata"]["name"] == "ticker")
]))

k8s_yaml(local(
    "kubectl create secret generic irohn-gate-key -n %s --from-file=secret.key=%s/gateway.key --dry-run=client -o yaml" % (NAMESPACE, STATE),
    quiet = True,
))

# OrbStack shares the Docker image store with its cluster, so there is no registry to push to.
docker_build("irohn-gate", ".", only = ["pyproject.toml", "uv.lock", "LICENSE", "src", "Dockerfile"])

k8s_yaml(helm("charts/irohn-gate", name = RELEASE, namespace = NAMESPACE, values = [values_file]))
watch_file(values_file)

# The namespace is its own resource because both workloads need it before they apply.
k8s_resource(new_name = "namespace", objects = ["%s:namespace" % NAMESPACE], labels = ["fixtures"])

# Everything else that is not a workload goes into the gateway resource, or Tilt lists it under
# "uncategorized". They apply in one step, so the Deployment never starts before its Secret.
k8s_resource(
    RELEASE,
    port_forwards = ["9090:9090"],
    labels = ["gateway"],
    resource_deps = ["namespace"],
    objects = [
        "%s:serviceaccount" % RELEASE,
        "%s-leader:role" % RELEASE,
        "%s-leader:rolebinding" % RELEASE,
        "%s-impersonator:clusterrole" % RELEASE,
        "%s-impersonator:clusterrolebinding" % RELEASE,
        "%s-allowlist:configmap" % RELEASE,
        "%s:poddisruptionbudget" % RELEASE,
        "%s:lease" % RELEASE,
        "irohn-gate-key:secret",
        "readonly:rolebinding",
        "editor:rolebinding",
    ],
)
k8s_resource("ticker", labels = ["fixtures"], resource_deps = ["namespace"])

local_resource(
    "checks",
    "uv run ruff check . && uv run ruff format --check . && uv run ty check",
    deps = ["src", "tests", "scripts", "pyproject.toml"],
    labels = ["dev"],
)
local_resource(
    "tests",
    "uv run pytest -q",
    deps = ["src", "tests", "pyproject.toml"],
    labels = ["dev"],
)

# The client side: tunnel from this machine to the gateway pods.
local_resource(
    "kubeconfig",
    "uv run irohn-gate kubeconfig --listen {l} > {s}/kubeconfig".format(l = LISTEN, s = STATE),
    labels = ["client"],
)
local_resource(
    "connect",
    serve_cmd = "uv run irohn-gate connect --gateway {g} --key-file {s}/client.key --listen {l}".format(g = gateway_id, s = STATE, l = LISTEN),
    deps = ["src"],
    resource_deps = [RELEASE, "kubeconfig"],
    labels = ["client"],
)
