# irohn-gate

Reach a private Kubernetes API server with no VPN, no jump host and no inbound
firewall rule. A client is an [iroh](https://www.iroh.computer/) public key. The gateway runs
in the cluster, makes only outbound connections, and maps each key to a Kubernetes user and
groups through impersonation. Kubernetes RBAC decides what each key can do.


```mermaid
flowchart TD
    kubectl["kubectl"] -->|HTTP| connect["irohn-gate connect<br/>127.0.0.1:8001"]
    connect -->|"iroh: QUIC, end-to-end encrypted,<br/>direct or via relay"| gateway["irohn-gate gateway<br/>in cluster, outbound only"]
    gateway -->|"authorize EndpointId, strip client credentials,<br/>add Impersonate-User / Impersonate-Group<br/>and the service account token"| api["kube-apiserver"]
    api --> rbac["RBAC on the impersonated identity"]
```

## Use

```sh
# 1. Client key. 
mkdir -p ~/.config/irohn-gate
irohn-gate keygen --out ~/.config/irohn-gate/key

# 2. Admin: gateway key, then install the chart with the client added.
irohn-gate keygen --out gateway.key        # prints the gateway EndpointId
kubectl create namespace irohn-gate
kubectl -n irohn-gate create secret generic irohn-gate-key --from-file=secret.key=gateway.key
helm upgrade --install gate charts/irohn-gate -n irohn-gate -f values.yaml
```

`values.yaml` is the only place you edit access. The allowlist and the impersonation RBAC are
both generated from it:

```yaml
clients:
  - id: <client EndpointId>
    name: alice laptop
    user: alice@example.com
    groups: [platform-readonly]   # bind these groups with normal RoleBindings
```

```sh
# 3. Client.
irohn-gate connect --gateway <gateway EndpointId> --key-file ~/.config/irohn-gate/key &
irohn-gate kubeconfig > ~/.kube/irohn-gate.yaml
KUBECONFIG=~/.kube/irohn-gate.yaml kubectl get pods
```

Remove a client by deleting its entry and upgrading the release. Open connections close
when the gateway sees the new ConfigMap.

## Passthrough mode

Use it when users must keep their own Kubernetes credentials (for example
`aws eks get-token`), or when you do not want the gateway to impersonate anyone.

```yaml
clients:
  - id: "<client EndpointId>"
    name: bob laptop
    mode: passthrough
```

```sh
# Copy your normal context and send it through the tunnel.
irohn-gate kubeconfig --passthrough --context my-cluster > ~/.kube/irohn-gate.yaml
```

The key still decides who may reach the API server. The gateway copies bytes: TLS runs from
kubectl to the API server, and no gateway token or impersonation is added. 

## Your own relay

By default irohn-gate uses n0's public relays and address lookup. To depend on neither, run
`charts/iroh-relay` somewhere both clients and the gateway can reach, with a trusted TLS certificate.

```sh
# values.yaml also holds `clients:`; add the gateway id so the relay admits it.
#   gatewayId: "<gateway EndpointId>"
helm upgrade --install relay charts/iroh-relay -f values.yaml --set tls.secretName=relay-tls
helm upgrade --install gate charts/irohn-gate -f values.yaml --set relay.url=https://relay.example.com
irohn-gate connect --gateway <id> --key-file <key> --relay-url https://relay.example.com
```

The relay admits only the listed keys and restarts when the list changes, which drops open
connections briefly. It runs as one replica. With `networkPolicy.enabled`, the gateway may 
not reach private address ranges, so the relay must have a public address.


## Develop

```sh
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check . && uv run ty check
docker build -t irohn-gate:latest .
```

### Tilt

`tilt up` runs the whole loop on a local cluster. You need [Tilt](https://tilt.dev), Helm,
kubectl, Docker and [OrbStack](https://orbstack.dev) with Kubernetes turned on. 

```sh
tilt up
```

Reach the cluster through the tunnel:

```sh
KUBECONFIG=.tilt/kubeconfig kubectl get pods -n irohn-gate-dev
```

Gateway metrics are forwarded to `localhost:9090`. Run `tilt down` to remove everything Tilt
deployed. The default is two replicas with leader election, so you can delete the leader pod
and watch the failover.
