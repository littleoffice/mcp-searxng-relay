# Kubernetes deployment

Manifests for running `mcp-searxng-relay` in a Kubernetes cluster.

## Quick start

1. Generate strong tokens — one per identity:

   ```bash
   openssl rand -hex 32
   ```

2. Copy `secret.example.yaml` to `secret.yaml`, fill in real tokens and the fence signing key, and apply it once:

   ```bash
   cp secret.example.yaml secret.yaml
   # edit secret.yaml — replace each REPLACE_ME with a generated token, and the
   # fence-key placeholder with the PEM from:
   openssl genpkey -algorithm ed25519
   kubectl apply -f secret.yaml
   ```

   The fence key is what lets the verifying gateway in front of the relay pin a stable fingerprint; the relay refuses to start while the placeholder is still there.

   `secret.yaml` is intentionally **not** in `kustomization.yaml` so that future `apply -k .` runs cannot accidentally roll back to the placeholder values.

3. Edit `networkpolicy.yaml` for your cluster (ingress controller namespace, SearXNG namespace and labels — see [NetworkPolicy](#networkpolicy)), then apply the Deployment, Service and NetworkPolicy:

   ```bash
   kubectl apply -k .
   ```

4. Verify and port-forward to test:

   ```bash
   kubectl rollout status deployment/mcp-searxng
   kubectl port-forward svc/mcp-searxng 8080:8080
   curl http://localhost:8080/health
   ```

> **Using OAuth instead of static tokens?** If callers authenticate through an
> OIDC provider, you can skip the token Secret entirely: set `MCP_OAUTH_ISSUER`
> and `MCP_OAUTH_AUDIENCE` on the Deployment (from a ConfigMap or a Secret) and
> the HTTP-mode auth requirement is met without `MCP_AUTH_TOKEN_FILE`. For a
> private in-cluster issuer whose CA is not publicly trusted, mount its roots
> and point `MCP_OAUTH_CA_ROOTS` at them. See
> [OAuth 2.0 / OIDC](../../docs/configuration.md#oauth-20--oidc) in the configuration reference.

## What's in here

| File | Purpose |
|---|---|
| `deployment.yaml` | Deployment with `securityContext`, split TCP/HTTP probes, resource requests/limits |
| `service.yaml` | ClusterIP service on port 8080 |
| `networkpolicy.yaml` | Who may reach the relay (ingress controller or fence-gateway, Prometheus) and where it may connect (DNS, SearXNG, public internet) |
| `networkpolicy-searxng.example.yaml` | The matching policy for SearXNG's namespace: only the relay (and, optionally, the web UI's Ingress). Not in `kustomization.yaml` |
| `secret.example.yaml` | Template for the auth-token Secret. Not in `kustomization.yaml`; create your own |
| `ingress.example.yaml` | Template Ingress that terminates TLS via cert-manager. Not in `kustomization.yaml`; copy and edit |
| `kustomization.yaml` | Entry point for `kubectl apply -k .` |

## Deployment shapes

[Session modes](../../docs/configuration.md#session-modes) discusses stateful vs stateless modes at length. The K8s-specific implications:

### Single replica, stateful — *the default in these manifests*

Audit correlation works as designed: each agent gets one session ID for its lifetime, every tool-call log line carries `session_id` and `identity`, joining them post-hoc is trivial. The trade-off is that any rollout — image bump, env change, secret rotation — drops all sessions briefly. Agents have to re-`initialize`, and many MCP clients handle that badly (see [Session modes](../../docs/configuration.md#session-modes)).

If audit correlation is the reason you're running this in K8s at all, this is the right starting point.

### Multiple replicas, stateless

Set `MCP_STATELESS=true` and bump `replicas:` to 2+. Every request is treated as a fresh ephemeral session, so the Service can round-robin between pods with no sticky-session config. Rolling restarts (including token rotation via Secret update) happen with zero connection downtime — old pods drain in-flight requests while new pods come up.

You lose the cross-request `session_id` join key. Audit correlation now relies on `identity` + timestamp + source IP — usable, but less precise than per-session attribution.

You also lose consistent [URL provenance](../../docs/security-model.md#where-a-url-came-from). The addresses a caller has been shown, the source ledger and the key that signs a confirmation question all live in one pod's memory. Round-robined, a caller who searched on pod A and reads on pod B gets asked about, or refused, a URL it was shown; a confirmation answered on the other pod fails; `searxng_session_sources` shows part of the list. If you rely on provenance or the source ledger, prefer [stateful with session affinity](#multiple-replicas-stateful) below.

Fence signatures stay stable across replicas because `deployment.yaml` points every pod at the same `FENCE_SIGNING_KEY_FILE` from the `mcp-auth` Secret. Without it each pod would generate its own key at startup, and the verifying gateway behind the Service would see a different key depending on which pod answered, and a fresh set after every rollout.

This is the right shape if "agents survive every redeploy" matters more than per-session audit precision.

### Multiple replicas, stateful

Possible, but only with sticky-session routing at the Ingress or Service layer so each agent always hits the pod where it initialized. The exact configuration depends on your Ingress controller — `nginx.ingress.kubernetes.io/affinity: cookie` for nginx-ingress, `service.spec.sessionAffinity: ClientIP` at the Service layer if your Ingress doesn't help, similar features in Traefik / Gateway API.

Not provided in these manifests because the right answer is controller-specific. If you need HA *and* audit correlation, this is your path; pick one of these patterns and apply it as a kustomize overlay.

## Token rotation

The server reads `MCP_AUTH_TOKEN_FILE` **once at startup**. Updating the Secret does not affect running pods — the kubelet rewrites the mount file but the process has already loaded its token table.

To rotate:

1. Update the Secret with new tokens.

   For zero-downtime rotation, list the *old* and *new* tokens for each identity in the file — both are accepted until you remove the old one. Standard pattern, same as you'd use with a local token file:

   ```
   alice:OLD_TOKEN_64_HEX_CHARS_x_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
   alice:NEW_TOKEN_64_HEX_CHARS_x_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
   ```

2. Roll the Deployment to pick up the change:

   ```bash
   kubectl rollout restart deployment/mcp-searxng
   ```

3. Once you've confirmed clients have migrated to the new token, remove the old line and roll again.

If you can't tolerate the in-flight session loss of a rolling restart, switch to the multi-replica-stateless shape above; that combination handles secret rotation with no client-visible blip.

## TLS

Two supported shapes:

- **Terminate at an Ingress (recommended).** The pod stays on plain HTTP and cert-manager obtains/renews the certificate. `ingress.example.yaml` is a ready-to-edit template with the `cert-manager.io/cluster-issuer` annotation, a `tls:` block, and a commented Let's Encrypt `ClusterIssuer` (point it at a private ACME CA — e.g. step-ca — by changing `spec.acme.server` and, if its cert is not publicly trusted, `spec.acme.caBundle`). It is not in `kustomization.yaml`; copy it to `ingress.yaml`, edit the host/class, and apply.

- **In-pod TLS.** If you run the relay by itself with no Ingress, it can serve HTTPS directly via the `MCP_TLS_*` variables (see [TLS](../../docs/operations.md#tls)). `deployment.yaml` carries commented entries for both the manual-cert and ACME modes, plus the `443` port, the cert Secret mount, and the writable `emptyDir` ACME cache (which keeps `readOnlyRootFilesystem: true`). For manual certs, a cert-manager `Certificate` resource writing to a Secret pairs well — the relay hot-reloads the pair on renewal without a restart.

## NetworkPolicy

A ClusterIP Service is not private. Without a NetworkPolicy, every pod in every namespace can reach the relay, and anything that can reach SearXNG can search without going through the relay at all. The rule these policies enforce is that each service is reachable only from the one directly in front of it:

```
ingress controller ─▶ [fence-gateway ─▶] relay ─▶ SearXNG
```

`networkpolicy.yaml` (applied by `kustomization.yaml`) covers the relay:

- **Inbound:** your ingress controller's namespace, or, with [fence-gateway](https://github.com/littleoffice/fence-gateway) in front, the gateway's pods only and no Ingress for the relay. With the gateway in `UPSTREAM_MCP_AUTH_MODE=passthrough` this is required: a client's token works at the relay too, so the network is what keeps clients from skipping the gateway. Prometheus is admitted from the `monitoring` namespace for `/metrics`.
- **Outbound:** DNS, SearXNG, and the public internet on ports 80 and 443, with the private, reserved and tunnelling ranges carved out (NAT64, 6to4, Teredo and IPv4-mapped IPv6 can all lead back to private IPv4). This is a second layer under the relay's own SSRF check, not a copy of it; [`ssrf.go`](../../ssrf.go) has the full list. Pages on other ports cannot be fetched. Add a rule for any `FETCH_ALLOWED_HOSTS` / `FETCH_ALLOWED_CIDRS` targets, and for an identity provider that lives on a private address (OAuth key discovery with `MCP_OAUTH_ISSUER`, and the token endpoint with `SEARXNG_USER_TOKEN_MODE=exchange`).

`networkpolicy-searxng.example.yaml` is the other half, for SearXNG's namespace: the relay may reach it, and nothing else. Leave the web UI unpublished unless people need it; if they do, the ingress controller is a deliberate second door, so put single sign-on (e.g. oauth2-proxy via your controller's external-auth annotations) in front of it.

Policies need a network plugin that enforces them. Calico, Cilium and most managed offerings do; plain Flannel accepts the objects and ignores them. Check that it works with a throwaway pod in a namespace that is *not* allowed in. Both of these must time out:

```bash
kubectl -n default run probe --rm -it --restart=Never --image=curlimages/curl -- \
  curl -sS -m 5 http://mcp-searxng.<relay-namespace>.svc:8080/health
kubectl -n default run probe --rm -it --restart=Never --image=curlimages/curl -- \
  curl -sS -m 5 http://searxng.searxng.svc:8080/
```

(Run them from a namespace other than the ones you allowed. `default` works unless that is where you applied the relay.)

The step 4 `kubectl port-forward` check still works: port-forwarding goes through the kubelet, not the pod network. It also means anyone with `pods/portforward` RBAC in the namespace can reach the relay directly, so keep that right narrow.

## Things deliberately omitted

- **HorizontalPodAutoscaler.** Only useful in stateless mode (HPA on a stateful service breaks session affinity). If you've adopted stateless multi-replica and have load to justify it, add one targeting CPU at ~70%.
- **PodDisruptionBudget.** Worth adding (`minAvailable: 1`) once you have 2+ replicas and use voluntary disruption controls (cluster autoscaler, node drains).
- **Secret rotation automation.** External Secrets Operator, Vault Agent Injector, CSI Secrets Store all work with `MCP_AUTH_TOKEN_FILE` unchanged because they all end at "a file exists at this path". Pick the one your platform already uses; no code changes here.

## Rate limiting and multi-replica deployments

The server ships with per-caller rate limiting enabled by default (5 rps sustained, burst 10, see [Rate limiting](../../docs/configuration.md#rate-limiting) for the `MCP_RATE_LIMIT_*` variables). Two K8s-specific notes worth being aware of:

- **Buckets are in-process, not shared across pods.** Each replica maintains its own token-bucket store. In a multi-replica deployment a caller's effective rate is `(replicas × MCP_RATE_LIMIT_RPS)` if traffic is round-robined, with the floor being `MCP_RATE_LIMIT_RPS` when sticky-session routing pins them to one pod. This is usually what you want — the limit scales with the cluster — but if you need a globally-enforced budget, terminate the limit at the Ingress layer instead and set `MCP_RATE_LIMIT_RPS=0` on the pods.
- **Exempt your monitoring scraper.** Prometheus's `/metrics` polling itself is not rate-limited (see [Rate limiting](../../docs/configuration.md#rate-limiting)), but any other identity you use for monitoring or CI that hits `/` should be added to `MCP_RATE_LIMIT_EXEMPT`. Example: set `MCP_RATE_LIMIT_EXEMPT=ci,uptime-monitor` in the Deployment's env so those identities skip the limiter entirely.

## External secret stores

Because the server only cares about a readable file at `MCP_AUTH_TOKEN_FILE`, anything that materialises a file inside the container works without modification:

- **[External Secrets Operator](https://external-secrets.io/)** — syncs from Vault, AWS Secrets Manager, GCP Secret Manager, Azure Key Vault, et al. into a native `Secret` resource. Apply your `ExternalSecret`, then the rest of these manifests work unchanged.
- **[Sealed Secrets](https://github.com/bitnami-labs/sealed-secrets)** — commit encrypted secrets to git; the controller decrypts to a regular `Secret` in-cluster. Replaces step 2 of the quick start.
- **[Secrets Store CSI Driver](https://secrets-store-csi-driver.sigs.k8s.io/)** — mounts from the upstream secret manager directly, no `Secret` resource. Point `MCP_AUTH_TOKEN_FILE` at the CSI mount path.

In all three cases the Deployment manifest above is unchanged; only the secret-creation step (#2 in the quick start) is replaced.
