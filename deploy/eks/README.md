# Private Wardlattice review service on EKS

This Kustomize base runs the authenticated application review queue as a single-replica service on an existing EKS cluster. Analysts can view and assign application reviews through a company-managed sign-in proxy. The service uses the pilot image and retains review state on an operator-owned volume. The [EKS platform chart](workloads/README.md) can install this same reviewer, optional logging and staging canary services, and the batch jobs. Use the [pilot intake workflow](../pilot/evidence-intake.md) for evidence inputs. See the [Snowflake and Panther integration plan](../../docs/adoption/snowflake-panther.md) for those providers.

## Prepare the cluster

- Use an EKS Kubernetes version and EBS CSI configuration that support `ReadWriteOncePod`. Provide an encrypted EBS StorageClass with `WaitForFirstConsumer` and a retention policy that fits your backup requirements. Use `storage.example.yaml` to provision the `wardlattice-review-state` claim separately from the application rollout. [Amazon EBS CSI](https://docs.aws.amazon.com/eks/latest/userguide/ebs-csi.html) · [Kubernetes volume access modes](https://kubernetes.io/docs/concepts/storage/persistent-volumes/#access-modes)
- Create the `wardlattice-review` namespace with the restricted Pod Security Standard. Enable and verify NetworkPolicy enforcement on the workload nodes. Use fail-closed policy enforcement at startup, and review other policies for broader allowances. Keep the `wardlattice-access` namespace in platform-team custody and prevent unauthorized pods from assuming the proxy label. The queue has a private ClusterIP and the supplied policy allows port 8080 only from pods labeled `app.kubernetes.io/name=wardlattice-review-proxy` in that namespace. It denies workload egress. [EKS network policies](https://docs.aws.amazon.com/eks/latest/userguide/cni-network-policy.html)
- Supply the `wardlattice-review-access` Secret in the review namespace through your secret management workflow. Its `access.json` key holds the [review access policy](../pilot/review-queue.md) with the tenant, issuer, audience, signing keys, scope and reviewer application assignments. Update the policy and roll out the workload when access policy or pinned keys change.
- Build the [pilot image](../pilot/README.md) from a reviewed base image, publish it to your registry, and pin its digest in a Kustomize overlay. The application needs no IAM role or Kubernetes API permissions. The image registry pull and storage provisioner use their own platform-managed identities.

## Install

Place an overlay alongside this base in your GitOps checkout. Substitute your actual registry repository and digest. Create the namespace, Secret and volume claim before syncing. A dynamic volume claim using `WaitForFirstConsumer` binds when the pod is scheduled.

```yaml
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - ../eks
images:
  - name: registry.example.invalid/wardlattice-pilot
    newName: ACCOUNT.dkr.ecr.REGION.amazonaws.com/wardlattice-pilot
    digest: sha256:REPLACE_WITH_IMAGE_DIGEST
```

Point an Argo CD Application at the overlay, or apply it with kubectl.

```bash
kubectl apply --dry-run=server -k deploy/eks-overlay
kubectl apply -k deploy/eks-overlay
kubectl -n wardlattice-review rollout status deployment/wardlattice-review
```

Configure your approved HTTPS sign-in proxy to forward to `wardlattice-review.wardlattice-review.svc:8080` and supply a short-lived, audience-bound enterprise bearer token. The review API validates that token and application scope independently. The proxy should enforce TLS, rate limits and bounded request handling. Use your platform's encrypted in-cluster transport where needed. Limit Kubernetes exec and port-forward privileges to operators. The service is designed for bounded pilot traffic.

## Load a reviewed dossier

Use the [release impact workflow](../../defense/release-lineage.md#compare-application-security-evidence) to produce the approved review dossier outside the pod. An authorized operator can register it using the existing queue CLI within the deployment. Standard input keeps the dossier outside command arguments and container logs. Limit this workflow to a reviewed input and audit the operator action.

```bash
kubectl -n wardlattice-review exec -i deploy/wardlattice-review -- sh -c '
  set -eu
  umask 077
  dossier=$(mktemp /tmp/wardlattice-dossier.XXXXXX)
  trap "rm -f \"$dossier\"" EXIT
  head -c 8388609 > "$dossier"
  python scripts/run_pilot_review_queue.py \
    --database /var/lib/wardlattice/reviews.db \
    --access-policy /etc/wardlattice/access/access.json \
    register --dossier "$dossier"
' < impact.json
```

Verify that the proxy shows the item to its scoped reviewer and returns an authorization error for an invalid token. From a pod without the proxy identity, verify that the review port is blocked. Restart the review pod and verify the same dossier and assignments remain visible. Rehearse backup restoration and image rollback before onboarding real applications. Upgrades recreate the pod and can briefly interrupt service. The SQLite queue and one EBS volume are a single-writer pilot.

The scope check Job in [the existing pilot](../pilot/README.md) remains separate. Scheduled provider intake, automatic dossier registration, packaged SSO, multi-replica state and deployment qualification in the adopter's EKS cluster are follow-on work.
