# Read-only enterprise pilot

Build from the repository root. The image runs as an unprivileged user. The offline walkthrough uses a disposable working directory and includes release impact and the independently approved case attachment.

```bash
docker build -f deploy/pilot/Dockerfile -t wardlattice-pilot:local .
docker run --rm --network none --read-only --tmpfs /tmp:rw,nosuid,nodev,size=16m wardlattice-pilot:local demo
```

For a company-controlled environment, use a reviewed base image digest through `PILOT_BASE_IMAGE`, publish the built image in the company's registry and set the Job image to the corresponding digest. The repository supplies a build and a one-shot Job. The operator controls distribution, credentials and the target environment.

## Check the pilot's provider scopes

Review `pilot.yaml` and substitute the tenant, repository numbers, resource names, namespaces, Kubernetes UIDs, index and API key ID. Create the pilot namespace and mount the externally provisioned `wardlattice-pilot-credentials` Secret with `github-token` and `elastic-api-key` keys. The GitHub credential is a short-lived installation token. The Elastic credential is the encoded API key. Keep both outside source control. Allow access to the pinned repository, the two exact Kubernetes objects and the one Elastic index.

The Job uses its projected Kubernetes identity and CA. The namespace Roles limit each Kubernetes read to one named object. The check verifies repository owner and repository IDs against GitHub's installation listing, checks the named Argo CD Application and EKS Deployment UIDs, and verifies the Elastic API key ID and a bounded count request on the configured index. The JSON report contains provider status, reason and check time. It omits raw provider data and secrets. Refresh the check when rotating credentials or changing scope. [GitHub installation repositories](https://docs.github.com/en/rest/apps/installations#list-repositories-accessible-to-the-app-installation) · [Elastic authenticate API](https://www.elastic.co/docs/api/elasticsearch/operation/operation-security-authenticate)

After reviewing the manifest and supplying the secrets, apply it in the authorized pilot environment and read the Job log.

```bash
kubectl apply -f deploy/pilot/pilot.yaml
kubectl -n wardlattice-pilot logs job/wardlattice-pilot-check
```

Run the Job separately for each application under review. Exit code 1 means at least one source needs review. Exit code 2 indicates invalid input. This milestone covers scoped access checks. Continuous collection and production service conformance require the subsequent intake and operational workstreams.

New local pilot databases are created with owner-only permissions. Keep their parent directories under operator control and review access to existing databases and SQLite sidecar files before deploying.
