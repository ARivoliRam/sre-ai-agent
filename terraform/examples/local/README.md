# Local SRE agent on Docker Desktop

The default deployment uses the Helm provider and the bundled chart. It targets
the docker-desktop context in ~/.kube/config and the sre-local namespace.
The poller uses cluster-wide read permissions and sends signals to one shadow
incident engine. Incidents are held in memory and disappear on restart.
There is no SQS queue, PostgreSQL, Bedrock analyst, Ask AI UI, ticket delivery
or Prometheus enrichment. No AWS account or emulator is needed.

## Optional GitHub Code Analyser

Set `github_analyser_enabled = true` to install the Code Analyser with OpenShell, the multi-agent UI and the local model configuration. Prepare the `sre-local` namespace, credentials and images as described in the [GitHub setup guide](../../../docs/code-analyser.md#local-github-and-openshell). Use only one Terraform root to manage the gateway. The shared cluster controller survives disabling the analyser.

## Prepare local images

The two local examples use `localhost:8082/docker-local/k8sengine:dev` and
`localhost:8082/docker-local/incident-engine:dev`. Check that JFrog has a Docker
local repository named `docker-local` and your user has deploy permission.
If the local JFrog tunnel is down, start it in another terminal.

```sh
kubectl --context docker-desktop -n jfrog port-forward svc/jfrog-artifactory 8082:8082
```

From the repository root, log in interactively with your JFrog user and token.
Docker stores the login using your configured credential helper.

```sh
docker login localhost:8082
tools/build-images.sh --local --push --load-kind
```

The script checks the Docker Desktop kind nodes, builds both images for the
host architecture, pushes each to JFrog and imports the same tag into the nodes.
This avoids pulling from the Mac's loopback address inside Kubernetes.
Both examples use `imagePullPolicy: Never`. Repeat the import after recreating
nodes. Restart existing workloads to use a rebuilt dev tag.

- Use `--local` alone to build without uploading or importing.
- Omit `--push` for offline node loading, or omit `--load-kind` for publishing only.
- Override the node list with `KIND_NODES="desktop-worker desktop-control-plane"`.
- Select individual components after the flags. For example, `--local --push strands-agent`
  publishes the image named `strands-sre-agent`.
- If using `--registry HOST/REPO` or `-v TAG`, update the corresponding registry
  and tag in the selected Terraform example to match.
- Without `--local`, the existing ECR workflow remains the default.

## Preview and run

Use Terraform 1.9.2 or newer and Helm 3. From the repository root run

```sh
cd terraform/examples/local
helm template sre-local ../../modules/sre-agent/chart -n sre-local -f values.yaml
terraform init
terraform validate
terraform plan -out=local.tfplan
```

After reviewing the plan, run `terraform apply local.tfplan` to install.
Forward the API with the following command.

```sh
kubectl --context docker-desktop -n sre-local port-forward svc/incident-engine 18080:8080
```

Check http://localhost:18080/readyz and http://localhost:18080/v1/report.
Use `terraform destroy` from this directory to remove the local release.
