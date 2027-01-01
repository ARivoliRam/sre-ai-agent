# OpenShell sandbox for the code analyser

OpenShell gives the [code analyser](code-analyser.md#openshell-sandbox) a temporary workspace for a Git clone and Terraform formatting checks. The gateway runs as a separate Helm release in the `openshell` namespace. Prime, the Incident Manager and the other chat specialists continue to run in the Strands service.

## CodeQL scan

With `code_analyser.openshell.codeql_image` the analyser can also run a **CodeQL** scan in a sandbox (`codeql_scan`, read-only: it changes nothing). Build the image from `src/code-analyser/sandbox/Dockerfile.codeql` on top of the plain sandbox image (see the header of that file for the build arguments: the CodeQL bundle version and its sha256; the bundle carries the query packs, so a scan downloads nothing). The clone happens in the sandbox as before; then `codeql database create --build-mode=none` and `codeql database analyze` with the `security-extended` suite run there and the CSV result comes back to the pod, which summarises it (counts per severity, the rules that fired most, the first findings inside the dependency update scope).

- **No build:** packages are not restored in the sandbox, so some data flows are not seen. A clean result is not proof.
- **Licence:** the CodeQL CLI is licensed by GitHub for open source and, for private code, with GitHub Advanced Security / Code Security. Confirm your licence covers this use before enabling it.
- **Limits:** the bundle is x86_64 (the sandbox nodes must be amd64) and a scan can take many minutes (`CODEQL_TIMEOUT_SECONDS`, default 1500). The sandbox's network policy stays as it is: nothing but the Azure DevOps clone is reachable.
- Dependency (package) vulnerabilities are a different check: `get_dependency_vulnerabilities` reads OSV for the NuGet packages of a repository; CodeQL does not do that.

```hcl
code_analyser = {
  openshell = {
    # ...
    codeql_image = "<registry>/code-analyser-sandbox-codeql:<tag>"
  }
}
```

## Sandbox boundary

OpenShell is used for the analyser's Git clone and Terraform formatting check. It does not run the chat agents, model planning, or pull-request publication.

| Stage | Runs where | Boundary |
| --- | --- | --- |
| Clone and fetch | OpenShell sandbox | The Azure DevOps provider supplies the credential through the gateway proxy. Its profile allows Git clone/fetch to the configured organisation, not push. |
| Target and change limits | Incident engine and analyser pod | The repository map and fix runbook define the repository, branch and allowed files. The analyser checks the proposed plan and final diff against those limits. See [Runbooks](runbooks.md). |
| YAML validation and other analysis | Analyser pod | The checkout returns from the sandbox; model planning, YAML parsing and the plan/diff guards run here. |
| Terraform formatting | OpenShell sandbox | Only changed `.tf` and `.tfvars` files are uploaded for `terraform fmt -check`. Terraform does not run `init`, use providers or access cloud services. |
| Commit, push and PR creation | Analyser pod | The analyser retains its PAT and publishes the change; the sandbox cannot push. |

## Local GitHub gateway

Follow the [GitHub demo setup](code-analyser.md#local-github-and-openshell) for the single Code Analyser deployment switch, network probes, existing gateway migration and read-only clone profile. GitHub requires OpenShell and mTLS. The analyser refuses a failed clone or unavailable sandbox check. The fallback described below applies only to optional Azure DevOps isolation.

## Provision the gateway

The AWS module exposes two independent switches. `openshell_gateway.enabled` installs the controller and gateway. `code_analyser.openshell.enabled` directs the analyser to a gateway. Both default to `false`. The platform stack owns VPC CNI configuration.

1. Configure the module’s `alekc/kubectl` provider. Check the target nodes with the two Jobs in `terraform/modules/sre-agent/files/openshell/landlock-probe.yaml`. Both should report `RESULT PASS` for Landlock and seccomp user notification.
2. Run `preflight-network-policy.sh` with the intended `CONTEXT` from the same helper directory. Review existing NetworkPolicies, enable VPC CNI NetworkPolicy enforcement in that cluster, then run `verify-network-policy.sh` with the same context. The module requires the caller to set `openshell_gateway.network_policy_enforced = true` after enforcement is in place.
3. Use `mirror.sh` in that directory to prepare the chart and image mirrors. It previews by default and publishes with `--push`. Set `JFROG_REPO` for the script and `openshell_gateway.chart_repository` for Terraform to the same OCI repository, for example `oci://registry.example.com/charts`. Set `openshell_gateway.image_registry` and `openshell_gateway.agent_sandbox_controller_image` to the image locations used by this cluster.
4. Enable `openshell_gateway.enabled`. The module applies the vendored Agent Sandbox controller and CRD, then installs the OpenShell chart (default `0.1.10`) with `ebs-gp3` storage. Check both workloads after deployment.

```bash
kubectl -n agent-sandbox-system get pods
kubectl -n openshell get pods,svc,pvc
```

## Connect the analyser

Build the sandbox image from `src/code-analyser/sandbox/Dockerfile`. It supplies Git, tar, base64, a shell and Terraform. Record its full registry reference for the analyser configuration.

1. Copy the gateway’s client TLS Secret into the analyser namespace. Refresh the copy when the gateway client certificates rotate. With the default namespaces and Secret name:

    ```bash
    kubectl -n openshell get secret openshell-client-tls -o json |
      jq 'del(.metadata.namespace,.metadata.resourceVersion,.metadata.uid,.metadata.creationTimestamp,.metadata.managedFields,.metadata.ownerReferences)' |
      kubectl -n sre-agent apply -f -
    ```

2. Connect the OpenShell CLI to the gateway using its client bundle. In the gateway’s `default` workspace, import a copy of `src/code-analyser/sandbox/azure-devops-profile.yaml` with the organisation filled in. Create the `azure-devops` provider with a Code (read) PAT supplied as `ADO_PAT`.

    ```bash
    openshell profile lint -f azure-devops-profile.yaml
    openshell profile import -f azure-devops-profile.yaml
    ADO_PAT="<PAT with Code read>" openshell provider create --name azure-devops --type azure-devops --credential ADO_PAT
    ```

3. Add the following fields to the existing `code_analyser` input. Use the workspace that owns the provider and the Secret name from step 1.

    ```hcl
    dry_run = true
    openshell = {
      enabled    = true
      endpoint   = "openshell.openshell.svc.cluster.local:8080"
      workspace  = "default"
      image      = "<registry>/code-analyser-sandbox:<tag>"
      providers  = ["azure-devops"]
      tls_secret = "openshell-client-tls"
    }
    ```

## Verify execution and fallback

Run a dry-run change, inspect the analyser logs for sandbox clone or check failures, and compare the diff and check results with the local path. A successful dry run alone does not establish which workspace ran it. On sandbox setup, clone or transfer failures the analyser can switch to the local checkout and log a warning. A completed formatting check that reports invalid Terraform still counts as a failed check. The analyser can therefore continue during a gateway outage.

### Recorded staging comparison

An earlier staging Job compared the same edits through both workspaces. These timings describe those runs. The node probe recorded Bottlerocket 1.67.0, kernel 6.18.51, Landlock ABI 7 and seccomp user notification. Sandbox pods had a controller owner, which mattered for the cluster’s admission policy.

| Edit | Result | Time local / sandbox |
| --- | --- | --- |
| A value changed in `env/staging/vars.tfvars` of the platform stack | identical (`terraform fmt` fails in both: the original file also failed the check) | 1 s / 20 s |
| A new Terraform file that `terraform fmt` rejects | identical (fails in both) | 1 s / 35 s |
| A clean new Terraform file | identical (passes in both) | 1 s / 30 s |
