# SRE agent with local AWS emulation

This root calls the shared sre-agent module with Docker Desktop Kubernetes
and an existing Moto server in the aws-emulator namespace. Use fresh local
state. Leave staging and any existing AWS state separate. The earlier
[inline example](../local/README.md) works without Moto.

Terraform uses loopback for STS, IAM and SQS. It expects Moto's default account
123456789012. It creates a signal queue, a dead-letter queue, and an incident
engine role with a queue-scoped policy. The role models the AWS configuration.
Docker Desktop has no EKS Pod Identity binding. The engine uses dummy test
credentials and the [Boto3 service endpoint setting](https://docs.aws.amazon.com/sdkref/latest/guide/feature-ss-endpoints.html)
to reach http://moto.aws-emulator.svc.cluster.local:4566. This setup does not
test real IAM enforcement. The health poller reads cluster-wide Kubernetes
resources and sends signals to the shadow engine. External ticketing, Bedrock,
Ask AI and RDS are disabled. Incident history disappears on engine restart.
Restarting Moto clears emulated resources. Reconcile Terraform after a reset.

## Prepare and preview

Follow [the JFrog build and import instructions](../local/README.md#prepare-local-images). Both dev
images must be loaded on the Docker Desktop nodes. Keep the Moto tunnel open
during Terraform operations. If it is down, start it in another terminal.

```sh
kubectl --context docker-desktop -n aws-emulator port-forward svc/moto 4566:4566
```

From the repository root, using Terraform 1.9.2 or later, run

```sh
cd terraform/examples/local-moto
terraform init
terraform validate
terraform plan -out=local.tfplan
```

A fresh plan should add six resources including the namespace and Helm release.
After reviewing it, install with `terraform apply local.tfplan`. For cleanup
use `terraform destroy` from the same directory with Moto still reachable.

## Check the deployment

```sh
kubectl --context docker-desktop -n sre-moto get pods
kubectl --context docker-desktop -n sre-moto port-forward svc/incident-engine 18081:8080
```

Check http://localhost:18081/readyz and http://localhost:18081/v1/report.
The [Moto dashboard](http://localhost:4566/moto-api/) shows emulated resources.
