# AEGIS AWS Infrastructure (Terraform)

All cloud resources live in `ops/terraform/` and target `ap-south-1` across two Availability Zones (`ap-south-1a`, `ap-south-1b`) with zero NAT Gateways, private VPC endpoints, KMS customer-managed keys, Secrets Manager-managed credentials, WAFv2 edge protection, ECS Fargate (read-only root filesystem, non-root UID 10001), RDS PostgreSQL 16 (`FORCE RLS` runtime role, IAM auth + PITR), S3 Object Lock WORM audit storage, and day-one AWS Budgets alerts.

## Directory Layout

- `modules/tagging` — Canonical AWS cost-allocation and data-classification tags.
- `modules/network` — Dual-AZ VPC without NAT Gateways, flow logs, S3 gateway + AWS PrivateLink interface endpoints.
- `modules/identity` — Cognito User Pool (OIDC), least-privilege ECS/RDS IAM roles, GitHub Actions OIDC deploy role.
- `modules/data` — KMS CMKs, RDS PostgreSQL 16 (`db.t4g.*`), ElastiCache Redis (in-transit + at-rest encrypted), S3 Object Lock audit archive + access logs bucket.
- `modules/compute` — ALB (`TLS 1.3`, invalid-header drop), AWS WAFv2, ECS Fargate cluster/services (API + Worker with deployment circuit breaker & auto-rollback), autoscaling.
- `modules/observability` — SNS alert topic, CloudWatch alarms + dashboard, AWS Budgets threshold alarm.
- `envs/dev` & `envs/demo` — Isolated environment root stacks with S3 remote backend examples (`backend.hcl.example`).

## Bootstrap Remote State (One-Time Per AWS Account)

```bash
aws s3api create-bucket --bucket aegis-tfstate-<account-id>-ap-south-1 --region ap-south-1 --create-bucket-configuration LocationConstraint=ap-south-1
aws s3api put-bucket-versioning --bucket aegis-tfstate-<account-id>-ap-south-1 --versioning-configuration Status=Enabled
aws s3api put-bucket-encryption --bucket aegis-tfstate-<account-id>-ap-south-1 --server-side-encryption-configuration '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"aws:kms"}}]}'
aws dynamodb create-table --table-name aegis-tfstate-locks --attribute-definitions AttributeName=LockID,AttributeType=S --key-schema AttributeName=LockID,KeyType=HASH --billing-mode PAY_PER_REQUEST --region ap-south-1
```

Copy `backend.hcl.example` to `backend.hcl`, replace `<account-id>`, and run:

```bash
terraform -chdir=ops/terraform/envs/demo init -backend-config=backend.hcl
terraform -chdir=ops/terraform/envs/demo plan -var-file=demo.tfvars
```

## Verification & Teardown

```bash
make tf-lint
make tf-plan
make cloud-down   # Destroys dev stack cleanly when finished
```

## Estimated Monthly AWS Cost (`ap-south-1`, On-Demand Estimate)

Pricing figures below are transparent engineering estimates based on standard AWS `ap-south-1` list rates when continuously running; stop/destroy ephemeral environments with `make cloud-down` after testing.

| Component | `dev` Configuration | Est. `dev` / mo (USD) | `demo` Configuration | Est. `demo` / mo (USD) |
|---|---|---:|---|---:|
| ECS Fargate (API + Worker) | 1x 0.5 vCPU / 1 GiB + 1x Worker | ~$24 | 2x API + 1x Worker | ~$42 |
| RDS PostgreSQL 16 | 1x `db.t4g.micro`, Single-AZ, 20 GiB gp3 | ~$15 | `db.t4g.small`, Multi-AZ, 50 GiB gp3 | ~$60 |
| ElastiCache Redis | 1x `cache.t4g.micro` | ~$12 | `cache.t4g.micro` Multi-AZ (2 nodes) | ~$24 |
| ALB + WAFv2 | 1 ALB + 1 WebACL + 3 rules | ~$23 | 1 ALB + 1 WebACL + 3 rules | ~$25 |
| VPC Endpoints (Interface x 7 + S3 GW) | Avoids NAT GW data/hourly fees (`$65+` saved) | ~$50 | Avoids NAT GW (`$65+` saved) | ~$50 |
| S3 + KMS + CloudWatch + Secrets | Low demo volume, 1-yr CW retention | ~$6 | Moderate telemetry & snapshots | ~$12 |
| **Total Estimated Monthly** | AWS Budget cap set at **\$150/mo** (`dev.tfvars`) | **~$130/mo** | AWS Budget cap set at **\$250/mo** (`demo.tfvars`) | **~$213/mo** |

> Tip: For short personal dev sessions (<10 hrs/mo), destroying compute/endpoints (`make cloud-down`) reduces monthly spend below **\$15/mo**.
