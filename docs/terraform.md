# Terraform (AWS, optional)

## What it builds
One small EC2 instance running k3s in its own VPC, so I can put the Helm chart on a real server instead of kind. It's optional: the project runs fine without it.

- VPC, one public subnet, internet gateway, route table
- Security group with **only** SSH (22) and the Kubernetes API (6443), and only from one CIDR that I give it (`0.0.0.0/0` is rejected by a validation rule)
- IAM role with just `AmazonSSMManagedInstanceCore`, so I can get a shell through Session Manager without opening SSH at all
- Ubuntu 24.04 instance, encrypted gp3 volume, IMDSv2 only, k3s installed by `user_data` at a pinned version

## Use it
```bash
cd terraform
cp terraform.tfvars.example terraform.tfvars   # set allowed_cidr to my IP/32
terraform init
terraform plan
terraform apply
# wait ~2 minutes for k3s, then:
terraform output kubeconfig_hint     # run the command it prints
export KUBECONFIG=$PWD/kubeconfig.yaml
kubectl get nodes
terraform destroy                    # when I'm done, so it stops costing money
```
AWS credentials come from the usual places (`aws configure`, `AWS_PROFILE`, or env vars). None are in the repo.

## Cost, honestly
`t3.micro` is the free-tier size but only has 1 GB of memory, which is not enough for k3s plus PostgreSQL, Redis and the app. I default to `t3.small`, which costs a few dollars a month, so I run `terraform destroy` after each session.

## State and secrets
State is local on purpose (simple, no extra AWS resources). `.gitignore` blocks `*.tfstate*`, `*.tfvars`, `.terraform/`, `*.pem`, `*.key` and kubeconfig files; only `terraform.tfvars.example` is tracked. State can contain sensitive values, so a team setup would use an S3 backend with locking and encryption.

## Trade-offs / what I'd improve
- Single node, single AZ, public subnet. A real setup would use private subnets and a load balancer.
- The k3s and Helm install scripts are downloaded and run at boot. I pinned the k3s version but not the Helm installer.
- I ran `terraform fmt` and `terraform validate` (provider 5.82.2) but never `plan` or `apply`, because I have no AWS account access in my sandbox. Nothing here has created real resources yet.
- I did not commit `.terraform.lock.hcl`; I'll commit it after my first real `terraform init` on my laptop.
