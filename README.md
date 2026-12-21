# terraform-aws-cyber-essentials

Cyber Essentials v3.3 for an AWS account, as Terraform: the settings that can be enforced, the patching that has to happen within 14 days, and AWS Config rules that show an assessor each control is in place.

Cyber Essentials is the UK government-backed certification most UK suppliers are asked for. Since April 2026 cloud services cannot be left out of scope, and missing MFA on a cloud service or a critical update older than 14 days is an automatic fail. On AWS (IaaS) most of the five controls are yours to configure. This module covers the parts Terraform can do and lists the rest.

> Guidance, not a certificate. The control map explains every choice; your Certification Body has the final word.

## What it sets up

| Control | Resources |
|---|---|
| Firewalls | Config rules for SSH, RDP and database ports open to the internet, open default security groups and public RDS. Optional: empty every default security group |
| Secure configuration | IMDSv2 by default for new instances, account-level S3 Block Public Access, Config rule for root access keys |
| Security update management | Patch baselines (Amazon Linux 2023/2, Ubuntu, Windows) approving critical and important security updates within 0 to 7 days, weekly install on every SSM-managed instance, daily compliance scan, Amazon Inspector for EC2 and ECR, Config rules for unmanaged and non-compliant instances |
| User access control | IAM password policy (12 characters, no complexity rules, no forced expiry, as Cyber Essentials asks), a require-MFA policy for IAM groups, Config rules for root MFA, console MFA and unused credentials |
| Malware protection | GuardDuty with Malware Protection for EC2 |
| Evidence | 14 AWS Config rules tagged by control; optional Config recorder and bucket |

What Terraform cannot do (MFA in IAM Identity Center, separate admin accounts, documenting firewall rules, anti-malware on Windows, application allow listing on Linux) is in [docs/control-map.md](docs/control-map.md) and in the `manual_steps` output.

## Registries

- Terraform Registry: [oreondev/cyber-essentials/aws](https://registry.terraform.io/modules/oreondev/cyber-essentials/aws)
- OpenTofu Registry: [oreondev/cyber-essentials/aws](https://search.opentofu.org/module/oreondev/cyber-essentials/aws)

## Usage

```hcl
provider "aws" { region = "eu-west-2" }

module "cyber_essentials" {
  source  = "oreondev/cyber-essentials/aws"
  version = "~> 0.1"

  require_mfa_for_groups = ["developers", "admins"]
  create_config_recorder = true # false where AWS Config already records (Control Tower)
}
```

Regional resources (Config rules, patching, GuardDuty, Inspector, IMDS default) apply to the provider's region; add a module block per region you use, with `manage_account_settings = false` on all but one (the password policy and the MFA policy are account-wide).

Before applying in an existing account:
- `block_s3_public_access = true` stops every public bucket. Check nothing serves public files straight from S3.
- `lock_default_security_groups` (off by default) removes all rules from default security groups. Check nothing uses them.
- The weekly install reboots instances when a patch needs it. Use `patch_install_target_tag` to start with a tagged subset, or change `patch_install_schedule`.
- If GuardDuty is already on in the region, pass `guardduty_detector_id`.

## Cost

Mostly small: AWS Config charges per rule evaluation and per recorded item, Inspector per instance and image scanned, GuardDuty by events and volume scanned. For a typical small account this is tens of pounds a month; check the AWS pricing pages for your volumes. Set `enable_inspector` or `enable_guardduty` to `false` to leave them out.

## Tests

`terraform test` runs offline with a mocked AWS provider: rule counts, the patch delay rule, the password policy and the opt-in pieces. CI also runs `tflint` and `trivy`.

## Why this exists

UK customers increasingly ask suppliers for Cyber Essentials, and the cloud account is where small teams most often fail it. If you would like the account reviewed against these controls, and the gaps fixed, see our fixed-price [AWS security review](https://www.oreonit.com/security-review-for-aws/).

## Licence

MIT. See [LICENSE](LICENSE). Built by [Oreon IT](https://www.oreonit.com).
