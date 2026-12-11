# Cyber Essentials v3.3 on AWS: what this module does, and what it cannot

Source: NCSC, *Cyber Essentials: Requirements for IT Infrastructure v3.3*, effective 27 April 2026 (IASME question set "Danzell"). Quotes below are from that document. On IaaS, "the applicant organisation is always responsible for ensuring all controls are implemented"; AWS handles the physical layer and the hypervisor, you handle everything you configure. Cloud services "cannot be excluded from scope".

This map is guidance for preparing an assessment, not a certificate. Your Certification Body has the final word.

## Firewalls

| Requirement | Module | You |
|---|---|---|
| "block unauthenticated inbound connections by default" | Security groups deny inbound by default. Config rules report SSH open to the internet (`INCOMING_SSH_DISABLED`), other admin and database ports open to the internet (`RESTRICTED_INCOMING_TRAFFIC`), open default groups and public RDS instances. Optional: `lock_default_security_groups` empties every default group | Fix what the rules report |
| Admin interfaces not reachable from the internet, unless MFA or an IP allow list protects them | Reported by the same rules | Use SSM Session Manager or a VPN instead of open SSH/RDP |
| "inbound firewall rules are approved and documented by an authorised person, and include the business need" | – | Keep the security group code in Git; the pull request review is the approval and the description is the business need |
| Remove rules no longer needed | – | Review open rules at least yearly |

## Secure configuration

| Requirement | Module | You |
|---|---|---|
| Remove or disable unnecessary accounts, change default passwords | Config rule: no access keys on the root user | Root user: MFA, no keys, used only for root-only tasks |
| Remove unnecessary software and services | – | Build from minimal images (Amazon Linux 2023, Ubuntu minimal, Windows Server Core) |
| Users authenticated before access to data | IMDSv2 required by default for new instances (stops credential theft through SSRF); account-level S3 Block Public Access | Check no bucket needs to be public; serve public files through CloudFront |
| Auto-run disabled | – | Windows: Group Policy or SSM State Manager |

## Security update management

| Requirement | Module | You |
|---|---|---|
| Critical and high-risk updates (or CVSS v3 7+, or unrated) "within 14 days of release" | Patch baselines for Amazon Linux 2023/2, Ubuntu and Windows approve critical and important security updates after `patch_approval_delay_days` (0 to 7; Ubuntu at once); weekly install on every SSM-managed instance; daily compliance scan. The variable refuses a delay that could break the 14-day limit with a weekly window | Make sure every instance runs the SSM agent (Config rule `EC2_INSTANCE_MANAGED_BY_SSM` reports the ones that do not) |
| "automatic updates enabled where possible" | The weekly install | Container images: rebuild and redeploy at least every 14 days; Inspector reports ECR images with critical findings |
| Software "licensed and supported", removed when unsupported | Inspector scans EC2 and ECR | Replace end-of-life operating systems and runtimes. For EKS and RDS versions see [terraform-aws-extended-support-guard](https://github.com/oreondev/terraform-aws-extended-support-guard) |

## User access control

| Requirement | Module | You |
|---|---|---|
| "authentication to cloud services must always use MFA" (automatic fail since April 2026) | Config rules: root MFA, console MFA, IAM user MFA. A require-MFA policy you attach to IAM groups denies everything but MFA setup until the user signs in with MFA | IAM Identity Center or your identity provider: require MFA in its own settings. Prefer Identity Center over IAM users |
| Where passwords are used: 12+ characters, no maximum, no forced expiry, no complexity rules (8 + a common-password deny list is the other option) | IAM password policy: 12 characters, no complexity, no expiry. AWS has no deny list, so 8 is refused | – |
| Unique accounts; a process to create and approve them; remove them when no longer needed | Config rule: credentials unused for 45 days | A joiner/leaver checklist; no shared logins |
| "separate accounts to perform administrative activities only" | – | Separate admin and everyday identities (two Identity Center users, or one user with separate admin and read-only permission sets used deliberately) |

## Malware protection

| Requirement | Module | You |
|---|---|---|
| At least one of: anti-malware software (Windows and macOS only), or application allow listing (all devices) | GuardDuty with Malware Protection for EC2 scans EBS volumes when it sees suspicious behaviour. Useful detection, but not itself one of the two options | Windows servers: Microsoft Defender Antivirus on, real-time protection, signatures updated. Linux servers: the only option the document names is application allow listing (for example `fapolicyd` on Amazon Linux/RHEL, or a locked-down container image with a read-only root filesystem). Confirm your approach with your Certification Body |

## Evidence for the assessor

`terraform output config_rule_names` lists the rules by control. In the AWS Config console, filter rules by the `CyberEssentialsControl` tag; Patch Manager's compliance report covers updates; IAM's credential report covers accounts and MFA.
