data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  region     = try(data.aws_region.current.region, data.aws_region.current.name)
  account_id = data.aws_caller_identity.current.account_id
  name       = var.name_prefix
}

# =============================================================== 1. Firewalls
# CE v3.3: "block unauthenticated inbound connections by default"; keep admin interfaces off the internet unless
# protected by MFA or an IP allow list. Security groups already deny inbound by default; the Config rules below
# report the rules that open SSH, RDP, database or other admin ports to the internet, and public RDS instances.

data "aws_vpcs" "all" {
  count = var.lock_default_security_groups && var.vpc_ids == null ? 1 : 0
}

resource "aws_default_security_group" "locked" {
  for_each = var.lock_default_security_groups ? toset(var.vpc_ids != null ? var.vpc_ids : data.aws_vpcs.all[0].ids) : toset([])
  vpc_id   = each.value
  # No ingress or egress blocks: every rule is removed, so nothing can rely on the default group by accident.
  tags = merge(var.tags, { Name = "default (locked by ${local.name})" })
}

# =============================================================== 2. Secure configuration

resource "aws_ec2_instance_metadata_defaults" "imdsv2" {
  count                       = var.require_imdsv2_by_default ? 1 : 0
  http_tokens                 = "required"
  http_put_response_hop_limit = 2
}

resource "aws_s3_account_public_access_block" "this" {
  count                   = var.block_s3_public_access ? 1 : 0
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

# =============================================================== 3. Security update management
# CE v3.3: critical and high-risk updates (or CVSS v3 7+, or unrated) installed within 14 days of release.
# Approval delay + the weekly install schedule must stay under 14 days; the variable validation enforces it.

locals {
  patch_os = {
    AMAZON_LINUX_2023 = {
      filters = [
        { key = "CLASSIFICATION", values = ["Security"] },
        { key = "SEVERITY", values = ["Critical", "Important"] },
      ]
      delay = true
    }
    AMAZON_LINUX_2 = {
      filters = [
        { key = "CLASSIFICATION", values = ["Security"] },
        { key = "SEVERITY", values = ["Critical", "Important"] },
      ]
      delay = true
    }
    WINDOWS = {
      filters = [
        { key = "CLASSIFICATION", values = ["CriticalUpdates", "SecurityUpdates"] },
        { key = "MSRC_SEVERITY", values = ["Critical", "Important"] },
      ]
      delay = true
    }
    # Ubuntu packages carry no release date, so SSM cannot delay approval: security updates are approved at once.
    UBUNTU = {
      filters = [
        { key = "PRIORITY", values = ["Required", "Important"] },
        { key = "SECTION", values = ["*"] },
      ]
      delay = false
    }
  }
  patch_selected = { for os in var.patch_operating_systems : os => local.patch_os[os] }
}

resource "aws_ssm_patch_baseline" "ce" {
  for_each         = var.manage_patching ? local.patch_selected : {}
  name             = "${local.name}-${lower(replace(each.key, "_", "-"))}"
  description      = "Cyber Essentials: critical and important security updates, approved within ${var.patch_approval_delay_days} days"
  operating_system = each.key

  approval_rule {
    approve_after_days  = each.value.delay ? var.patch_approval_delay_days : null
    compliance_level    = "CRITICAL"
    enable_non_security = false

    dynamic "patch_filter" {
      for_each = each.value.filters
      content {
        key    = patch_filter.value.key
        values = patch_filter.value.values
      }
    }
  }

  tags = var.tags
}

resource "aws_ssm_default_patch_baseline" "ce" {
  for_each         = aws_ssm_patch_baseline.ce
  baseline_id      = each.value.id
  operating_system = each.key
}

# Daily scan: reports missing patches to Patch Manager compliance (evidence for the assessor).
resource "aws_ssm_association" "patch_scan" {
  count               = var.manage_patching ? 1 : 0
  name                = "AWS-RunPatchBaseline"
  association_name    = "${local.name}-patch-scan"
  schedule_expression = "rate(1 day)"
  parameters          = { Operation = "Scan" }
  targets {
    key    = "InstanceIds"
    values = ["*"]
  }
}

# Weekly install on every managed instance (or only those tagged, see patch_install_target_tag).
resource "aws_ssm_association" "patch_install" {
  count               = var.manage_patching ? 1 : 0
  name                = "AWS-RunPatchBaseline"
  association_name    = "${local.name}-patch-install"
  schedule_expression = var.patch_install_schedule
  parameters          = { Operation = "Install", RebootOption = "RebootIfNeeded" }
  max_concurrency     = "25%"
  max_errors          = "25%"
  targets {
    key    = var.patch_install_target_tag == null ? "InstanceIds" : "tag:${var.patch_install_target_tag.key}"
    values = var.patch_install_target_tag == null ? ["*"] : [var.patch_install_target_tag.value]
  }
}

resource "aws_inspector2_enabler" "this" {
  count          = var.enable_inspector ? 1 : 0
  account_ids    = [local.account_id]
  resource_types = var.inspector_resource_types
}

# =============================================================== 4. User access control
# CE v3.3: "authentication to cloud services must always use MFA" (an automatic fail from April 2026);
# unique accounts; separate admin accounts; remove unused accounts. Where passwords are used without MFA:
# at least 12 characters, no maximum, no forced expiry, no complexity rules.

resource "aws_iam_account_password_policy" "ce" {
  count                          = var.manage_account_settings ? 1 : 0
  minimum_password_length        = var.minimum_password_length
  require_lowercase_characters   = false
  require_uppercase_characters   = false
  require_numbers                = false
  require_symbols                = false
  allow_users_to_change_password = true
  max_password_age               = 0 # no forced expiry
  password_reuse_prevention      = 5
  hard_expiry                    = false
}

# Denies everything except managing your own MFA device until the user has signed in with MFA.
# Attach to the IAM groups that hold human users (IAM Identity Center users get MFA from its own settings).
data "aws_iam_policy_document" "require_mfa" {
  statement {
    sid    = "AllowSelfServiceMfaSetup"
    effect = "Allow"
    actions = [
      "iam:GetUser", "iam:ListMFADevices", "iam:ListVirtualMFADevices", "iam:CreateVirtualMFADevice",
      "iam:EnableMFADevice", "iam:ResyncMFADevice", "iam:ChangePassword", "iam:GetAccountPasswordPolicy",
    ]
    resources = [
      "arn:${data.aws_partition.current.partition}:iam::${local.account_id}:user/$${aws:username}",
      "arn:${data.aws_partition.current.partition}:iam::${local.account_id}:mfa/*",
    ]
  }

  statement {
    sid    = "DenyEverythingElseWithoutMfa"
    effect = "Deny"
    not_actions = [
      "iam:GetUser", "iam:ListMFADevices", "iam:ListVirtualMFADevices", "iam:CreateVirtualMFADevice",
      "iam:EnableMFADevice", "iam:ResyncMFADevice", "iam:ChangePassword", "iam:GetAccountPasswordPolicy",
      "sts:GetSessionToken",
    ]
    resources = ["*"]
    condition {
      test     = "BoolIfExists"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["false"]
    }
  }
}

resource "aws_iam_policy" "require_mfa" {
  count       = var.manage_account_settings ? 1 : 0
  name        = "${local.name}-require-mfa"
  description = "Cyber Essentials: deny all actions except MFA setup until the user signs in with MFA"
  policy      = data.aws_iam_policy_document.require_mfa.json
  tags        = var.tags
}

resource "aws_iam_group_policy_attachment" "require_mfa" {
  for_each   = var.manage_account_settings ? toset(var.require_mfa_for_groups) : toset([])
  group      = each.value
  policy_arn = aws_iam_policy.require_mfa[0].arn
}

# =============================================================== 5. Malware protection
# CE v3.3 options: anti-malware software (Windows and macOS only) or application allow listing (all devices).
# GuardDuty Malware Protection scans EBS volumes when GuardDuty sees suspicious behaviour: useful detection, but on
# its own it is not one of the CE options. See docs/control-map.md for what each operating system needs.

resource "aws_guardduty_detector" "this" {
  count  = var.enable_guardduty && var.guardduty_detector_id == null ? 1 : 0
  enable = true
  tags   = var.tags
}

locals {
  detector_id = var.guardduty_detector_id != null ? var.guardduty_detector_id : try(aws_guardduty_detector.this[0].id, null)
}

resource "aws_guardduty_detector_feature" "ebs_malware" {
  count       = var.enable_guardduty ? 1 : 0
  detector_id = local.detector_id
  name        = "EBS_MALWARE_PROTECTION"
  status      = "ENABLED"
}

# =============================================================== Evidence: AWS Config rules

locals {
  config_rules = { for k, r in merge(
    {
      "ce-firewall-ssh-not-open" = { control = "Firewalls", source = "INCOMING_SSH_DISABLED", params = {} }
      "ce-firewall-admin-ports-not-open" = {
        control = "Firewalls", source = "RESTRICTED_INCOMING_TRAFFIC"
        params  = { for i, p in slice(var.restricted_ports, 0, min(5, length(var.restricted_ports))) : "blockedPort${i + 1}" => tostring(p) }
      }
      "ce-firewall-default-sg-closed"     = { control = "Firewalls", source = "VPC_DEFAULT_SECURITY_GROUP_CLOSED", params = {} }
      "ce-firewall-rds-not-public"        = { control = "Firewalls", source = "RDS_INSTANCE_PUBLIC_ACCESS_CHECK", params = {} }
      "ce-config-imdsv2"                  = { control = "Secure configuration", source = "EC2_IMDSV2_CHECK", params = {} }
      "ce-config-s3-account-public-block" = { control = "Secure configuration", source = "S3_ACCOUNT_LEVEL_PUBLIC_ACCESS_BLOCKS_PERIODIC", params = {} }
      "ce-config-root-no-access-keys"     = { control = "Secure configuration", source = "IAM_ROOT_ACCESS_KEY_CHECK", params = {} }
      "ce-patch-instances-managed"        = { control = "Security update management", source = "EC2_INSTANCE_MANAGED_BY_SSM", params = {} }
      "ce-patch-compliance"               = { control = "Security update management", source = "EC2_MANAGEDINSTANCE_PATCH_COMPLIANCE_STATUS_CHECK", params = {} }
      "ce-access-root-mfa"                = { control = "User access control", source = "ROOT_ACCOUNT_MFA_ENABLED", params = {} }
      "ce-access-console-mfa"             = { control = "User access control", source = "MFA_ENABLED_FOR_IAM_CONSOLE_ACCESS", params = {} }
      "ce-access-user-mfa"                = { control = "User access control", source = "IAM_USER_MFA_ENABLED", params = {} }
      "ce-access-unused-credentials" = {
        control = "User access control", source = "IAM_USER_UNUSED_CREDENTIALS_CHECK"
        params  = { maxCredentialUsageAge = tostring(var.unused_credentials_days) }
      }
    },
    var.enable_guardduty ? {
      "ce-malware-guardduty-enabled" = { control = "Malware protection", source = "GUARDDUTY_ENABLED_CENTRALIZED", params = {} }
    } : {}
  ) : k => { control = r.control, source = r.source, params = tomap({ for pk, pv in r.params : pk => tostring(pv) }) } }
}

resource "aws_config_config_rule" "ce" {
  for_each         = var.enable_config_rules ? local.config_rules : {}
  name             = "${local.name}-${each.key}"
  description      = "Cyber Essentials v3.3, ${each.value.control}"
  input_parameters = length(each.value.params) == 0 ? null : jsonencode(each.value.params)

  source {
    owner             = "AWS"
    source_identifier = each.value.source
  }

  tags       = merge(var.tags, { CyberEssentialsControl = each.value.control })
  depends_on = [aws_config_configuration_recorder_status.this]
}

# Optional recorder for accounts without AWS Config (Control Tower accounts already have one).
resource "aws_s3_bucket" "config" {
  count         = var.create_config_recorder ? 1 : 0
  bucket        = "${local.name}-config-${local.account_id}-${local.region}"
  force_destroy = false
  tags          = var.tags
}

resource "aws_s3_bucket_public_access_block" "config" {
  count                   = var.create_config_recorder ? 1 : 0
  bucket                  = aws_s3_bucket.config[0].id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

# SSE-S3 is enough for Config snapshots (no personal data); a customer-managed KMS key adds cost and key admin.
#trivy:ignore:AWS-0132
resource "aws_s3_bucket_server_side_encryption_configuration" "config" {
  count  = var.create_config_recorder ? 1 : 0
  bucket = aws_s3_bucket.config[0].id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_versioning" "config" {
  count  = var.create_config_recorder ? 1 : 0
  bucket = aws_s3_bucket.config[0].id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "config" {
  count  = var.create_config_recorder ? 1 : 0
  bucket = aws_s3_bucket.config[0].id
  rule {
    id     = "expire"
    status = "Enabled"
    filter {}
    expiration {
      days = var.config_retention_days
    }
    noncurrent_version_expiration {
      noncurrent_days = 30
    }
  }
}

data "aws_iam_policy_document" "config_bucket" {
  count = var.create_config_recorder ? 1 : 0
  statement {
    sid       = "ConfigAclCheck"
    actions   = ["s3:GetBucketAcl", "s3:ListBucket"]
    resources = [aws_s3_bucket.config[0].arn]
    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "AWS:SourceAccount"
      values   = [local.account_id]
    }
  }
  statement {
    sid       = "ConfigWrite"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.config[0].arn}/AWSLogs/${local.account_id}/Config/*"]
    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
    condition {
      test     = "StringEquals"
      variable = "AWS:SourceAccount"
      values   = [local.account_id]
    }
  }
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.config[0].arn, "${aws_s3_bucket.config[0].arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "config" {
  count  = var.create_config_recorder ? 1 : 0
  bucket = aws_s3_bucket.config[0].id
  policy = data.aws_iam_policy_document.config_bucket[0].json
}

resource "aws_iam_service_linked_role" "config" {
  count            = var.create_config_recorder && var.create_config_service_linked_role ? 1 : 0
  aws_service_name = "config.amazonaws.com"
}

resource "aws_config_configuration_recorder" "this" {
  count    = var.create_config_recorder ? 1 : 0
  name     = local.name
  role_arn = "arn:${data.aws_partition.current.partition}:iam::${local.account_id}:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig"

  recording_group {
    all_supported                 = true
    include_global_resource_types = var.manage_account_settings
  }

  depends_on = [aws_iam_service_linked_role.config]
}

resource "aws_config_delivery_channel" "this" {
  count          = var.create_config_recorder ? 1 : 0
  name           = local.name
  s3_bucket_name = aws_s3_bucket.config[0].id
  depends_on     = [aws_config_configuration_recorder.this, aws_s3_bucket_policy.config]
}

resource "aws_config_configuration_recorder_status" "this" {
  count      = var.create_config_recorder ? 1 : 0
  name       = aws_config_configuration_recorder.this[0].name
  is_enabled = true
  depends_on = [aws_config_delivery_channel.this]
}
