variable "name_prefix" {
  description = "Prefix for every named resource."
  type        = string
  default     = "cyber-essentials"
}

variable "tags" {
  description = "Tags for every taggable resource."
  type        = map(string)
  default     = {}
}

# ---- Firewalls

variable "lock_default_security_groups" {
  description = "Remove every rule from the default security group of each VPC. Check that nothing uses the default group first."
  type        = bool
  default     = false
}

variable "vpc_ids" {
  description = "VPCs whose default security group is locked. null means every VPC in the region."
  type        = list(string)
  default     = null
}

variable "restricted_ports" {
  description = "Up to five ports the Config rule reports when open to 0.0.0.0/0 (SSH is checked separately)."
  type        = list(number)
  default     = [3389, 3306, 5432, 1433, 27017]
  validation {
    condition     = length(var.restricted_ports) <= 5
    error_message = "The AWS managed rule accepts at most five ports."
  }
}

# ---- Secure configuration

variable "require_imdsv2_by_default" {
  description = "Make IMDSv2 the account default for new EC2 instances in this region."
  type        = bool
  default     = true
}

variable "block_s3_public_access" {
  description = "Turn on the account-level S3 Block Public Access. Set false if you serve public files straight from S3 buckets (serve them through CloudFront instead)."
  type        = bool
  default     = true
}

# ---- Security update management

variable "manage_patching" {
  description = "Create patch baselines, make them the region default, and schedule scan and install with SSM Patch Manager."
  type        = bool
  default     = true
}

variable "patch_operating_systems" {
  description = "Operating systems to create baselines for: AMAZON_LINUX_2023, AMAZON_LINUX_2, UBUNTU, WINDOWS."
  type        = list(string)
  default     = ["AMAZON_LINUX_2023", "UBUNTU", "WINDOWS"]
  validation {
    condition     = alltrue([for o in var.patch_operating_systems : contains(["AMAZON_LINUX_2023", "AMAZON_LINUX_2", "UBUNTU", "WINDOWS"], o)])
    error_message = "Supported: AMAZON_LINUX_2023, AMAZON_LINUX_2, UBUNTU, WINDOWS."
  }
}

variable "patch_approval_delay_days" {
  description = "Days after release before a critical or important update is approved. With a weekly install this must be 7 or less to stay inside the 14-day rule."
  type        = number
  default     = 3
  validation {
    condition     = var.patch_approval_delay_days >= 0 && var.patch_approval_delay_days <= 7
    error_message = "Use 0 to 7 days: with a weekly install window, more than 7 can exceed the Cyber Essentials 14-day limit."
  }
}

variable "patch_install_schedule" {
  description = "When the install runs (SSM schedule expression). Keep it at least weekly."
  type        = string
  default     = "cron(0 3 ? * SUN *)"
}

variable "patch_install_target_tag" {
  description = "Install only on instances with this tag, for example { key = \"PatchGroup\", value = \"auto\" }. null means every managed instance."
  type        = object({ key = string, value = string })
  default     = null
}

variable "enable_inspector" {
  description = "Turn on Amazon Inspector vulnerability scanning (charged per instance and image scanned)."
  type        = bool
  default     = true
}

variable "inspector_resource_types" {
  description = "What Inspector scans: EC2, ECR, LAMBDA, LAMBDA_CODE."
  type        = list(string)
  default     = ["EC2", "ECR"]
}

# ---- User access control

variable "manage_account_settings" {
  description = "Manage account-wide IAM settings (password policy, require-MFA policy, global resources in Config). Use true in exactly one region per account."
  type        = bool
  default     = true
}

variable "minimum_password_length" {
  description = "IAM user password minimum. Cyber Essentials allows 12 with no complexity rules; AWS has no common-password deny list, so 8 is not enough here."
  type        = number
  default     = 12
  validation {
    condition     = var.minimum_password_length >= 12
    error_message = "Use at least 12 characters."
  }
}

variable "require_mfa_for_groups" {
  description = "IAM groups of human users to attach the require-MFA policy to."
  type        = list(string)
  default     = []
}

variable "unused_credentials_days" {
  description = "Report IAM passwords and access keys unused for longer than this."
  type        = number
  default     = 45
}

# ---- Malware protection

variable "enable_guardduty" {
  description = "Turn on GuardDuty with Malware Protection for EC2 (EBS scans)."
  type        = bool
  default     = true
}

variable "guardduty_detector_id" {
  description = "Existing GuardDuty detector in this region (one per region is allowed). null creates one."
  type        = string
  default     = null
}

# ---- Evidence

variable "enable_config_rules" {
  description = "Create the AWS Config rules that report each control. Needs a running Config recorder."
  type        = bool
  default     = true
}

variable "create_config_recorder" {
  description = "Create an AWS Config recorder, delivery channel and bucket. Leave false where one exists (Control Tower accounts)."
  type        = bool
  default     = false
}

variable "create_config_service_linked_role" {
  description = "Create the AWS Config service-linked role. Set false if it already exists in the account."
  type        = bool
  default     = true
}

variable "config_retention_days" {
  description = "Days to keep Config snapshots and history in the bucket."
  type        = number
  default     = 365
}
