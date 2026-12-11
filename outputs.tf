output "config_rule_names" {
  description = "Config rule names by Cyber Essentials control, for the assessor's evidence."
  value = {
    for c in distinct([for r in values(local.config_rules) : r.control]) : c => [
      for k, r in local.config_rules : "${local.name}-${k}" if r.control == c
    ]
  }
}

output "patch_baseline_ids" {
  description = "Patch baseline per operating system."
  value       = { for k, b in aws_ssm_patch_baseline.ce : k => b.id }
}

output "require_mfa_policy_arn" {
  description = "Attach to IAM groups or users that sign in with passwords."
  value       = try(aws_iam_policy.require_mfa[0].arn, null)
}

output "guardduty_detector_id" {
  description = "GuardDuty detector used."
  value       = local.detector_id
}

output "manual_steps" {
  description = "What Terraform cannot do for Cyber Essentials; see docs/control-map.md."
  value = [
    "Root user: MFA on, no access keys, used only for the few tasks that need it.",
    "IAM Identity Center or your identity provider: require MFA for every user (set in its own settings).",
    "Separate admin and everyday accounts for every person with admin rights.",
    "Document every inbound rule open to the internet, with its business need and who approved it.",
    "Malware: Microsoft Defender on Windows servers; application allow listing (for example fapolicyd or SELinux policy) on Linux servers.",
    "Remove software and operating systems that are out of vendor support, or isolate them from the internet.",
    "A joiner/leaver process that removes accounts the day someone leaves.",
  ]
}
