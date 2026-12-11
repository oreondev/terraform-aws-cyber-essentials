provider "aws" {
  region = "eu-west-2"
}

module "cyber_essentials" {
  source = "../.."

  require_mfa_for_groups = ["developers", "admins"]
  create_config_recorder = true # false if AWS Config is already recording (Control Tower)
  tags                   = { Compliance = "cyber-essentials" }
}

output "evidence" {
  value = module.cyber_essentials.config_rule_names
}
