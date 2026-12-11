# Offline tests with a mocked AWS provider: no credentials or AWS calls.

mock_provider "aws" {
  mock_data "aws_region" {
    defaults = { name = "eu-west-2", region = "eu-west-2" }
  }
  mock_data "aws_caller_identity" {
    defaults = { account_id = "123456789012" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}" }
  }
}

run "defaults" {
  command = plan

  assert {
    condition     = length(aws_config_config_rule.ce) == 14
    error_message = "Expected 14 Config rules (13 + GuardDuty), got ${length(aws_config_config_rule.ce)}"
  }
  assert {
    condition     = length(aws_ssm_patch_baseline.ce) == 3
    error_message = "Expected baselines for Amazon Linux 2023, Ubuntu and Windows"
  }
  assert {
    condition     = aws_ssm_patch_baseline.ce["UBUNTU"].approval_rule[0].approve_after_days == null && aws_ssm_patch_baseline.ce["WINDOWS"].approval_rule[0].approve_after_days == 3
    error_message = "Ubuntu has no approval delay; the others use patch_approval_delay_days"
  }
  assert {
    condition = (
      aws_iam_account_password_policy.ce[0].minimum_password_length == 12 &&
      !aws_iam_account_password_policy.ce[0].require_symbols && aws_iam_account_password_policy.ce[0].max_password_age == 0
    )
    error_message = "Password policy must be 12+ characters, no complexity rules, no expiry"
  }
  assert {
    condition     = length(aws_default_security_group.locked) == 0 && length(aws_config_configuration_recorder.this) == 0
    error_message = "Default security groups and the Config recorder are opt-in"
  }
}

run "secondary_region_without_account_settings" {
  command = plan
  variables {
    manage_account_settings = false
    enable_guardduty        = false
  }
  assert {
    condition     = length(aws_iam_account_password_policy.ce) == 0 && length(aws_iam_policy.require_mfa) == 0
    error_message = "Account-wide IAM settings belong to one region only"
  }
  assert {
    condition     = length(aws_config_config_rule.ce) == 13
    error_message = "No GuardDuty rule when GuardDuty is off"
  }
}

run "approval_delay_over_seven_days_is_refused" {
  command = plan
  variables {
    patch_approval_delay_days = 10
  }
  expect_failures = [var.patch_approval_delay_days]
}

run "recorder_on" {
  command = plan
  variables {
    create_config_recorder = true
  }
  assert {
    condition     = length(aws_config_configuration_recorder.this) == 1 && length(aws_s3_bucket.config) == 1
    error_message = "create_config_recorder should create the recorder and its bucket"
  }
}
