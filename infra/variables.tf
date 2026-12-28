variable "region" {
  description = "Home region of the IAM Identity Center instance."
  type        = string
  default     = "eu-north-1"
}

variable "target_account_id" {
  description = "12-digit ID of the MEMBER account that permission sets are assigned on. Not the management account: assigning there needs IAM-admin powers."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.target_account_id))
    error_message = "target_account_id must be a 12-digit AWS account ID."
  }
}

variable "dry_run" {
  description = "true = the reconciler only reports what it would do. Set to false to make real changes."
  type        = bool
  default     = true
}

variable "schedule_enabled" {
  description = "false = the timer exists but is switched off, so you invoke the function by hand while testing."
  type        = bool
  default     = false
}

variable "schedule_expression" {
  description = "How often the reconciler runs when the schedule is enabled."
  type        = string
  default     = "rate(5 minutes)"
}

variable "alerts_enabled" {
  description = "true = create the alert topic, the alert memory table and the email subscription. Set by the pipeline from whether the ALERT_EMAIL secret exists."
  type        = bool
  default     = false
}

variable "alert_email" {
  description = "Where alerts are emailed (only used when alerts_enabled is true). You must confirm the subscription from the first email AWS sends."
  type        = string
  default     = ""
  sensitive   = true
}

variable "alert_reminder_hours" {
  description = "How often a problem that is still unresolved is emailed again."
  type        = number
  default     = 24
}

variable "git_sha" {
  description = "Commit that this deployment was built from. Set by the pipeline; recorded on the function."
  type        = string
  default     = "local"
}
