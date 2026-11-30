variable "name" {
  type = string
}

variable "retention_days" {
  description = "Days access logs are kept before they're deleted."
  type        = number
  default     = 90
}
