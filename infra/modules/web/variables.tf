variable "name" {
  type = string
}

variable "api_domain" {
  description = "execute-api host name; CloudFront sends /api/* there."
  type        = string
}

variable "script_hashes" {
  description = "sha256-... hashes of the export's inline scripts."
  type        = list(string)
}

variable "cognito_domain" {
  description = "Hosted UI origin, or empty before day 16."
  type        = string
  default     = ""
}

variable "log_bucket" {
  description = "Bucket for the site bucket's S3 access logs."
  type        = string
}

variable "log_bucket_domain_name" {
  description = "The same bucket's domain name, for CloudFront's standard logs."
  type        = string
}
