output "bucket" {
  value = aws_s3_bucket.logs.id
}

output "bucket_domain_name" {
  description = "For CloudFront's logging_config."
  value       = aws_s3_bucket.logs.bucket_domain_name
}
