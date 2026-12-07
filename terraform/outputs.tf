output "lambda_function_name" {
  description = "AWS Lambda function name serving the Authpole API"
  value       = aws_lambda_function.authpole.function_name
}

output "lambda_function_arn" {
  description = "AWS Lambda function ARN"
  value       = aws_lambda_function.authpole.arn
}

output "apigw_endpoint" {
  description = "Default execute-api HTTPS endpoint for API Gateway HTTP API (v2)"
  value       = aws_apigatewayv2_api.authpole_http_api.api_endpoint
}

output "apigw_custom_domain_target" {
  description = "Regional API Gateway target domain name for Route53 alias"
  value       = aws_apigatewayv2_domain_name.api.domain_name_configuration[0].target_domain_name
}

output "api_url" {
  description = "Production Authpole Server API HTTPS URL"
  value       = "https://${var.api_subdomain}"
}

output "admin_ui_url" {
  description = "Production Authpole Admin Console UI HTTPS URL"
  value       = "https://${var.admin_subdomain}"
}

output "cloudfront_domain_name" {
  description = "CloudFront CDN domain name for Admin Console UI"
  value       = aws_cloudfront_distribution.admin_ui_cdn.domain_name
}

output "site_url" {
  description = "Production Authpole Product Website HTTPS URL"
  value       = "https://${var.site_subdomain}"
}

output "site_s3_bucket_name" {
  description = "AWS S3 Bucket name for Authpole Product Website"
  value       = aws_s3_bucket.site_bucket.id
}

output "site_cloudfront_id" {
  description = "CloudFront Distribution ID for Product Website"
  value       = aws_cloudfront_distribution.site_cdn.id
}

output "site_cloudfront_domain_name" {
  description = "CloudFront CDN domain name for Product Website"
  value       = aws_cloudfront_distribution.site_cdn.domain_name
}

output "acm_certificate_arn" {
  description = "ACM SSL/TLS Certificate ARN"
  value       = aws_acm_certificate.domain_cert.arn
}

output "acm_certificate_status" {
  description = "ACM Certificate Validation Status"
  value       = aws_acm_certificate.domain_cert.status
}

output "acm_dns_validation_records" {
  description = "CNAME DNS validation records required by AWS ACM to issue the SSL certificate"
  value = {
    for dvo in aws_acm_certificate.domain_cert.domain_validation_options : dvo.domain_name => {
      name  = dvo.resource_record_name
      type  = dvo.resource_record_type
      value = dvo.resource_record_value
    }
  }
}

output "s3_bucket_name" {
  description = "AWS S3 Bucket name created for Authpole CAS storage"
  value       = aws_s3_bucket.authpole_storage.id
}

output "s3_bucket_arn" {
  description = "AWS S3 Bucket ARN"
  value       = aws_s3_bucket.authpole_storage.arn
}
