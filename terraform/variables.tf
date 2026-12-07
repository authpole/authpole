variable "aws_region" {
  description = "AWS Region for deployment"
  type        = string
  default     = "us-east-1"
}

variable "aws_profile" {
  description = "AWS CLI profile to use for credentials"
  type        = string
  default     = "default"
}

variable "environment" {
  description = "Deployment environment name"
  type        = string
  default     = "production"
}

variable "domain_name" {
  description = "Primary root domain name"
  type        = string
  default     = "authpole.com"
}

variable "api_subdomain" {
  description = "Domain name for Authpole Server API"
  type        = string
  default     = "access.authpole.com"
}

variable "admin_subdomain" {
  description = "Domain name for Authpole Admin Console UI"
  type        = string
  default     = "console.authpole.com"
}

variable "site_subdomain" {
  description = "Domain name for Authpole Product Website"
  type        = string
  default     = "authpole.com"
}

variable "manage_dns" {
  description = "Set to true if using AWS Route53 for automated DNS validation and routing record creation"
  type        = bool
  default     = true
}

variable "s3_bucket_name" {
  description = "AWS S3 Bucket name for Authpole CAS object storage"
  type        = string
  default     = "authpole-production-storage"
}

variable "lambda_function_name" {
  description = "AWS Lambda function name for the serverless Authpole API"
  type        = string
  default     = "authpole-server"
}

variable "lambda_architecture" {
  description = "AWS Lambda CPU architecture (arm64 or x86_64)"
  type        = string
  default     = "arm64"
}

variable "lambda_memory_size" {
  description = "AWS Lambda memory allocation in MB"
  type        = number
  default     = 512
}

variable "lambda_timeout" {
  description = "AWS Lambda execution timeout in seconds"
  type        = number
  default     = 15
}

variable "lambda_s3_key" {
  description = "S3 object key for the Authpole Lambda deployment zip"
  type        = string
  default     = "bin/authpole-lambda.zip"
}
