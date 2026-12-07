# IAM Role for Authpole Serverless Lambda Function
resource "aws_iam_role" "authpole_lambda_role" {
  name = "authpole-lambda-role-${var.environment}"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "lambda.amazonaws.com"
        }
      }
    ]
  })
}

# Fine-Grained IAM Policy for S3 CAS Storage CRUD Operations
resource "aws_iam_policy" "authpole_s3_policy" {
  name        = "authpole-s3-fine-grained-policy-${var.environment}"
  description = "Fine-grained S3 permissions for Authpole CAS object storage"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AuthpoleS3BucketList"
        Effect = "Allow"
        Action = [
          "s3:ListBucket",
          "s3:GetBucketLocation"
        ]
        Resource = [
          aws_s3_bucket.authpole_storage.arn
        ]
      },
      {
        Sid    = "AuthpoleS3ObjectCRUD"
        Effect = "Allow"
        Action = [
          "s3:GetObject",
          "s3:GetObjectVersion",
          "s3:PutObject",
          "s3:DeleteObject"
        ]
        Resource = [
          "${aws_s3_bucket.authpole_storage.arn}/*"
        ]
      }
    ]
  })
}

# Fine-Grained IAM Policy for Reading Platform OAuth Credentials from SSM Parameter Store
resource "aws_iam_policy" "authpole_ssm_policy" {
  name        = "authpole-ssm-read-policy-${var.environment}"
  description = "Read-only SSM Parameter Store permissions for Authpole platform OAuth credentials"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AuthpoleSSMRead"
        Effect = "Allow"
        Action = [
          "ssm:GetParameter",
          "ssm:GetParameters",
          "ssm:GetParametersByPath"
        ]
        Resource = [
          "arn:aws:ssm:${var.aws_region}:*:parameter/authpole/${var.environment}/*"
        ]
      },
      {
        Sid    = "AuthpoleSSMKMSDecrypt"
        Effect = "Allow"
        Action = [
          "kms:Decrypt"
        ]
        Resource = "*"
        Condition = {
          StringEquals = {
            "kms:ViaService" = "ssm.${var.aws_region}.amazonaws.com"
          }
        }
      }
    ]
  })
}

# Attach Fine-Grained S3 Policy to Lambda Role
resource "aws_iam_role_policy_attachment" "authpole_s3_attach" {
  role       = aws_iam_role.authpole_lambda_role.name
  policy_arn = aws_iam_policy.authpole_s3_policy.arn
}

# Attach Fine-Grained SSM Policy to Lambda Role
resource "aws_iam_role_policy_attachment" "authpole_ssm_attach" {
  role       = aws_iam_role.authpole_lambda_role.name
  policy_arn = aws_iam_policy.authpole_ssm_policy.arn
}

# Attach AWS-managed Lambda basic execution policy (CloudWatch Logs)
resource "aws_iam_role_policy_attachment" "authpole_lambda_basic_execution" {
  role       = aws_iam_role.authpole_lambda_role.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}
