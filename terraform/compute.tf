# CloudWatch Log Group for Authpole Lambda Function
resource "aws_cloudwatch_log_group" "authpole_lambda" {
  name              = "/aws/lambda/${var.lambda_function_name}"
  retention_in_days = 30

  tags = {
    Name = "authpole-lambda-logs"
  }
}

# CloudWatch Log Group for API Gateway HTTP API Access Logs
resource "aws_cloudwatch_log_group" "authpole_apigw" {
  name              = "/aws/apigateway/${var.lambda_function_name}"
  retention_in_days = 14

  tags = {
    Name = "authpole-apigw-logs"
  }
}

# Serverless Authpole API Lambda Function (Go on provided.al2023)
resource "aws_lambda_function" "authpole" {
  function_name = var.lambda_function_name
  description   = "Auth Pole stateless OIDC & SPIFFE mediator backed by JayDB on S3"
  role          = aws_iam_role.authpole_lambda_role.arn
  runtime       = "provided.al2023"
  handler       = "bootstrap"
  architectures = [var.lambda_architecture]
  memory_size   = var.lambda_memory_size
  timeout       = var.lambda_timeout

  s3_bucket = aws_s3_bucket.authpole_storage.id
  s3_key    = var.lambda_s3_key

  environment {
    variables = {
      S3_BUCKET                = aws_s3_bucket.authpole_storage.id
      AUTHPOLE_ENVIRONMENT     = var.environment
      AUTHPOLE_SSM_PREFIX      = "/authpole/${var.environment}"
      AUTHPOLE_ISSUER_BASE_URL = "https://${var.api_subdomain}"
    }
  }

  # Code deployments update the function package out-of-band via CI / Makefile
  # without forcing Terraform to replace or drift on the deployment artifact.
  lifecycle {
    ignore_changes = [
      s3_object_version,
      source_code_hash,
    ]
  }

  depends_on = [
    aws_cloudwatch_log_group.authpole_lambda,
    aws_iam_role_policy_attachment.authpole_lambda_basic_execution,
    aws_iam_role_policy_attachment.authpole_s3_attach,
    aws_iam_role_policy_attachment.authpole_ssm_attach,
  ]

  tags = {
    Name = "authpole-lambda"
  }
}

# API Gateway HTTP API (v2) — forwards all routes & OPTIONS preflights to Lambda
# so Auth Pole's per-tenant / per-app dynamic CORS logic remains authoritative.
resource "aws_apigatewayv2_api" "authpole_http_api" {
  name          = "authpole-http-api-${var.environment}"
  protocol_type = "HTTP"

  tags = {
    Name = "authpole-http-api"
  }
}

resource "aws_apigatewayv2_integration" "authpole_lambda" {
  api_id                 = aws_apigatewayv2_api.authpole_http_api.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.authpole.invoke_arn
  integration_method     = "POST"
  payload_format_version = "2.0"
  timeout_milliseconds   = var.lambda_timeout * 1000
}

resource "aws_apigatewayv2_route" "default" {
  api_id    = aws_apigatewayv2_api.authpole_http_api.id
  route_key = "$default"
  target    = "integrations/${aws_apigatewayv2_integration.authpole_lambda.id}"
}

resource "aws_apigatewayv2_stage" "default" {
  api_id      = aws_apigatewayv2_api.authpole_http_api.id
  name        = "$default"
  auto_deploy = true

  access_log_settings {
    destination_arn = aws_cloudwatch_log_group.authpole_apigw.arn
    format = jsonencode({
      requestId               = "$context.requestId"
      sourceIp                = "$context.identity.sourceIp"
      requestTime             = "$context.requestTime"
      httpMethod              = "$context.httpMethod"
      routeKey                = "$context.routeKey"
      path                    = "$context.path"
      status                  = "$context.status"
      responseLength          = "$context.responseLength"
      integrationLatency      = "$context.integrationLatency"
      responseLatency         = "$context.responseLatency"
      integrationErrorMessage = "$context.integrationErrorMessage"
    })
  }

  tags = {
    Name = "authpole-http-api-default-stage"
  }
}

resource "aws_lambda_permission" "apigw_invoke" {
  statement_id  = "AllowAPIGatewayV2Invoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.authpole.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.authpole_http_api.execution_arn}/*/*"
}

# Custom Domain for access.authpole.com -> API Gateway HTTP API (v2)
resource "aws_apigatewayv2_domain_name" "api" {
  domain_name = var.api_subdomain

  domain_name_configuration {
    certificate_arn = aws_acm_certificate.domain_cert.arn
    endpoint_type   = "REGIONAL"
    security_policy = "TLS_1_2"
  }

  depends_on = [aws_acm_certificate_validation.domain_cert_validation]

  tags = {
    Name = "authpole-api-domain"
  }
}

resource "aws_apigatewayv2_api_mapping" "api" {
  api_id      = aws_apigatewayv2_api.authpole_http_api.id
  domain_name = aws_apigatewayv2_domain_name.api.id
  stage       = aws_apigatewayv2_stage.default.id
}
