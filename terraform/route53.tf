# Route53 Alias Record for Authpole Server API (access.authpole.com -> API Gateway HTTP API v2)
resource "aws_route53_record" "api_subdomain" {
  count   = var.manage_dns ? 1 : 0
  zone_id = data.aws_route53_zone.primary[0].zone_id
  name    = var.api_subdomain
  type    = "A"

  alias {
    name                   = aws_apigatewayv2_domain_name.api.domain_name_configuration[0].target_domain_name
    zone_id                = aws_apigatewayv2_domain_name.api.domain_name_configuration[0].hosted_zone_id
    evaluate_target_health = false
  }
}

# Route53 Alias Record for Authpole Admin Console UI (console.authpole.com -> CloudFront)
resource "aws_route53_record" "admin_subdomain" {
  count   = var.manage_dns ? 1 : 0
  zone_id = data.aws_route53_zone.primary[0].zone_id
  name    = var.admin_subdomain
  type    = "A"

  alias {
    name                   = aws_cloudfront_distribution.admin_ui_cdn.domain_name
    zone_id                = aws_cloudfront_distribution.admin_ui_cdn.hosted_zone_id
    evaluate_target_health = false
  }
}

# Route53 Alias Record for Authpole Product Website (authpole.com -> CloudFront)
resource "aws_route53_record" "site_subdomain" {
  count   = var.manage_dns ? 1 : 0
  zone_id = data.aws_route53_zone.primary[0].zone_id
  name    = var.site_subdomain
  type    = "A"

  alias {
    name                   = aws_cloudfront_distribution.site_cdn.domain_name
    zone_id                = aws_cloudfront_distribution.site_cdn.hosted_zone_id
    evaluate_target_health = false
  }
}
