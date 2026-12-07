#!/bin/bash
set -e

BUCKET_NAME="useauthpole.swii.sh"
DISTRIBUTION_ID=$(aws cloudfront list-distributions --query "DistributionList.Items[?Aliases.Items && contains(Aliases.Items, '${BUCKET_NAME}')].Id | [0]" --output text 2>/dev/null || echo "")

echo "🚀 Deploying Product Website to S3 Bucket s3://${BUCKET_NAME}..."

if [ ! -d "web/site" ]; then
  echo "❌ Error: web/site directory not found!"
  exit 1
fi

aws s3 sync web/site "s3://${BUCKET_NAME}" --delete --cache-control "no-cache, no-store, must-revalidate"

echo "✅ Product Website files uploaded to S3 bucket s3://${BUCKET_NAME}"

if [ -n "${DISTRIBUTION_ID}" ] && [ "${DISTRIBUTION_ID}" != "None" ]; then
  echo "🔄 Invalidating CloudFront CDN cache for distribution ${DISTRIBUTION_ID}..."
  aws cloudfront create-invalidation --distribution-id "${DISTRIBUTION_ID}" --paths "/*"
  echo "✅ CloudFront cache invalidation triggered."
else
  echo "ℹ️ CloudFront distribution ID not found. Ensure CloudFront distribution is deployed."
fi

echo "🎉 Product Website deployment complete: https://${BUCKET_NAME}"
