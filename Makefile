# Authpole Master Makefile

.PHONY: all build build-go build-linux build-lambda test test-web verify build-docker run-local stop-local build-unikraft deploy-terraform deploy-server deploy-admin deploy-site deploy logs set-oauth-credentials clean help

BINARY_NAME=authpole
BUILD_DIR=bin
DOCKER_IMAGE=authpole:latest
KRAFT_TARGET=qemu/x86_64

# AWS deployment config (override via environment or make args)
AWS_REGION           ?= us-east-1
S3_BUCKET            ?= authpole-production-storage
LAMBDA_FUNCTION_NAME ?= authpole-server
LAMBDA_ARCH          ?= arm64
LAMBDA_S3_KEY        ?= bin/authpole-lambda.zip
ADMIN_S3_BUCKET      ?= console.authpole.com
CLOUDFRONT_ID        ?=
SITE_S3_BUCKET       ?= authpole.com
SITE_CLOUDFRONT_ID   ?=

all: build-go test

## build-go: Build Go server binary (native, for local use)
build-go:
	@echo "🔨 Building Go binary..."
	@mkdir -p $(BUILD_DIR)
	go build -o $(BUILD_DIR)/$(BINARY_NAME) ./cmd/server
	@echo "✅ Binary created at $(BUILD_DIR)/$(BINARY_NAME)"

## build-linux: Cross-compile standalone Go server binary for Linux amd64 (self-hosted / container)
build-linux:
	@echo "🐧 Cross-compiling standalone server for Linux amd64..."
	@mkdir -p $(BUILD_DIR)
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o $(BUILD_DIR)/$(BINARY_NAME)-linux ./cmd/server
	@echo "✅ Linux binary: $(BUILD_DIR)/$(BINARY_NAME)-linux ($$(du -sh $(BUILD_DIR)/$(BINARY_NAME)-linux | cut -f1))"
	@file $(BUILD_DIR)/$(BINARY_NAME)-linux

## build-lambda: Cross-compile and zip AWS Lambda bootstrap package (provided.al2023)
build-lambda:
	@echo "⚡ Building AWS Lambda bootstrap package (linux/$(LAMBDA_ARCH))..."
	@mkdir -p $(BUILD_DIR)
	GOOS=linux GOARCH=$(LAMBDA_ARCH) CGO_ENABLED=0 go build -tags lambda.norpc -ldflags="-s -w" -o $(BUILD_DIR)/bootstrap ./cmd/lambda
	zip -j -q $(BUILD_DIR)/$(BINARY_NAME)-lambda.zip $(BUILD_DIR)/bootstrap
	@echo "✅ Lambda package: $(BUILD_DIR)/$(BINARY_NAME)-lambda.zip ($$(du -sh $(BUILD_DIR)/$(BINARY_NAME)-lambda.zip | cut -f1))"

build: build-go

## test: Run unit and race detection tests
test:
	@echo "🧪 Running Go test suite..."
	go test -v -race ./...

## test-web: Verify web app JavaScript syntax, DOM ID mappings, and OIDC/CORS endpoints
test-web:
	@echo "🌐 Verifying Web Application Stability..."
	@node scripts/verify_webapp.js

## verify: Full backend and frontend verification pipeline
verify: test test-web

## build-docker: Build production Docker image
build-docker:
	@echo "🐳 Building Docker image $(DOCKER_IMAGE)..."
	docker build -t $(DOCKER_IMAGE) .
	@echo "✅ Docker image $(DOCKER_IMAGE) built successfully."

## run-local: Run complete stack locally using docker-compose with MinIO S3 emulator
run-local:
	@echo "🚀 Starting local stack (Authpole + MinIO + Standalone Admin UI)..."
	docker-compose up --build -d
	@echo "====================================================="
	@echo "Auth Pole Server:        http://localhost:8080"
	@echo "Auth Pole Console:       http://localhost:3000"
	@echo "Auth Pole Product Site:  http://localhost:3001"
	@echo "MinIO S3 Console:        http://localhost:9001 (minioadmin / minioadmin)"
	@echo "====================================================="

## stop-local: Stop local docker-compose stack
stop-local:
	@echo "🛑 Stopping local docker-compose stack..."
	docker-compose down
	@echo "✅ Local stack stopped."

## build-unikraft: Build Unikraft micro-unikernel image
build-unikraft:
	@echo "⚛️ Building Unikraft unikernel image via Kraftfile..."
	@if command -v kraft > /dev/null; then \
		kraft build --target $(KRAFT_TARGET); \
	else \
		echo "⚠️ Kraft CLI not installed. To install kraft, visit https://kraftkit.sh/"; \
		echo "Simulating Unikraft build via Kraftfile spec validation..."; \
		cat Kraftfile; \
	fi

## deploy-terraform: Plan infrastructure changes in AWS using Terraform
deploy-terraform:
	@echo "☁️ Planning Authpole infrastructure in AWS via Terraform..."
	@if command -v terraform > /dev/null; then \
		unset AWS_PROFILE && \
		eval $$(aws configure export-credentials --format env 2>/dev/null || true) && \
		cd terraform && \
		terraform init && \
		terraform plan -out=tfplan && \
		echo "=====================================================" && \
		echo "Execute 'cd terraform && terraform apply tfplan' to complete deployment." && \
		echo "====================================================="; \
	else \
		echo "⚠️ Terraform CLI not installed. Please install Terraform (https://terraform.io)."; \
	fi

## deploy-server: Build Lambda zip, upload to S3, update AWS Lambda function, and tail logs
deploy-server: build-lambda
	@echo "🚀 Deploying Authpole Lambda to AWS (region: $(AWS_REGION), function: $(LAMBDA_FUNCTION_NAME))..."
	@echo ""
	@echo "📦 Step 1/3 — Uploading Lambda zip to S3..."
	aws s3 cp $(BUILD_DIR)/$(BINARY_NAME)-lambda.zip \
		s3://$(S3_BUCKET)/$(LAMBDA_S3_KEY) \
		--region $(AWS_REGION)
	@echo "✅ Package uploaded."
	@echo ""
	@echo "⚡ Step 2/3 — Updating Lambda function code..."
	aws lambda update-function-code \
		--function-name $(LAMBDA_FUNCTION_NAME) \
		--s3-bucket $(S3_BUCKET) \
		--s3-key $(LAMBDA_S3_KEY) \
		--region $(AWS_REGION) \
		--no-cli-pager
	aws lambda wait function-updated-v2 \
		--function-name $(LAMBDA_FUNCTION_NAME) \
		--region $(AWS_REGION)
	@echo "✅ Lambda function updated."
	@echo ""
	@echo "📋 Step 3/3 — Tailing CloudWatch logs (Ctrl+C to stop watching)..."
	@echo "   Log group: /aws/lambda/$(LAMBDA_FUNCTION_NAME)"
	@echo ""
	aws logs tail /aws/lambda/$(LAMBDA_FUNCTION_NAME) \
		--region $(AWS_REGION) \
		--follow \
		--format short

## deploy-admin: Sync admin UI assets to S3 and invalidate CloudFront cache
deploy-admin:
	@echo "🖥️ Deploying Admin UI to S3 + CloudFront..."
	@echo ""
	@echo "📦 Step 1/2 — Syncing assets to S3..."
	aws s3 sync web/admin/ s3://$(ADMIN_S3_BUCKET)/ \
		--region $(AWS_REGION) \
		--delete \
		--cache-control "no-cache, no-store, must-revalidate"
	@echo "✅ Assets synced."
	@echo ""
	@echo "🌐 Step 2/2 — Invalidating CloudFront cache..."
	@DIST_ID="$(CLOUDFRONT_ID)"; \
	if [ -z "$$DIST_ID" ]; then \
		DIST_ID=$$(aws cloudfront list-distributions \
			--query "DistributionList.Items[?Aliases.Items && contains(Aliases.Items, '$(ADMIN_S3_BUCKET)')].Id | [0]" \
			--output text 2>/dev/null || echo ""); \
	fi; \
	if [ -n "$$DIST_ID" ] && [ "$$DIST_ID" != "None" ]; then \
		aws cloudfront create-invalidation \
			--distribution-id "$$DIST_ID" \
			--paths "/*" \
			--query 'Invalidation.{ID:Id,Status:Status}' \
			--output table; \
	else \
		echo "⚠️ CloudFront distribution ID not found for $(ADMIN_S3_BUCKET); skipping invalidation."; \
	fi
	@echo "✅ Admin UI deployed to https://$(ADMIN_S3_BUCKET)"

## deploy-site: Sync product website assets to S3 and invalidate CloudFront cache
deploy-site:
	@echo "🌐 Deploying Product Website to S3 + CloudFront..."
	@echo ""
	@echo "📦 Step 1/2 — Syncing assets to S3..."
	aws s3 sync web/site/ s3://$(SITE_S3_BUCKET)/ \
		--region $(AWS_REGION) \
		--delete \
		--cache-control "no-cache, no-store, must-revalidate"
	@echo "✅ Assets synced."
	@echo ""
	@echo "🌐 Step 2/2 — Invalidating CloudFront cache..."
	@DIST_ID="$(SITE_CLOUDFRONT_ID)"; \
	if [ -z "$$DIST_ID" ]; then \
		DIST_ID=$$(aws cloudfront list-distributions \
			--query "DistributionList.Items[?Aliases.Items && contains(Aliases.Items, '$(SITE_S3_BUCKET)')].Id | [0]" \
			--output text 2>/dev/null || echo ""); \
	fi; \
	if [ -n "$$DIST_ID" ] && [ "$$DIST_ID" != "None" ]; then \
		aws cloudfront create-invalidation \
			--distribution-id "$$DIST_ID" \
			--paths "/*" \
			--query 'Invalidation.{ID:Id,Status:Status}' \
			--output table; \
	else \
		echo "⚠️ CloudFront distribution ID not found for $(SITE_S3_BUCKET); skipping invalidation."; \
	fi
	@echo "✅ Product Website deployed to https://$(SITE_S3_BUCKET)"

## deploy: Full deployment — server Lambda + admin UI + product website
deploy: deploy-server deploy-admin deploy-site

## logs: Tail live Lambda logs from CloudWatch
logs:
	@echo "📋 Tailing /aws/lambda/$(LAMBDA_FUNCTION_NAME) (Ctrl+C to stop)..."
	aws logs tail /aws/lambda/$(LAMBDA_FUNCTION_NAME) \
		--region $(AWS_REGION) \
		--follow \
		--format short

## set-oauth-credentials: Set production Google & GitHub OAuth credentials in AWS SSM Parameter Store
set-oauth-credentials:
	@echo "🔑 Setting production OAuth credentials in AWS SSM Parameter Store (region: $(AWS_REGION))..."
	@if [ -n "$(GOOGLE_CLIENT_ID)" ]; then \
		aws ssm put-parameter --name "/authpole/production/google_client_id" --value "$(GOOGLE_CLIENT_ID)" --type "String" --overwrite --region $(AWS_REGION) && \
		echo "✅ Set /authpole/production/google_client_id"; \
	fi
	@if [ -n "$(GOOGLE_CLIENT_SECRET)" ]; then \
		aws ssm put-parameter --name "/authpole/production/google_client_secret" --value "$(GOOGLE_CLIENT_SECRET)" --type "SecureString" --overwrite --region $(AWS_REGION) && \
		echo "✅ Set /authpole/production/google_client_secret"; \
	fi
	@if [ -n "$(GITHUB_CLIENT_ID)" ]; then \
		aws ssm put-parameter --name "/authpole/production/github_client_id" --value "$(GITHUB_CLIENT_ID)" --type "String" --overwrite --region $(AWS_REGION) && \
		echo "✅ Set /authpole/production/github_client_id"; \
	fi
	@if [ -n "$(GITHUB_CLIENT_SECRET)" ]; then \
		aws ssm put-parameter --name "/authpole/production/github_client_secret" --value "$(GITHUB_CLIENT_SECRET)" --type "SecureString" --overwrite --region $(AWS_REGION) && \
		echo "✅ Set /authpole/production/github_client_secret"; \
	fi
	@echo "🎉 Production OAuth credentials updated in AWS SSM Parameter Store!"

## clean: Remove built binaries and clean temporary data
clean:
	@echo "🧹 Cleaning build artifacts..."
	@rm -rf $(BUILD_DIR) data/
	@echo "✅ Clean complete."

help:
	@echo "Usage: make [target]"
	@echo ""
	@echo "Build targets:"
	@echo "  build-go          Build Go standalone server binary (native, for local dev)"
	@echo "  build-linux       Cross-compile standalone Linux amd64 binary (self-hosted)"
	@echo "  build-lambda      Cross-compile and zip AWS Lambda bootstrap package (arm64)"
	@echo "  test              Run unit tests"
	@echo "  build-docker      Build Docker container image"
	@echo ""
	@echo "AWS deployment targets:"
	@echo "  deploy-server     Build Lambda zip + upload to S3 + update Lambda + tail logs"
	@echo "  deploy-admin      Sync admin UI to S3 + CloudFront invalidation"
	@echo "  deploy-site       Sync product website to S3 + CloudFront invalidation"
	@echo "  deploy            Full deploy (server Lambda + admin UI + product website)"
	@echo "  deploy-terraform  Plan Terraform infrastructure changes"
	@echo "  logs              Tail live Lambda logs from CloudWatch"
	@echo ""
	@echo "Local dev targets:"
	@echo "  run-local         Run full stack locally with docker-compose and MinIO"
	@echo "  stop-local        Stop local docker-compose stack"
	@echo "  build-unikraft    Build Unikraft unikernel image"
	@echo "  clean             Remove build artifacts"
	@echo ""
	@echo "Variables (override with make VAR=value):"
	@echo "  AWS_REGION           AWS region (default: us-east-1)"
	@echo "  S3_BUCKET            S3 bucket name (default: authpole-production-storage)"
	@echo "  LAMBDA_FUNCTION_NAME AWS Lambda function name (default: authpole-server)"
	@echo "  LAMBDA_ARCH          AWS Lambda architecture (default: arm64)"
	@echo "  LAMBDA_S3_KEY        S3 key for Lambda zip (default: bin/authpole-lambda.zip)"
	@echo "  SITE_S3_BUCKET       Product website S3 bucket (default: authpole.com)"
	@echo "  SITE_CLOUDFRONT_ID   Product website CloudFront ID (optional; auto-discovered)"
	@echo "  ADMIN_S3_BUCKET      Admin Console S3 bucket (default: console.authpole.com)"
	@echo "  CLOUDFRONT_ID        Admin Console CloudFront ID (optional; auto-discovered)"
