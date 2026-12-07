package main

import (
	"context"
	"log"
	"os"
	"strings"

	"github.com/authpole/authpole/pkg/api"
	"github.com/authpole/authpole/pkg/bootstrap"
	"github.com/authpole/authpole/pkg/cache"
	"github.com/authpole/authpole/pkg/lambdahttp"
	"github.com/aws/aws-lambda-go/lambda"
)

func main() {
	ctx := context.Background()
	region := os.Getenv("AWS_REGION")
	s3Bucket := strings.TrimSpace(os.Getenv("S3_BUCKET"))
	s3Endpoint := strings.TrimSpace(os.Getenv("S3_ENDPOINT"))
	dataDir := strings.TrimSpace(os.Getenv("AUTHPOLE_DATA_DIR"))

	if s3Bucket == "" && dataDir == "" && !strings.EqualFold(strings.TrimSpace(os.Getenv("AUTHPOLE_STORAGE")), "memory") {
		log.Fatal("S3_BUCKET environment variable is required for Auth Pole Lambda (set AUTHPOLE_STORAGE=memory only for ephemeral testing)")
	}

	bootstrap.LoadOAuthCredentialsFromSSM(ctx, region)

	store, err := bootstrap.NewStorage(bootstrap.StorageConfig{
		S3Bucket:   s3Bucket,
		AWSRegion:  region,
		S3Endpoint: s3Endpoint,
		DataDir:    dataDir,
	})
	if err != nil {
		log.Fatalf("Failed to initialize JayDB storage: %v", err)
	}
	defer store.Close()

	memoryCache := cache.NewMemoryCache()
	bootstrap.SeedInitialData(ctx, store, memoryCache)

	server := api.NewServer(store, memoryCache)
	log.Printf("Auth Pole Lambda initialized (bucket=%s, region=%s)", s3Bucket, region)

	lambda.Start(lambdahttp.NewHandler(server))
}
