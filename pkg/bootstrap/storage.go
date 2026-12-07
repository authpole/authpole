package bootstrap

import (
	"log"
	"os"

	"github.com/authpole/authpole/pkg/storage"
)

// StorageConfig describes which JayDB storage backend to initialize.
type StorageConfig struct {
	S3Bucket   string
	AWSRegion  string
	S3Endpoint string
	DataDir    string
}

// NewStorage creates the configured JayDB storage backend.
// Precedence: S3 bucket -> local filesystem directory -> in-memory store.
func NewStorage(cfg StorageConfig) (storage.Storage, error) {
	if cfg.S3Bucket != "" {
		region := cfg.AWSRegion
		if region == "" {
			region = os.Getenv("AWS_REGION")
		}
		if region == "" {
			region = "us-east-1"
		}
		log.Printf("Initializing JayDB S3 Embedded Storage (Bucket: %s, Region: %s)", cfg.S3Bucket, region)
		return storage.NewS3Storage(cfg.S3Bucket, region, cfg.S3Endpoint)
	}
	if cfg.DataDir != "" {
		log.Printf("Initializing JayDB FS Embedded Storage (Data directory: %s)", cfg.DataDir)
		return storage.NewFSStorage(cfg.DataDir)
	}
	log.Printf("Initializing JayDB Memory Embedded Storage")
	return storage.NewMemoryStorage()
}
