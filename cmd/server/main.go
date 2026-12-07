package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/authpole/authpole/pkg/api"
	"github.com/authpole/authpole/pkg/bootstrap"
	"github.com/authpole/authpole/pkg/cache"
)

func main() {
	port := flag.String("port", "8080", "Port to listen on")
	dataDir := flag.String("data-dir", "./data", "Directory for local JayDB filesystem persistence")
	s3Bucket := flag.String("s3-bucket", "", "AWS S3 Bucket name (optional, uses local filesystem if empty)")
	s3Endpoint := flag.String("s3-endpoint", "", "AWS S3 Endpoint URL")
	flag.Parse()

	if envPort := os.Getenv("PORT"); envPort != "" {
		*port = envPort
	}
	if *s3Bucket == "" {
		*s3Bucket = os.Getenv("S3_BUCKET")
	}
	if *s3Endpoint == "" {
		*s3Endpoint = os.Getenv("S3_ENDPOINT")
	}

	ctx := context.Background()
	bootstrap.LoadOAuthCredentialsFromSSM(ctx, os.Getenv("AWS_REGION"))

	store, err := bootstrap.NewStorage(bootstrap.StorageConfig{
		S3Bucket:   *s3Bucket,
		AWSRegion:  os.Getenv("AWS_REGION"),
		S3Endpoint: *s3Endpoint,
		DataDir:    *dataDir,
	})
	if err != nil {
		log.Fatalf("Failed to initialize JayDB storage: %v", err)
	}
	defer store.Close()

	memoryCache := cache.NewMemoryCache()

	// Seed initial data if empty
	bootstrap.SeedInitialData(ctx, store, memoryCache)

	server := api.NewServer(store, memoryCache)

	httpServer := &http.Server{
		Addr:         ":" + *port,
		Handler:      server,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("=====================================================")
		log.Printf("⚡ Auth Pole Mediator IDP Server running on :%s", *port)
		log.Printf("🔑 OIDC Discovery:   http://localhost:%s/.well-known/openid-configuration", *port)
		log.Printf("📜 JWKS Endpoint:    http://localhost:%s/.well-known/jwks.json", *port)
		log.Printf("🤖 SPIFFE SVID Issue: http://localhost:%s/api/v1/spiffe/svid", *port)
		log.Printf("📦 SPIFFE Bundle:    http://localhost:%s/.well-known/spiffe/bundle", *port)
		log.Printf("⚡ Access Path:      http://localhost:%s/api/v1/auth/validate", *port)
		log.Printf("⚙️ Admin API:        http://localhost:%s/api/v1/organizations", *port)
		log.Printf("=====================================================")

		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("HTTP server error: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM, syscall.SIGQUIT, syscall.SIGHUP)
	sig := <-stop

	log.Printf("Received signal %v. Shutting down Auth Pole gracefully...", sig)
	httpServer.SetKeepAlivesEnabled(false)

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		log.Printf("Graceful shutdown timeout (%v), forcing server close...", err)
		_ = httpServer.Close()
	}
	log.Println("Server stopped cleanly.")
	os.Exit(0)
}
