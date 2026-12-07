package bootstrap

import (
	"context"
	"log"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
)

type ssmParameterFetcher interface {
	GetParameters(ctx context.Context, params *ssm.GetParametersInput, optFns ...func(*ssm.Options)) (*ssm.GetParametersOutput, error)
}

type oauthParamSpec struct {
	envKey string
	suffix string
}

var oauthParams = []oauthParamSpec{
	{envKey: "AUTHPOLE_GOOGLE_CLIENT_ID", suffix: "google_client_id"},
	{envKey: "AUTHPOLE_GOOGLE_CLIENT_SECRET", suffix: "google_client_secret"},
	{envKey: "AUTHPOLE_GITHUB_CLIENT_ID", suffix: "github_client_id"},
	{envKey: "AUTHPOLE_GITHUB_CLIENT_SECRET", suffix: "github_client_secret"},
}

// SSMPrefix returns the SSM Parameter Store path prefix for platform OAuth credentials.
func SSMPrefix() string {
	if prefix := strings.TrimRight(strings.TrimSpace(os.Getenv("AUTHPOLE_SSM_PREFIX")), "/"); prefix != "" {
		return prefix
	}
	env := strings.TrimSpace(os.Getenv("AUTHPOLE_ENVIRONMENT"))
	if env == "" {
		env = "production"
	}
	return "/authpole/" + env
}

// LoadOAuthCredentialsFromSSM fetches any unset platform OAuth credentials from AWS
// SSM Parameter Store in a single batch GetParameters API call using AWS SDK v2.
//
// Unlike shelling out to the aws CLI, this works natively in AWS Lambda's
// provided.al2023 runtime and adds minimal cold-start latency. Failures are logged
// and ignored so local development without AWS credentials still starts cleanly.
func LoadOAuthCredentialsFromSSM(ctx context.Context, region string) {
	if isTruthyEnv("AUTHPOLE_SKIP_SSM") {
		return
	}

	if region == "" {
		region = os.Getenv("AWS_REGION")
	}
	if region == "" {
		region = "us-east-1"
	}

	prefix := SSMPrefix()
	missing := missingOAuthParams(prefix)
	if len(missing) == 0 {
		return
	}

	callCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	cfg, err := config.LoadDefaultConfig(callCtx, config.WithRegion(region))
	if err != nil {
		log.Printf("Skipping SSM OAuth credential load (AWS config unavailable): %v", err)
		return
	}

	loadOAuthCredentialsWithClient(callCtx, ssm.NewFromConfig(cfg), missing)
}

func missingOAuthParams(prefix string) map[string]string {
	// Map SSM parameter name -> target environment variable key.
	missing := make(map[string]string)
	for _, spec := range oauthParams {
		if os.Getenv(spec.envKey) == "" {
			missing[prefix+"/"+spec.suffix] = spec.envKey
		}
	}
	return missing
}

func loadOAuthCredentialsWithClient(ctx context.Context, client ssmParameterFetcher, paramToEnv map[string]string) {
	if len(paramToEnv) == 0 {
		return
	}

	names := make([]string, 0, len(paramToEnv))
	for name := range paramToEnv {
		names = append(names, name)
	}

	out, err := client.GetParameters(ctx, &ssm.GetParametersInput{
		Names:          names,
		WithDecryption: aws.Bool(true),
	})
	if err != nil {
		log.Printf("Warning: failed to load OAuth credentials from SSM Parameter Store: %v", err)
		return
	}

	for _, param := range out.Parameters {
		if param.Name == nil || param.Value == nil {
			continue
		}
		envKey, ok := paramToEnv[*param.Name]
		if !ok {
			continue
		}
		val := strings.TrimSpace(*param.Value)
		if val == "" || val == "None" {
			continue
		}
		if err := os.Setenv(envKey, val); err == nil {
			log.Printf("Loaded %s from AWS SSM Parameter Store (%s)", envKey, *param.Name)
		}
	}
}

func isTruthyEnv(key string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}
