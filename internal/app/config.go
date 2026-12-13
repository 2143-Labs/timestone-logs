package app

import (
	"fmt"
	"os"
	"strings"
)

// Config is the environment contract of the serve subcommand. Every field is
// filled from the variable of the same name; a missing one is a startup error
// that names the variable.
type Config struct {
	Port                 string
	ReviewHost           string
	S3Endpoint           string
	S3Bucket             string
	S3Region             string
	S3AccessKey          string
	S3SecretKey          string
	SessionKeyFile       string
	OIDCIssuer           string
	OIDCClientID         string
	OIDCRedirectURL      string
	OIDCClientSecretFile string
	OIDCAllowedGroup     string
	DatabaseURL          string
}

// LoadConfig reads the serve environment, reporting every missing variable at
// once rather than one per restart.
func LoadConfig() (Config, error) {
	var missing []string
	get := func(key string) string {
		v := strings.TrimSpace(os.Getenv(key))
		if v == "" {
			missing = append(missing, key)
		}
		return v
	}
	c := Config{
		Port:                 get("PORT"),
		ReviewHost:           get("REVIEW_HOST"),
		S3Endpoint:           get("S3_ENDPOINT"),
		S3Bucket:             get("S3_BUCKET"),
		S3Region:             get("S3_REGION"),
		S3AccessKey:          get("S3_ACCESS_KEY"),
		S3SecretKey:          get("S3_SECRET_KEY"),
		SessionKeyFile:       get("SESSION_KEY_FILE"),
		OIDCIssuer:           get("OIDC_ISSUER"),
		OIDCClientID:         get("OIDC_CLIENT_ID"),
		OIDCRedirectURL:      get("OIDC_REDIRECT_URL"),
		OIDCClientSecretFile: get("OIDC_CLIENT_SECRET_FILE"),
		OIDCAllowedGroup:     get("OIDC_ALLOWED_GROUP"),
		DatabaseURL:          get("DATABASE_URL"),
	}
	if len(missing) > 0 {
		return Config{}, fmt.Errorf("app: missing required environment variable(s): %s", strings.Join(missing, ", "))
	}
	return c, nil
}
