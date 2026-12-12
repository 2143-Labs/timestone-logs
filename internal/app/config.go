package app

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Config is the environment contract of the serve subcommand. Every field is
// filled from the variable of the same name; a missing one is a startup error
// that names the variable.
type Config struct {
	Port                 string
	InternalAddr         string
	LogsHost             string
	ReviewHost           string
	SpoolDir             string
	MaxUploadBytes       int64
	MaxSpoolBytes        int64
	S3Endpoint           string
	S3Bucket             string
	S3Region             string
	S3AccessKey          string
	S3SecretKey          string
	KeysFile             string
	SessionKeyFile       string
	InternalTokenFile    string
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
		InternalAddr:         get("INTERNAL_ADDR"),
		LogsHost:             get("LOGS_HOST"),
		ReviewHost:           get("REVIEW_HOST"),
		SpoolDir:             get("SPOOL_DIR"),
		S3Endpoint:           get("S3_ENDPOINT"),
		S3Bucket:             get("S3_BUCKET"),
		S3Region:             get("S3_REGION"),
		S3AccessKey:          get("S3_ACCESS_KEY"),
		S3SecretKey:          get("S3_SECRET_KEY"),
		KeysFile:             get("KEYS_FILE"),
		SessionKeyFile:       get("SESSION_KEY_FILE"),
		InternalTokenFile:    get("INTERNAL_TOKEN_FILE"),
		OIDCIssuer:           get("OIDC_ISSUER"),
		OIDCClientID:         get("OIDC_CLIENT_ID"),
		OIDCRedirectURL:      get("OIDC_REDIRECT_URL"),
		OIDCClientSecretFile: get("OIDC_CLIENT_SECRET_FILE"),
		OIDCAllowedGroup:     get("OIDC_ALLOWED_GROUP"),
		DatabaseURL:          get("DATABASE_URL"),
	}
	maxUpload := get("MAX_UPLOAD_BYTES")
	maxSpool := get("MAX_SPOOL_BYTES")
	if len(missing) > 0 {
		return Config{}, fmt.Errorf("app: missing required environment variable(s): %s", strings.Join(missing, ", "))
	}
	var err error
	if c.MaxUploadBytes, err = parsePositive("MAX_UPLOAD_BYTES", maxUpload); err != nil {
		return Config{}, err
	}
	if c.MaxSpoolBytes, err = parsePositive("MAX_SPOOL_BYTES", maxSpool); err != nil {
		return Config{}, err
	}
	return c, nil
}

func parsePositive(name, raw string) (int64, error) {
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("app: %s must be a positive integer, got %q", name, raw)
	}
	return n, nil
}
