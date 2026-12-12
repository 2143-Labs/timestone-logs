// Package s3 wraps the SeaweedFS S3 endpoint: path-style SigV4 against a fixed
// base endpoint, static credentials from the tenant secret.
package s3

import (
	"context"
	"fmt"
	"io"
	"path"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
)

// normalizeEndpoint strips the trailing slash providers hand out (Cloudflare R2
// does), because path-style addressing appends "/<bucket>/<key>" and
// "//bucket/key" signs differently from "/bucket/key".
func normalizeEndpoint(endpoint string) string {
	return strings.TrimRight(endpoint, "/")
}

// Client is a bucket-bound S3 client.
type Client struct {
	api    *awss3.Client
	bucket string
}

// New builds a client for endpoint (e.g. http://192.168.6.31:8333) with
// path-style addressing, as SeaweedFS expects.
func New(ctx context.Context, endpoint, region, accessKey, secretKey, bucket string) (*Client, error) {
	if endpoint == "" {
		return nil, fmt.Errorf("s3: an endpoint is required")
	}
	endpoint = normalizeEndpoint(endpoint)
	if bucket == "" {
		return nil, fmt.Errorf("s3: a bucket is required")
	}
	if region == "" {
		region = "us-east-1"
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx,
		awsconfig.WithRegion(region),
		awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(accessKey, secretKey, "")),
	)
	if err != nil {
		return nil, fmt.Errorf("s3: load config: %w", err)
	}
	api := awss3.NewFromConfig(cfg, func(o *awss3.Options) {
		o.BaseEndpoint = aws.String(endpoint)
		o.UsePathStyle = true
		// The upload path owns its retry policy (five seconds to five
		// minutes); let the SDK fail fast so the attempt counter is real.
		o.Retryer = aws.NopRetryer{}
		// SeaweedFS does not implement the SDK's default trailing checksums.
		o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
		o.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
	})
	return &Client{api: api, bucket: bucket}, nil
}

// Bucket is the bucket this client writes to.
func (c *Client) Bucket() string { return c.bucket }

// Put uploads body as key. size must be the exact byte count.
func (c *Client) Put(ctx context.Context, key string, body io.Reader, size int64) error {
	_, err := c.api.PutObject(ctx, &awss3.PutObjectInput{
		Bucket:        aws.String(c.bucket),
		Key:           aws.String(key),
		Body:          body,
		ContentLength: aws.Int64(size),
		ContentType:   aws.String("application/octet-stream"),
	})
	if err != nil {
		return fmt.Errorf("s3: put %s: %w", key, err)
	}
	return nil
}

// Head returns the stored object's size.
func (c *Client) Head(ctx context.Context, key string) (int64, error) {
	out, err := c.api.HeadObject(ctx, &awss3.HeadObjectInput{
		Bucket: aws.String(c.bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		return 0, fmt.Errorf("s3: head %s: %w", key, err)
	}
	if out.ContentLength == nil {
		return 0, fmt.Errorf("s3: head %s: no content length", key)
	}
	return *out.ContentLength, nil
}

// Get opens an object for reading.
func (c *Client) Get(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	out, err := c.api.GetObject(ctx, &awss3.GetObjectInput{
		Bucket: aws.String(c.bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		return nil, 0, fmt.Errorf("s3: get %s: %w", key, err)
	}
	var size int64 = -1
	if out.ContentLength != nil {
		size = *out.ContentLength
	}
	return out.Body, size, nil
}

// BucketOK checks the bucket is reachable; /readyz uses it.
func (c *Client) BucketOK(ctx context.Context) error {
	if _, err := c.api.HeadBucket(ctx, &awss3.HeadBucketInput{Bucket: aws.String(c.bucket)}); err != nil {
		return fmt.Errorf("s3: head bucket %s: %w", c.bucket, err)
	}
	return nil
}

// ObjectKey is the blob layout shared by the shipper and the server's ack
// handler: logs/<yyyy>/<mm>/<dd>/<basename>. Both must compute the same key.
func ObjectKey(t time.Time, name string) string {
	t = t.UTC()
	base := path.Base(strings.ReplaceAll(name, "\\", "/"))
	if base == "." || base == "/" || base == "" {
		base = "upload.log"
	}
	return path.Join("logs", t.Format("2006"), t.Format("01"), t.Format("02"), base)
}
