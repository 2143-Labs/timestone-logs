// Package s3 wraps the bucket the logs live in (Cloudflare R2): path-style
// SigV4 against a fixed base endpoint, static credentials from the tenant secret.
package s3

import (
	"context"
	"fmt"
	"io"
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
		// Callers own the retry policy (the loader retries on its next pass);
		// let the SDK fail fast so the attempt counter is real.
		o.Retryer = aws.NopRetryer{}
		// SeaweedFS does not implement the SDK's default trailing checksums.
		o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
		o.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
	})
	return &Client{api: api, bucket: bucket}, nil
}

// Bucket is the bucket this client reads.
func (c *Client) Bucket() string { return c.bucket }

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

// Object is one listed object.
type Object struct {
	Key          string
	Size         int64
	ETag         string
	LastModified time.Time
}

// List returns every object under prefix, following continuation tokens. It
// returns an error, never a truncated slice, once more than max objects exist.
func (c *Client) List(ctx context.Context, prefix string, max int) ([]Object, error) {
	var out []Object
	var token *string
	for {
		page, err := c.api.ListObjectsV2(ctx, &awss3.ListObjectsV2Input{
			Bucket:            aws.String(c.bucket),
			Prefix:            aws.String(prefix),
			MaxKeys:           aws.Int32(1000),
			ContinuationToken: token,
		})
		if err != nil {
			return nil, fmt.Errorf("s3: list %s: %w", prefix, err)
		}
		for _, o := range page.Contents {
			if len(out) == max {
				return nil, fmt.Errorf("s3: more than %d objects under %q", max, prefix)
			}
			obj := Object{Key: aws.ToString(o.Key), Size: aws.ToInt64(o.Size), ETag: strings.Trim(aws.ToString(o.ETag), "\"")}
			if o.LastModified != nil {
				obj.LastModified = *o.LastModified
			}
			out = append(out, obj)
		}
		if !aws.ToBool(page.IsTruncated) || page.NextContinuationToken == nil {
			return out, nil
		}
		token = page.NextContinuationToken
	}
}

// BucketOK checks the bucket is reachable; /readyz uses it.
func (c *Client) BucketOK(ctx context.Context) error {
	if _, err := c.api.HeadBucket(ctx, &awss3.HeadBucketInput{Bucket: aws.String(c.bucket)}); err != nil {
		return fmt.Errorf("s3: head bucket %s: %w", c.bucket, err)
	}
	return nil
}
