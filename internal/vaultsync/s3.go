package vaultsync

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// R2Endpoint is the S3 API endpoint of a Cloudflare account.
func R2Endpoint(accountID string) string {
	return "https://" + accountID + ".r2.cloudflarestorage.com"
}

// maxObject caps what a read will accept, so a hostile bucket can't make a
// Mac allocate without limit.
const maxObject = 64 << 20

type s3Bucket struct {
	client *s3.Client
	bucket string
}

// NewS3 talks to any S3-compatible API (R2 by default) with the
// connection's static credentials.
func NewS3(c Connection) (Bucket, error) {
	u, err := url.Parse(c.Endpoint)
	loopback := u != nil && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost" || u.Hostname() == "::1")
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && loopback)) {
		return nil, fmt.Errorf("storage endpoint %q must be an https URL", c.Endpoint)
	}
	if c.Bucket == "" || c.AccessKeyID == "" || c.SecretAccessKey == "" {
		return nil, errors.New("storage bucket, access key ID and secret access key are required")
	}
	creds := aws.Credentials{AccessKeyID: c.AccessKeyID, SecretAccessKey: c.SecretAccessKey, Source: "mac-secrets"}
	client := s3.New(s3.Options{
		Region:       "auto", // R2 ignores the region but SigV4 needs one
		BaseEndpoint: aws.String(c.Endpoint),
		UsePathStyle: true,
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return creds, nil
		}),
		// Only send checksums an operation requires; S3-compatible stores
		// differ in which optional checksum headers they accept.
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
		RetryMaxAttempts:           3,
	})
	return &s3Bucket{client: client, bucket: c.Bucket}, nil
}

func statusOf(err error) int {
	var re *awshttp.ResponseError
	if errors.As(err, &re) {
		return re.HTTPStatusCode()
	}
	return 0
}

func storageErr(op, key string, err error) error {
	switch statusOf(err) {
	case http.StatusNotFound:
		return ErrNotFound
	case http.StatusNotModified:
		return ErrNotModified
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("storage %s %s: access denied: check the bucket name and token permissions (%w)", op, key, err)
	}
	return fmt.Errorf("storage %s %s: %w", op, key, err)
}

func (b *s3Bucket) Get(ctx context.Context, key, etag string) ([]byte, string, error) {
	in := &s3.GetObjectInput{Bucket: &b.bucket, Key: &key}
	if etag != "" {
		in.IfNoneMatch = aws.String(etag)
	}
	out, err := b.client.GetObject(ctx, in)
	if err != nil {
		return nil, etag, storageErr("read", key, err)
	}
	defer out.Body.Close()
	data, err := io.ReadAll(io.LimitReader(out.Body, maxObject+1))
	if err != nil {
		return nil, "", fmt.Errorf("storage read %s: %w", key, err)
	}
	if len(data) > maxObject {
		return nil, "", fmt.Errorf("storage read %s: object larger than %d bytes", key, maxObject)
	}
	return data, aws.ToString(out.ETag), nil
}

func (b *s3Bucket) Put(ctx context.Context, key string, data []byte) error {
	_, err := b.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:        &b.bucket,
		Key:           &key,
		Body:          bytes.NewReader(data),
		ContentLength: aws.Int64(int64(len(data))),
		ContentType:   aws.String("application/octet-stream"),
	})
	if err != nil {
		return storageErr("write", key, err)
	}
	return nil
}

func (b *s3Bucket) Dirs(ctx context.Context, prefix string) ([]string, error) {
	var out []string
	p := s3.NewListObjectsV2Paginator(b.client, &s3.ListObjectsV2Input{Bucket: &b.bucket, Prefix: &prefix, Delimiter: aws.String("/")})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, storageErr("list", prefix, err)
		}
		for _, cp := range page.CommonPrefixes {
			name := strings.TrimSuffix(strings.TrimPrefix(aws.ToString(cp.Prefix), prefix), "/")
			if name != "" {
				out = append(out, name)
			}
		}
	}
	return out, nil
}

func (b *s3Bucket) Keys(ctx context.Context, prefix string) ([]string, error) {
	var out []string
	p := s3.NewListObjectsV2Paginator(b.client, &s3.ListObjectsV2Input{Bucket: &b.bucket, Prefix: &prefix})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, storageErr("list", prefix, err)
		}
		for _, o := range page.Contents {
			out = append(out, aws.ToString(o.Key))
		}
	}
	return out, nil
}

func (b *s3Bucket) Delete(ctx context.Context, key string) error {
	if _, err := b.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &b.bucket, Key: &key}); err != nil {
		return storageErr("delete", key, err)
	}
	return nil
}
