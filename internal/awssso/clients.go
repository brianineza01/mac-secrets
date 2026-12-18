package awssso

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/service/sso"
	"github.com/aws/aws-sdk-go-v2/service/ssooidc"
)

// OIDCClient is the subset of the AWS SSO OIDC client used by mac-secrets.
type OIDCClient interface {
	RegisterClient(ctx context.Context, params *ssooidc.RegisterClientInput, optFns ...func(*ssooidc.Options)) (*ssooidc.RegisterClientOutput, error)
	StartDeviceAuthorization(ctx context.Context, params *ssooidc.StartDeviceAuthorizationInput, optFns ...func(*ssooidc.Options)) (*ssooidc.StartDeviceAuthorizationOutput, error)
	CreateToken(ctx context.Context, params *ssooidc.CreateTokenInput, optFns ...func(*ssooidc.Options)) (*ssooidc.CreateTokenOutput, error)
}

// SSOClient is the subset of the AWS SSO portal client used by mac-secrets.
type SSOClient interface {
	GetRoleCredentials(ctx context.Context, params *sso.GetRoleCredentialsInput, optFns ...func(*sso.Options)) (*sso.GetRoleCredentialsOutput, error)
}

// ClientFactory constructs regional AWS SSO OIDC and SSO clients.
// Tests override these functions to inject mocks without network access.
type ClientFactory struct {
	NewOIDC func(region string) OIDCClient
	NewSSO  func(region string) SSOClient
}

// DefaultClientFactory constructs direct regional AWS SDK v2 clients without
// loading ~/.aws/config or ~/.aws/credentials.
func DefaultClientFactory() ClientFactory {
	return ClientFactory{
		NewOIDC: func(region string) OIDCClient {
			return ssooidc.New(ssooidc.Options{Region: region})
		},
		NewSSO: func(region string) SSOClient {
			return sso.New(sso.Options{Region: region})
		},
	}
}
