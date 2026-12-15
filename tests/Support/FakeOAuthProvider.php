<?php
declare(strict_types=1);

namespace PoShen\Login\Tests\Support;

use PoShen\Login\Contract\OAuthProviderInterface;
use PoShen\Login\Provider\IdentityClaims;

final class FakeOAuthProvider implements OAuthProviderInterface
{
    public ?string $lastNonce = null;

    public function __construct(public IdentityClaims $claims)
    {
    }

    public function usesPkce(): bool
    {
        return true;
    }

    public function authorizationUrl(string $state, string $nonce, ?string $codeChallenge): string
    {
        $this->lastNonce = $nonce;
        return 'https://idp.example/auth?state=' . $state;
    }

    public function fetchClaims(string $code, string $nonce, ?string $codeVerifier, array $callbackParams = []): IdentityClaims
    {
        return $this->claims;
    }
}
