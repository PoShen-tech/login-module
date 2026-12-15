<?php
declare(strict_types=1);

namespace PoShen\Login\Contract;

use PoShen\Login\Provider\IdentityClaims;

interface OAuthProviderInterface
{
    public function usesPkce(): bool;

    public function authorizationUrl(string $state, string $nonce, ?string $codeChallenge): string;

    /**
     * 以授權碼換取並驗證 id_token。
     *
     * @param array<string,mixed> $callbackParams 回呼參數（Apple 首次會含 user JSON）
     * @throws \PoShen\Login\Exception\LoginException
     */
    public function fetchClaims(string $code, string $nonce, ?string $codeVerifier, array $callbackParams = []): IdentityClaims;
}
