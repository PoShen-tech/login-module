<?php
declare(strict_types=1);

namespace PoShen\Login\Provider;

use PoShen\Login\Config;
use PoShen\Login\Contract\HttpClientInterface;
use PoShen\Login\Support\Jwt;

/**
 * Sign in with Apple。client_secret 是以 .p8 私鑰（ES256）簽出的 JWT。
 * 注意：Apple 的 callback 是跨站 POST（form_post），且姓名只在「首次授權」於 `user` 參數提供一次。
 */
final class AppleProvider extends AbstractOidcProvider
{
    public function __construct(HttpClientInterface $http, private readonly Config $config)
    {
        parent::__construct($http);
    }

    public function usesPkce(): bool
    {
        return false;
    }

    protected function authEndpoint(): string
    {
        return 'https://appleid.apple.com/auth/authorize';
    }

    protected function tokenEndpoint(): string
    {
        return 'https://appleid.apple.com/auth/token';
    }

    protected function jwksUri(): string
    {
        return 'https://appleid.apple.com/auth/keys';
    }

    protected function issuers(): array
    {
        return ['https://appleid.apple.com'];
    }

    protected function clientId(): string
    {
        return (string) $this->config->get('apple.client_id');
    }

    protected function redirectUri(): string
    {
        return (string) $this->config->get('apple.redirect_uri');
    }

    protected function scope(): string
    {
        return 'name email';
    }

    protected function extraAuthParams(): array
    {
        return ['response_mode' => 'form_post'];
    }

    protected function clientSecret(): string
    {
        $now = time();
        return Jwt::signEs256(
            ['kid' => (string) $this->config->get('apple.key_id'), 'typ' => 'JWT'],
            [
                'iss' => (string) $this->config->get('apple.team_id'),
                'iat' => $now,
                'exp' => $now + 600,
                'aud' => 'https://appleid.apple.com',
                'sub' => $this->clientId(),
            ],
            (string) $this->config->get('apple.private_key'),
        );
    }

    protected function claimsFrom(array $payload, array $callbackParams): IdentityClaims
    {
        $claims = parent::claimsFrom($payload, $callbackParams);
        $name = null;
        if (isset($callbackParams['user']) && is_string($callbackParams['user'])) {
            $u = json_decode($callbackParams['user'], true);
            if (is_array($u) && isset($u['name']) && is_array($u['name'])) {
                $name = trim(($u['name']['firstName'] ?? '') . ' ' . ($u['name']['lastName'] ?? '')) ?: null;
            }
        }
        return new IdentityClaims($claims->subject, $claims->email, $claims->emailVerified, $name);
    }
}
