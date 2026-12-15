<?php
declare(strict_types=1);

namespace PoShen\Login\Provider;

use PoShen\Login\Config;
use PoShen\Login\Contract\HttpClientInterface;

final class GoogleProvider extends AbstractOidcProvider
{
    public function __construct(HttpClientInterface $http, private readonly Config $config)
    {
        parent::__construct($http);
    }

    public function usesPkce(): bool
    {
        return true;
    }

    protected function authEndpoint(): string
    {
        return 'https://accounts.google.com/o/oauth2/v2/auth';
    }

    protected function tokenEndpoint(): string
    {
        return 'https://oauth2.googleapis.com/token';
    }

    protected function jwksUri(): string
    {
        return 'https://www.googleapis.com/oauth2/v3/certs';
    }

    protected function issuers(): array
    {
        return ['https://accounts.google.com', 'accounts.google.com'];
    }

    protected function clientId(): string
    {
        return (string) $this->config->get('google.client_id');
    }

    protected function clientSecret(): string
    {
        return (string) $this->config->get('google.client_secret');
    }

    protected function redirectUri(): string
    {
        return (string) $this->config->get('google.redirect_uri');
    }

    protected function scope(): string
    {
        return 'openid email profile';
    }
}
