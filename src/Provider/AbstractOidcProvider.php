<?php
declare(strict_types=1);

namespace PoShen\Login\Provider;

use PoShen\Login\Contract\HttpClientInterface;
use PoShen\Login\Contract\OAuthProviderInterface;
use PoShen\Login\Exception\LoginException;
use PoShen\Login\Support\Jwt;

/** OIDC Authorization Code 流程：換 token → 驗證 id_token 簽章、iss、aud、exp、nonce。 */
abstract class AbstractOidcProvider implements OAuthProviderInterface
{
    private const int CLOCK_SKEW = 60;

    public function __construct(protected readonly HttpClientInterface $http)
    {
    }

    abstract protected function authEndpoint(): string;

    abstract protected function tokenEndpoint(): string;

    abstract protected function jwksUri(): string;

    /** @return list<string> */
    abstract protected function issuers(): array;

    abstract protected function clientId(): string;

    abstract protected function clientSecret(): string;

    abstract protected function redirectUri(): string;

    abstract protected function scope(): string;

    /** @return array<string,string> */
    protected function extraAuthParams(): array
    {
        return [];
    }

    public function authorizationUrl(string $state, string $nonce, ?string $codeChallenge): string
    {
        $params = [
            'response_type' => 'code',
            'client_id' => $this->clientId(),
            'redirect_uri' => $this->redirectUri(),
            'scope' => $this->scope(),
            'state' => $state,
            'nonce' => $nonce,
        ] + $this->extraAuthParams();
        if ($codeChallenge !== null) {
            $params['code_challenge'] = $codeChallenge;
            $params['code_challenge_method'] = 'S256';
        }
        return $this->authEndpoint() . '?' . http_build_query($params, '', '&', PHP_QUERY_RFC3986);
    }

    public function fetchClaims(string $code, string $nonce, ?string $codeVerifier, array $callbackParams = []): IdentityClaims
    {
        $form = [
            'grant_type' => 'authorization_code',
            'code' => $code,
            'redirect_uri' => $this->redirectUri(),
            'client_id' => $this->clientId(),
            'client_secret' => $this->clientSecret(),
        ];
        if ($codeVerifier !== null) {
            $form['code_verifier'] = $codeVerifier;
        }
        try {
            $token = $this->http->postForm($this->tokenEndpoint(), $form);
            $idToken = $token['id_token'] ?? null;
            if (!is_string($idToken)) {
                throw new LoginException('oauth_failed', 'No id_token in token response');
            }
            $payload = $this->verifyIdToken($idToken, $nonce);
        } catch (LoginException $e) {
            throw $e;
        } catch (\Throwable $e) {
            throw new LoginException('oauth_failed', 'OAuth exchange failed', $e);
        }
        return $this->claimsFrom($payload, $callbackParams);
    }

    /**
     * @param array<string,mixed> $payload
     * @param array<string,mixed> $callbackParams
     */
    protected function claimsFrom(array $payload, array $callbackParams): IdentityClaims
    {
        $verified = $payload['email_verified'] ?? false;
        return new IdentityClaims(
            (string) $payload['sub'],
            isset($payload['email']) ? strtolower((string) $payload['email']) : null,
            $verified === true || $verified === 'true',
            isset($payload['name']) ? (string) $payload['name'] : null,
        );
    }

    /** @return array<string,mixed> */
    protected function verifyIdToken(string $jwt, string $expectedNonce): array
    {
        [$header, $payload, $input, $sig] = Jwt::parse($jwt);
        if (($header['alg'] ?? '') !== 'RS256') {
            throw new LoginException('oauth_failed', 'Unsupported alg');
        }
        $jwks = $this->http->getJson($this->jwksUri());
        $key = null;
        foreach ((array) ($jwks['keys'] ?? []) as $k) {
            if (($k['kid'] ?? null) === ($header['kid'] ?? '') && ($k['kty'] ?? '') === 'RSA') {
                $key = $k;
                break;
            }
        }
        if ($key === null || !Jwt::verifyRs256($input, $sig, $key)) {
            throw new LoginException('oauth_failed', 'Bad id_token signature');
        }
        $now = time();
        $aud = (array) ($payload['aud'] ?? []);
        if (!in_array($payload['iss'] ?? '', $this->issuers(), true)
            || !in_array($this->clientId(), $aud, true)
            || ($payload['exp'] ?? 0) < $now - self::CLOCK_SKEW
            || ($payload['iat'] ?? 0) > $now + self::CLOCK_SKEW
            || !isset($payload['sub'])
            || !hash_equals($expectedNonce, (string) ($payload['nonce'] ?? ''))) {
            throw new LoginException('oauth_failed', 'Invalid id_token claims');
        }
        return $payload;
    }
}
