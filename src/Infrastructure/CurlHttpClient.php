<?php
declare(strict_types=1);

namespace PoShen\Login\Infrastructure;

use PoShen\Login\Contract\HttpClientInterface;

final class CurlHttpClient implements HttpClientInterface
{
    public function __construct(private readonly int $timeout = 10)
    {
    }

    public function postForm(string $url, array $form, array $headers = []): array
    {
        return $this->request($url, [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => http_build_query($form),
            CURLOPT_HTTPHEADER => ['Accept: application/json', ...$headers],
        ]);
    }

    public function getJson(string $url): array
    {
        return $this->request($url, [CURLOPT_HTTPHEADER => ['Accept: application/json']]);
    }

    /** @param array<int,mixed> $opts */
    private function request(string $url, array $opts): array
    {
        if (!str_starts_with($url, 'https://')) {
            throw new \RuntimeException('Only https URLs are allowed');
        }
        $ch = curl_init($url);
        curl_setopt_array($ch, $opts + [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => $this->timeout,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_FOLLOWLOCATION => false,
        ]);
        $body = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $err = curl_error($ch);
        if ($body === false) {
            throw new \RuntimeException('HTTP request failed: ' . $err);
        }
        $data = json_decode((string) $body, true);
        if ($status >= 400 || !is_array($data)) {
            throw new \RuntimeException("HTTP {$status} from remote service");
        }
        return $data;
    }
}
