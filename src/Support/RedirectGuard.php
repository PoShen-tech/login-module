<?php
declare(strict_types=1);

namespace PoShen\Login\Support;

use PoShen\Login\Config;
use PoShen\Login\Enum\LoginMethod;

/**
 * 決定驗證後導向哪裡，並防止 Open Redirect：
 * return_to 只接受「站內相對路徑」或白名單主機的 https 網址。
 */
final class RedirectGuard
{
    public function __construct(private readonly Config $config)
    {
    }

    public function isSafe(?string $url): bool
    {
        if ($url === null || $url === '' || preg_match('/[\x00-\x1f\x7f\\\\]/', $url)) {
            return false;
        }
        if ($url[0] === '/') {
            return !str_starts_with($url, '//');
        }
        $parts = parse_url($url);
        if ($parts === false || ($parts['scheme'] ?? '') !== 'https' || isset($parts['user']) || !isset($parts['host'])) {
            return false;
        }
        $allowed = array_map('strtolower', (array) $this->config->get('redirect.allowed_hosts', []));
        return in_array(strtolower($parts['host']), $allowed, true);
    }

    public function resolve(?string $returnTo, LoginMethod $method): string
    {
        if ($this->config->get('redirect.allow_return_to', true) && $this->isSafe($returnTo)) {
            return $returnTo;
        }
        $byMethod = $this->config->get('redirect.by_method.' . $method->value);
        return is_string($byMethod) && $byMethod !== '' ? $byMethod : (string) $this->config->get('redirect.default', '/');
    }
}
