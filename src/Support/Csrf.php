<?php
declare(strict_types=1);

namespace PoShen\Login\Support;

use PoShen\Login\Contract\SessionInterface;

final class Csrf
{
    private const string KEY = 'csrf.token';

    public function __construct(private readonly SessionInterface $session)
    {
    }

    public function token(): string
    {
        $t = $this->session->get(self::KEY);
        if (!is_string($t)) {
            $t = bin2hex(random_bytes(32));
            $this->session->set(self::KEY, $t);
        }
        return $t;
    }

    public function verify(?string $submitted): bool
    {
        $t = $this->session->get(self::KEY);
        return is_string($t) && is_string($submitted) && hash_equals($t, $submitted);
    }
}
