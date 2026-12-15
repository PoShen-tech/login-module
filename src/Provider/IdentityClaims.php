<?php
declare(strict_types=1);

namespace PoShen\Login\Provider;

final readonly class IdentityClaims
{
    public function __construct(
        public string $subject,
        public ?string $email,
        public bool $emailVerified,
        public ?string $name = null,
    ) {
    }
}
