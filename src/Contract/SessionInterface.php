<?php
declare(strict_types=1);

namespace PoShen\Login\Contract;

interface SessionInterface
{
    public function get(string $key, mixed $default = null): mixed;

    public function set(string $key, mixed $value): void;

    public function remove(string $key): void;

    /** 登入成功/權限變更時更換 session id（防 session fixation） */
    public function regenerate(): void;

    public function destroy(): void;
}
