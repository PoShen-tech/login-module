<?php
declare(strict_types=1);

namespace PoShen\Login\Contract;

use PoShen\Login\Entity\User;

interface UserRepositoryInterface
{
    public function findById(int $id): ?User;

    /** Email 比對不分大小寫 */
    public function findByEmail(string $email): ?User;

    public function findByIdentity(string $provider, string $subject): ?User;

    /** 新增並回傳含 id 的 User；Email 重複時須擲出 \RuntimeException */
    public function insert(User $user): User;

    public function update(User $user): void;

    public function linkIdentity(int $userId, string $provider, string $subject, ?string $email): void;

    /** 儲存一次性權杖（只存雜湊） */
    public function storeToken(int $userId, string $purpose, string $tokenHash, int $expiresAt): void;

    /** 原子性地消耗權杖；成功回傳 user id，無效/過期/已用回傳 null */
    public function consumeToken(string $purpose, string $tokenHash): ?int;

    public function addTrustedDevice(int $userId, string $tokenHash, int $expiresAt): void;

    public function isTrustedDevice(int $userId, string $tokenHash): bool;

    public function clearTrustedDevices(int $userId): void;
}
