<?php
declare(strict_types=1);

namespace PoShen\Login\Infrastructure;

use PoShen\Login\Contract\UserRepositoryInterface;
use PoShen\Login\Entity\User;

/** 以 PDO 實作（MySQL / SQLite 通用）。Email 欄位須為不分大小寫的唯一鍵（見 sql/）。 */
final class PdoUserRepository implements UserRepositoryInterface
{
    public function __construct(private readonly \PDO $pdo)
    {
        $this->pdo->setAttribute(\PDO::ATTR_ERRMODE, \PDO::ERRMODE_EXCEPTION);
    }

    public function findById(int $id): ?User
    {
        return $this->fetchUser('SELECT * FROM users WHERE id = ?', [$id]);
    }

    public function findByEmail(string $email): ?User
    {
        return $this->fetchUser('SELECT * FROM users WHERE LOWER(email) = ?', [strtolower($email)]);
    }

    public function findByIdentity(string $provider, string $subject): ?User
    {
        return $this->fetchUser(
            'SELECT u.* FROM users u JOIN user_identities i ON i.user_id = u.id WHERE i.provider = ? AND i.subject = ?',
            [$provider, $subject],
        );
    }

    public function insert(User $user): User
    {
        try {
            $this->pdo->prepare(
                'INSERT INTO users (email, email_verified_at, password_hash, name, phone, phone_verified, totp_secret_enc,
                 totp_enabled, totp_last_step, email_otp_enabled, sms_otp_enabled, backup_codes, created_at, last_login_at)
                 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)'
            )->execute($this->values($user));
        } catch (\PDOException $e) {
            throw new \RuntimeException('Insert user failed (duplicate email?)', 0, $e);
        }
        $user->id = (int) $this->pdo->lastInsertId();
        return $user;
    }

    public function update(User $user): void
    {
        $this->pdo->prepare(
            'UPDATE users SET email=?, email_verified_at=?, password_hash=?, name=?, phone=?, phone_verified=?, totp_secret_enc=?,
             totp_enabled=?, totp_last_step=?, email_otp_enabled=?, sms_otp_enabled=?, backup_codes=?, created_at=?, last_login_at=?
             WHERE id=?'
        )->execute([...$this->values($user), $user->id]);
    }

    public function linkIdentity(int $userId, string $provider, string $subject, ?string $email): void
    {
        $this->pdo->prepare('INSERT INTO user_identities (provider, subject, user_id, email, created_at) VALUES (?,?,?,?,?)')
            ->execute([$provider, $subject, $userId, $email, time()]);
    }

    public function storeToken(int $userId, string $purpose, string $tokenHash, int $expiresAt): void
    {
        $this->pdo->prepare('INSERT INTO login_tokens (user_id, purpose, token_hash, expires_at) VALUES (?,?,?,?)')
            ->execute([$userId, $purpose, $tokenHash, $expiresAt]);
    }

    public function consumeToken(string $purpose, string $tokenHash): ?int
    {
        $now = time();
        $stmt = $this->pdo->prepare('SELECT id, user_id FROM login_tokens WHERE purpose=? AND token_hash=? AND used_at IS NULL AND expires_at > ?');
        $stmt->execute([$purpose, $tokenHash, $now]);
        $row = $stmt->fetch(\PDO::FETCH_ASSOC);
        if (!$row) {
            return null;
        }
        $upd = $this->pdo->prepare('UPDATE login_tokens SET used_at=? WHERE id=? AND used_at IS NULL');
        $upd->execute([$now, $row['id']]);
        return $upd->rowCount() === 1 ? (int) $row['user_id'] : null;
    }

    public function addTrustedDevice(int $userId, string $tokenHash, int $expiresAt): void
    {
        $this->pdo->prepare('DELETE FROM trusted_devices WHERE expires_at <= ?')->execute([time()]);
        $this->pdo->prepare('INSERT INTO trusted_devices (user_id, token_hash, expires_at) VALUES (?,?,?)')
            ->execute([$userId, $tokenHash, $expiresAt]);
    }

    public function isTrustedDevice(int $userId, string $tokenHash): bool
    {
        $stmt = $this->pdo->prepare('SELECT 1 FROM trusted_devices WHERE user_id=? AND token_hash=? AND expires_at > ?');
        $stmt->execute([$userId, $tokenHash, time()]);
        return (bool) $stmt->fetchColumn();
    }

    public function clearTrustedDevices(int $userId): void
    {
        $this->pdo->prepare('DELETE FROM trusted_devices WHERE user_id=?')->execute([$userId]);
    }

    /** @param list<mixed> $params */
    private function fetchUser(string $sql, array $params): ?User
    {
        $stmt = $this->pdo->prepare($sql);
        $stmt->execute($params);
        $r = $stmt->fetch(\PDO::FETCH_ASSOC);
        if (!$r) {
            return null;
        }
        return new User(
            id: (int) $r['id'],
            email: $r['email'],
            emailVerifiedAt: $r['email_verified_at'] !== null ? (int) $r['email_verified_at'] : null,
            passwordHash: $r['password_hash'],
            name: $r['name'],
            phone: $r['phone'],
            phoneVerified: (bool) $r['phone_verified'],
            totpSecretEnc: $r['totp_secret_enc'],
            totpEnabled: (bool) $r['totp_enabled'],
            totpLastStep: (int) $r['totp_last_step'],
            emailOtpEnabled: (bool) $r['email_otp_enabled'],
            smsOtpEnabled: (bool) $r['sms_otp_enabled'],
            backupCodeHashes: $r['backup_codes'] ? (array) json_decode($r['backup_codes'], true) : [],
            createdAt: (int) $r['created_at'],
            lastLoginAt: $r['last_login_at'] !== null ? (int) $r['last_login_at'] : null,
        );
    }

    /** @return list<mixed> */
    private function values(User $u): array
    {
        return [
            $u->email, $u->emailVerifiedAt, $u->passwordHash, $u->name, $u->phone, (int) $u->phoneVerified, $u->totpSecretEnc,
            (int) $u->totpEnabled, $u->totpLastStep, (int) $u->emailOtpEnabled, (int) $u->smsOtpEnabled,
            $u->backupCodeHashes === [] ? null : json_encode(array_values($u->backupCodeHashes)),
            $u->createdAt ?: time(), $u->lastLoginAt,
        ];
    }
}
