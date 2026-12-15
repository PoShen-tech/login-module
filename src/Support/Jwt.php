<?php
declare(strict_types=1);

namespace PoShen\Login\Support;

/** 最小化的 JWT 工具：RS256 驗證（OIDC id_token）與 ES256 簽章（Apple client secret）。 */
final class Jwt
{
    /** @return array{0:array<string,mixed>,1:array<string,mixed>,2:string,3:string} header, payload, signingInput, signature */
    public static function parse(string $jwt): array
    {
        $parts = explode('.', $jwt);
        if (count($parts) !== 3) {
            throw new \InvalidArgumentException('Malformed JWT');
        }
        $header = json_decode(Base64Url::decode($parts[0]), true, 8, JSON_THROW_ON_ERROR);
        $payload = json_decode(Base64Url::decode($parts[1]), true, 8, JSON_THROW_ON_ERROR);
        if (!is_array($header) || !is_array($payload)) {
            throw new \InvalidArgumentException('Malformed JWT');
        }
        return [$header, $payload, $parts[0] . '.' . $parts[1], Base64Url::decode($parts[2])];
    }

    /** @param array<string,mixed> $jwk RSA 公鑰 JWK（n, e） */
    public static function verifyRs256(string $signingInput, string $signature, array $jwk): bool
    {
        $pem = self::rsaJwkToPem((string) ($jwk['n'] ?? ''), (string) ($jwk['e'] ?? ''));
        return openssl_verify($signingInput, $signature, $pem, OPENSSL_ALGO_SHA256) === 1;
    }

    /**
     * @param array<string,mixed> $header
     * @param array<string,mixed> $payload
     */
    public static function signEs256(array $header, array $payload, string $privateKeyPem): string
    {
        $header['alg'] = 'ES256';
        $input = Base64Url::encode(json_encode($header, JSON_THROW_ON_ERROR)) . '.'
            . Base64Url::encode(json_encode($payload, JSON_THROW_ON_ERROR));
        $key = openssl_pkey_get_private($privateKeyPem);
        if ($key === false || !openssl_sign($input, $der, $key, OPENSSL_ALGO_SHA256)) {
            throw new \RuntimeException('ES256 signing failed');
        }
        return $input . '.' . Base64Url::encode(self::derToRaw($der, 32));
    }

    /** ECDSA DER (SEQ{INT r, INT s}) → 固定長度 r||s（JWS 格式） */
    public static function derToRaw(string $der, int $size): string
    {
        $pos = 2;
        if (ord($der[1]) & 0x80) {
            $pos += ord($der[1]) & 0x7f;
        }
        $out = '';
        for ($i = 0; $i < 2; $i++) {
            $len = ord($der[$pos + 1]);
            $int = substr($der, $pos + 2, $len);
            $pos += 2 + $len;
            $out .= str_pad(ltrim($int, "\0"), $size, "\0", STR_PAD_LEFT);
        }
        return $out;
    }

    public static function rsaJwkToPem(string $n, string $e): string
    {
        $mod = self::asn1Int(Base64Url::decode($n));
        $exp = self::asn1Int(Base64Url::decode($e));
        $rsaKey = self::asn1(0x30, $mod . $exp);
        $algo = self::asn1(0x30, "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00");
        $spki = self::asn1(0x30, $algo . self::asn1(0x03, "\0" . $rsaKey));
        return "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($spki), 64, "\n") . "-----END PUBLIC KEY-----\n";
    }

    private static function asn1Int(string $bin): string
    {
        $bin = ltrim($bin, "\0");
        if ($bin === '' || (ord($bin[0]) & 0x80)) {
            $bin = "\0" . $bin;
        }
        return self::asn1(0x02, $bin);
    }

    private static function asn1(int $tag, string $content): string
    {
        $len = strlen($content);
        if ($len < 0x80) {
            $lenBytes = chr($len);
        } else {
            $b = ltrim(pack('N', $len), "\0");
            $lenBytes = chr(0x80 | strlen($b)) . $b;
        }
        return chr($tag) . $lenBytes . $content;
    }
}
