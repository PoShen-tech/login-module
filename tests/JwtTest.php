<?php
declare(strict_types=1);

namespace PoShen\Login\Tests;

use PHPUnit\Framework\TestCase;
use PoShen\Login\Support\Base64Url;
use PoShen\Login\Support\Jwt;

final class JwtTest extends TestCase
{
    public function testRs256VerifyWithJwk(): void
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
        $d = openssl_pkey_get_details($key);
        $jwk = ['n' => Base64Url::encode($d['rsa']['n']), 'e' => Base64Url::encode($d['rsa']['e'])];
        $input = Base64Url::encode('{"alg":"RS256"}') . '.' . Base64Url::encode('{"sub":"1"}');
        openssl_sign($input, $sig, $key, OPENSSL_ALGO_SHA256);
        self::assertTrue(Jwt::verifyRs256($input, $sig, $jwk));
        self::assertFalse(Jwt::verifyRs256($input . 'x', $sig, $jwk));
    }

    public function testEs256SignatureVerifies(): void
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        openssl_pkey_export($key, $pem);
        $pub = openssl_pkey_get_details($key)['key'];
        for ($i = 0; $i < 20; $i++) { // 多跑幾次以涵蓋 r/s 前導零、高位元的 DER 變體
            $jwt = Jwt::signEs256(['kid' => 'K'], ['iss' => 'team', 'n' => $i], $pem);
            [$h, $p, $input, $raw] = Jwt::parse($jwt);
            self::assertSame('ES256', $h['alg']);
            self::assertSame(64, strlen($raw));
            self::assertSame(1, openssl_verify($input, self::rawToDer($raw), $pub, OPENSSL_ALGO_SHA256));
        }
    }

    private static function rawToDer(string $raw): string
    {
        $int = static function (string $b): string {
            $b = ltrim($b, "\0");
            if ($b === '' || ord($b[0]) & 0x80) {
                $b = "\0" . $b;
            }
            return "\x02" . chr(strlen($b)) . $b;
        };
        $body = $int(substr($raw, 0, 32)) . $int(substr($raw, 32));
        return "\x30" . chr(strlen($body)) . $body;
    }
}
