<?php
declare(strict_types=1);

namespace PoShen\Login\Infrastructure;

use PoShen\Login\Contract\HttpClientInterface;
use PoShen\Login\Contract\SmsSenderInterface;

/** Twilio Programmable SMS。其他簡訊商（三竹、Every8d…）請自行實作 SmsSenderInterface。 */
final class TwilioSmsSender implements SmsSenderInterface
{
    public function __construct(
        private readonly HttpClientInterface $http,
        private readonly string $accountSid,
        private readonly string $authToken,
        private readonly string $from,
    ) {
    }

    public function send(string $phoneE164, string $message): void
    {
        $this->http->postForm(
            "https://api.twilio.com/2010-04-01/Accounts/{$this->accountSid}/Messages.json",
            ['To' => $phoneE164, 'From' => $this->from, 'Body' => $message],
            ['Authorization: Basic ' . base64_encode($this->accountSid . ':' . $this->authToken)],
        );
    }
}
