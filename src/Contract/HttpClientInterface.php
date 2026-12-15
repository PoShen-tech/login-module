<?php
declare(strict_types=1);

namespace PoShen\Login\Contract;

interface HttpClientInterface
{
    /**
     * @param array<string,string> $form
     * @param list<string> $headers  例如 ["Authorization: Basic xxx"]
     * @return array<string,mixed> 解碼後的 JSON
     */
    public function postForm(string $url, array $form, array $headers = []): array;

    /** @return array<string,mixed> 解碼後的 JSON */
    public function getJson(string $url): array;
}
