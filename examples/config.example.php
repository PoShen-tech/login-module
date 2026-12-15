<?php
// 複製為 config.php 後修改。secret_key 請用：php -r "echo base64_encode(random_bytes(32)),PHP_EOL;"
return [
    'app_name' => '範例網站',
    'secret_key' => '',
    'methods' => ['password' => true, 'google' => false, 'apple' => false],
    'google' => [
        'client_id' => '',
        'client_secret' => '',
        'redirect_uri' => 'http://localhost:8080/oauth/google/callback',
    ],
    'apple' => [
        'client_id' => '',            // Services ID
        'team_id' => '',
        'key_id' => '',
        'private_key' => '',          // .p8 內容
        'redirect_uri' => 'https://your.domain/oauth/apple/callback', // Apple 要求 https，本機測試可用 ngrok
    ],
    'redirect' => [
        'default' => '/dashboard',
        'by_method' => [],            // 例如 ['google' => '/welcome']
        'allowed_hosts' => [],
    ],
    'mfa' => ['required' => false, 'apply_to_oauth' => false],
    'urls' => [
        'verify_email' => 'http://localhost:8080/verify-email',
        'reset_password' => 'http://localhost:8080/reset',
    ],
];
