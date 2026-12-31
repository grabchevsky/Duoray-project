<?php
declare(strict_types=1);

namespace Duolytics\Robots;

// Use only addresses from the checked answer, including for the TLS connection.
function publicAddresses(array $records): array
{
    $addresses = [];
    foreach ($records as $record) {
        $ip = $record['ip'] ?? $record['ipv6'] ?? null;
        if ($ip === null) continue; // CNAME
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_GLOBAL_RANGE)) return [];
        $v6 = str_contains($ip, ':');
        // Exclude multicast and transition addresses as well as local ranges.
        if ($v6) {
            if (!preg_match('/^[23][0-9a-f]{3}:/i', $ip) || str_starts_with($ip, '2002:')) return [];
        } elseif ((int)$ip >= 224) {
            return [];
        }
        $addresses[] = $v6 ? "[$ip]" : $ip;
    }
    return array_unique($addresses);
}

function status(string $origin): int
{
    if (\secureOrigin($origin) !== $origin || !function_exists('curl_init') || !function_exists('dns_get_record')) return 0;
    $host = parse_url($origin, PHP_URL_HOST);
    $port = parse_url($origin, PHP_URL_PORT) ?? 443;
    $records = @dns_get_record($host.'.', DNS_A | DNS_AAAA);
    $ips = publicAddresses($records ?: []);
    if (!$ips) return 0;

    $ch = curl_init($origin.'/robots.txt');
    if (!$ch || !curl_setopt_array($ch, [
        CURLOPT_RESOLVE => ["$host:$port:".implode(',', $ips)],
        CURLOPT_PROXY => '',
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_CONNECTTIMEOUT => 2,
        CURLOPT_TIMEOUT => 5,
        CURLOPT_USERAGENT => 'Duolytics/1.0',
        // GET works even on servers without HEAD. Stop at the first body chunk.
        CURLOPT_WRITEFUNCTION => static fn($handle, $chunk) => 0,
    ])) return 0;
    if (curl_exec($ch) === false && curl_errno($ch) !== CURLE_WRITE_ERROR) return 0;
    return (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
}

function connectionError(string $origin): ?string
{
    $code = status($origin);
    if ($code === 404 || $code === 410) return null;
    if ($code >= 200 && $code < 300) return 'На сайте есть robots.txt. Подключить такой сайт нельзя.';
    return 'Не удалось проверить /robots.txt. Проверьте HTTPS-адрес сайта и повторите попытку.';
}
