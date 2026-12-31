<?php
declare(strict_types=1);

// PHP's local test server serves the real entry points. Only external DNS
// and network I/O are replaced. Keep cURL's actual option validation.
namespace Duolytics\Robots;

function dns_get_record($domain, $type) {
    return match ($domain) {
        'unresolved.test.' => false,
        'internal.test.' => [['ip'=>'10.0.0.1']],
        'mixed.test.' => [['ip'=>'1.1.1.1'], ['ipv6'=>'::1']],
        'linklocal.test.' => [['ip'=>'169.254.169.254']],
        'ipv6.test.' => [['ipv6'=>'2606:4700:4700::1111']],
        default => [['ip'=>'1.1.1.1']],
    };
}

function curl_init($url) {
    $GLOBALS['url'] = $url;
    return \curl_init($url);
}

function curl_setopt_array($ch, $options) {
    $url = parse_url($GLOBALS['url']);
    $host = $url['host'];
    $port = $url['port'] ?? 443;
    $ip = $host === 'ipv6.test' ? '[2606:4700:4700::1111]' : '1.1.1.1';
    if ($url['scheme'] !== 'https' || $url['path'] !== '/robots.txt'
        || $options[CURLOPT_RESOLVE] !== ["$host:$port:$ip"]
        || $options[CURLOPT_FOLLOWLOCATION] || $options[CURLOPT_PROXY] !== ''
        || !$options[CURLOPT_SSL_VERIFYPEER] || $options[CURLOPT_SSL_VERIFYHOST] !== 2) {
        throw new \RuntimeException('Unexpected robots request');
    }
    return \curl_setopt_array($ch, $options);
}

function curl_exec($ch) {
    return $GLOBALS['url'] !== 'https://timeout.test/robots.txt';
}

function curl_getinfo($ch, $option) {
    return match (parse_url($GLOBALS['url'], PHP_URL_HOST)) {
        'present.test' => 200, 'empty.test' => 204, 'redirect.test' => 302,
        'denied.test' => 403, 'unavailable.test' => 503, 'gone.test' => 410,
        default => 404,
    };
}

if (PHP_SAPI !== 'cli-server') exit;
$_SERVER['HTTPS'] = 'on';
$host = $_SERVER['HTTP_HOST'];
if (!in_array($host, ['lk.duolytics.space', 'st.duolytics.space', 'aaa.duolytics.space', 'vpn.duolytics.space'], true)) {
    http_response_code(400);
    exit;
}
require __DIR__.'/duolytics/public_html/'.$host.'/index.php';
