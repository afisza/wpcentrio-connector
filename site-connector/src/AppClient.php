<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Bodies;
use Platform\X5f273c5d8f\Protocol\Bytes;
use Platform\X5f273c5d8f\Protocol\SiteRequest;
use Platform\X5f273c5d8f\Protocol\Storage;

/**
 * The site's side of SLICE-3 §3 "Uploads": PUTs / GETs one object directly to the store with a pre-signed URL and
 * checks that URL against the build's storage host allow-list and the job's prefix first. The site holds no storage
 * credential. The URL comes either from a job.tick body (pull mode, the default: Transfers, README slice 3 §13) or,
 * in push mode only (an App origin configured), from a request the site signs with S (NWP-SREQ/1, README §8).
 * Errors: JobFail (transient = retry next tick: network, 429, 5xx, expired URL; otherwise the job fails).
 */
final class AppClient
{
    private string $origin;
    private Trust $trust;
    private string $opId;
    private string $host;
    private string $prefix;
    /** @var string[] */
    private array $allow;

    public function __construct(Trust $trust, string $opId, string $storageHost, string $prefix)
    {
        $this->origin = rtrim(Config::appOrigin(), '/');
        $this->trust = $trust;
        $this->opId = $opId;
        $this->host = $storageHost;
        $this->prefix = $prefix;
        $this->allow = Config::storageHosts();
    }

    /**
     * Upload a local object file. $pull = the URL entry handed over in a job.tick (pull mode); null = ask the App (push).
     * @param array<string,mixed>|null $pull
     * @return string "uploaded" | "exists"
     */
    public function upload(string $name, string $file, string $sha256Hex, int $size, float $timeout, ?array $pull = null): string
    {
        if ($pull === null) {
            $grant = $this->ask(SiteRequest::ROUTE_UPLOADS, Bodies::uploadRequest($this->opId, $name, $size, $sha256Hex));
            if (!empty($grant['exists'])) {
                return 'exists';
            }
            $url = $this->url($grant, $name);
        } else {
            $url = $this->url($pull, $name);
            $h = (array) ($pull['headers'] ?? []);
            if (($h['x-amz-checksum-sha256'] ?? '') !== base64_encode((string) hex2bin($sha256Hex))
                || (isset($h['Content-Length']) && $h['Content-Length'] !== (string) $size)) {
                throw JobFail::retry('upload URL signed for other bytes: ' . $name);
            }
        }
        $body = @file_get_contents($file);
        if (!is_string($body) || strlen($body) !== $size || !hash_equals($sha256Hex, bin2hex(\Platform\X5f273c5d8f\Protocol\Aead::sha256($body)))) {
            throw new JobFail('E_ENV', 'local object changed before upload: ' . $name);
        }
        $r = wp_remote_request($url, [
            'method' => 'PUT', 'body' => $body, 'timeout' => max(5.0, $timeout), 'redirection' => 0, 'httpversion' => '1.1',
            'headers' => [
                'If-None-Match' => '*',
                'x-amz-checksum-sha256' => base64_encode((string) hex2bin($sha256Hex)),
                'Content-Type' => 'application/octet-stream',
                'Expect' => '',
            ],
        ]);
        unset($body);
        if (is_wp_error($r)) {
            throw self::transportFail('upload', $r, $url);
        }
        $code = (int) wp_remote_retrieve_response_code($r);
        if ($code === 200) {
            return 'uploaded';
        }
        if ($code === 412) {
            return 'exists';
        }
        // 400 BadDigest/IncompleteBody, 403 (expired URL), 5xx: retried with a fresh URL in a later tick.
        throw JobFail::retry('upload: storage answered HTTP ' . $code);
    }

    /**
     * A transport error of a storage request. WordPress refusing the request itself (WP_HTTP_BLOCK_EXTERNAL without the
     * storage host in WP_ACCESSIBLE_HOSTS: `http_request_not_executed`) will not change by retrying: the job fails at
     * once with E_ENV and says what to change. Anything else (timeouts, DNS, TLS) is retried in a later tick.
     */
    private static function transportFail(string $what, \WP_Error $e, string $url): JobFail
    {
        if ($e->get_error_code() === 'http_request_not_executed') {
            $host = (string) wp_parse_url($url, PHP_URL_HOST);
            return new JobFail('E_ENV', $what . ': WordPress blocks outgoing requests to the storage host ' . $host
                . ' (WP_HTTP_BLOCK_EXTERNAL); add it to WP_ACCESSIBLE_HOSTS in wp-config.php');
        }
        return JobFail::retry($what . ': ' . $e->get_error_code());
    }

    /**
     * Download an object into $dest (at most $maxBytes). $pull as for upload().
     * @param array<string,mixed>|null $pull
     * @return int bytes
     */
    public function download(string $name, string $dest, int $maxBytes, float $timeout, ?array $pull = null): int
    {
        $grant = $pull ?? $this->ask(SiteRequest::ROUTE_DOWNLOADS, Bodies::downloadRequest($this->opId, $name));
        $url = $this->url($grant, $name);
        @unlink($dest);
        $r = wp_remote_get($url, [
            'timeout' => max(5.0, $timeout), 'redirection' => 0, 'stream' => true, 'filename' => $dest,
            'limit_response_size' => $maxBytes + 1, 'httpversion' => '1.1',
        ]);
        if (is_wp_error($r)) {
            @unlink($dest);
            throw self::transportFail('download', $r, $url);
        }
        $code = (int) wp_remote_retrieve_response_code($r);
        if ($code === 404) {
            @unlink($dest);
            throw new JobFail('E_HASH', 'object missing in storage: ' . $name);
        }
        if ($code !== 200) {
            @unlink($dest);
            throw JobFail::retry('download: storage answered HTTP ' . $code);
        }
        clearstatcache(true, $dest);
        $n = (int) @filesize($dest);
        if ($n > $maxBytes) {
            @unlink($dest);
            throw new JobFail('E_HASH', 'object larger than allowed: ' . $name);
        }
        @chmod($dest, 0600);
        return $n;
    }

    /** @return array<string,mixed> */
    private function ask(string $route, string $body): array
    {
        if ($this->origin === '') {
            throw new JobFail('E_ENV', 'no App origin (pull mode: URLs come with job.tick)');
        }
        $req = SiteRequest::create($this->trust->siteId, $route, $this->opId, $body, time());
        $r = wp_remote_post($this->origin . '/' . $route, [
            'timeout' => 20, 'redirection' => 0, 'body' => $body,
            'headers' => [
                'Content-Type' => 'application/json',
                Config::wireHeader('Site-Request') => Bytes::b64u($req->encode()),
                Config::wireHeader('Site-Sig') => Bytes::b64u($req->sign($this->trust->sSk)),
            ],
        ]);
        if (is_wp_error($r)) {
            throw JobFail::retry('App: ' . $r->get_error_code());
        }
        $code = (int) wp_remote_retrieve_response_code($r);
        $raw = (string) wp_remote_retrieve_body($r);
        $j = strlen($raw) <= 65536 ? json_decode($raw, true) : null;
        if ($code === 429 || $code >= 500) {
            throw JobFail::retry('App answered HTTP ' . $code);
        }
        if ($code !== 200 || !is_array($j)) {
            $why = is_array($j) && isset($j['error']['code']) ? (string) $j['error']['code'] : 'HTTP ' . $code;
            throw new JobFail('E_ENV', 'App refused the ' . substr($route, 13) . ' request: ' . substr($why, 0, 80));
        }
        return $j;
    }

    /** @param array<string,mixed> $grant */
    private function url(array $grant, string $name): string
    {
        $url = $grant['url'] ?? null;
        if (!is_string($url) || strlen($url) > 4096 || !Storage::checkUrl($url, $this->host, $this->prefix, $name, $this->allow)) {
            throw new JobFail('E_ENV', 'pre-signed URL refused (host or path not allowed)');
        }
        return $url;
    }
}
