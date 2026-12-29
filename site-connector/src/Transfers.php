<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Bodies;
use Platform\X5f273c5d8f\Protocol\Storage;

/**
 * Pre-signed storage URLs of a running job (pull mode, packages/protocol README slice 3 §13).
 *
 * Pull mode is the default: the site never calls the App. Each job.tick answer lists what the job needs next
 * (uploads_needed / downloads_needed); the App answers on the NEXT job.tick with pre-signed URLs in the tick body
 * (signed by A as part of M's body hash). They are checked here (storage host allow-list of the build, the job's own
 * host and prefix, the object name in the path, expiry ≤ 15 min + clock slack) and kept in the private area
 * (jobs/<op>/urls.php, 0600, PHP that exits first) until used or expired, so WP-Cron ticks can use them too.
 * Push mode (the site asks the App itself, NWP-SREQ/1) only when the build or a dev wp-config sets an App origin.
 */
final class Transfers
{
    /** A URL is used only while it has at least this many seconds left. */
    public const MIN_LEFT = 30;
    /** Accepted clock difference between the App and the site. */
    public const SLACK = 300;

    private string $file;
    /** @var array<string,array<string,mixed>> name => {dir:"up"|"down", url, exp, headers?} */
    private array $urls;

    public function __construct(string $jobDir)
    {
        $this->file = $jobDir . '/urls.php';
        $r = Fs::readRecord($this->file);
        $this->urls = is_array($r) ? $r : [];
    }

    public static function forJob(string $opId): ?self
    {
        $pa = PrivateArea::current();
        return $pa === null ? null : new self($pa->sub('jobs') . '/' . $opId);
    }

    /** "pull" (default) or "push" (an App origin is configured). */
    public static function mode(): string
    {
        return Config::appOrigin() === '' ? 'pull' : 'push';
    }

    /**
     * Check and keep the URLs of a job.tick body. Throws Refuse E_SCHEMA when any entry is not allowed (nothing is kept then).
     * @param array<string,mixed> $job job row
     * @param array<int,array<string,mixed>> $uploads
     * @param array<int,array<string,mixed>> $downloads
     */
    public function accept(array $job, array $uploads, array $downloads, int $now): void
    {
        if ($uploads === [] && $downloads === []) {
            return;
        }
        if ($job['state'] !== 'running') {
            return; // the job ended meanwhile (e.g. through WP-Cron): nothing to keep
        }
        $new = self::check($job, $uploads, $downloads, $now, Config::storageHosts());
        $keep = [];
        foreach ($this->urls as $n => $u) {
            if ((int) ($u['exp'] ?? 0) > $now) {
                $keep[$n] = $u;
            }
        }
        $this->urls = $new + $keep;
        if (!Fs::writeRecord($this->file, $this->urls)) {
            throw new Refuse('E_ENV', 'cannot write the private area');
        }
    }

    /**
     * The checks of accept() without storing (also used by the offline vectors). @return array<string,array<string,mixed>>
     * @param array<string,mixed> $job
     * @param array<int,array<string,mixed>> $uploads
     * @param array<int,array<string,mixed>> $downloads
     * @param string[] $allow storage host allow-list of the build
     */
    public static function check(array $job, array $uploads, array $downloads, int $now, array $allow): array
    {
        if (($job['kind'] === 'backup' && $downloads !== []) || ($job['kind'] === 'restore' && $uploads !== [])) {
            throw new Refuse('E_SCHEMA', 'transfer direction does not fit the job');
        }
        $params = (array) $job['params'];
        $host = (string) ($params['storage']['host'] ?? '');
        $prefix = (string) ($params['storage']['prefix'] ?? '');
        $new = [];
        foreach (['up' => $uploads, 'down' => $downloads] as $dir => $list) {
            foreach ($list as $e) {
                $name = (string) $e['name'];
                if (!Storage::checkUrl((string) $e['url'], $host, $prefix, $name, $allow)) {
                    throw new Refuse('E_SCHEMA', 'pre-signed URL not allowed (host, scheme or path) for ' . $name);
                }
                $exp = (int) $e['exp'];
                if ($exp > $now + Bodies::URL_TTL + self::SLACK) {
                    throw new Refuse('E_SCHEMA', 'pre-signed URL valid longer than 15 minutes');
                }
                if ($dir === 'up' && $job['kind'] === 'backup' && strncmp($name, 'sets/', 5) === 0 && $name !== Storage::rootName((int) $job['set_no'])) {
                    throw new Refuse('E_SCHEMA', 'upload URL for the root of another set');
                }
                $new[$name] = ['dir' => $dir, 'url' => (string) $e['url'], 'exp' => $exp] + ($dir === 'up' ? ['headers' => (array) $e['headers']] : []);
            }
        }
        return $new;
    }

    /** A usable URL for this name and direction (null: none, or too close to its expiry). @return array<string,mixed>|null */
    public function get(string $name, string $dir, int $now): ?array
    {
        $u = $this->urls[$name] ?? null;
        if (!is_array($u) || ($u['dir'] ?? '') !== $dir || (int) ($u['exp'] ?? 0) < $now + self::MIN_LEFT) {
            return null;
        }
        return $u;
    }

    public function has(string $name, string $dir, int $now): bool
    {
        return $this->get($name, $dir, $now) !== null;
    }

    /** Drop a URL after use or after the store refused it (it is asked for again). */
    public function forget(string $name): void
    {
        if (!isset($this->urls[$name])) {
            return;
        }
        unset($this->urls[$name]);
        Fs::writeRecord($this->file, $this->urls);
    }
}
