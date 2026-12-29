<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Bodies;
use Platform\X5f273c5d8f\Protocol\Bytes;
use Platform\X5f273c5d8f\Protocol\Crypto;
use Platform\X5f273c5d8f\Protocol\ProtocolException;
use Platform\X5f273c5d8f\Protocol\Uuid;

/**
 * `file.quarantine` (R3, SLICE-4 §4.4, SLICE-4-INTERFACES §2.3): moves files the platform found into the security
 * quarantine of the private area (SecQuarantine). Per item: never-move list → refused E_POLICY; the file changed since the
 * scan (hash or size) or is gone → refused E_CONFLICT; a write in the private area failed → refused E_ENV. Moving =
 * rename (copy → hash check → unlink across file systems), mode 0400. Files ≤ 256 KiB travel sealed to the org key in
 * the result while the sealed total stays ≤ 1 MiB. Afterwards OPcache is invalidated and the page cache purged.
 * Whole-command refusals: E_SCHEMA (body), E_ENV (no private area), E_BUSY (a backup or restore runs).
 */
final class FileQuarantine implements Executor
{
    public function parse(string $body): ?array
    {
        try {
            return Bodies::parseFileQuarantine($body);
        } catch (ProtocolException $e) {
            return null;
        }
    }

    public function environmentOk(): bool
    {
        return true;
    }

    public function run(array $params, CommandContext $ctx)
    {
        $pa = PrivateArea::current();
        if ($pa === null) {
            throw new Refuse('E_ENV', 'no private area');
        }
        $scanJob = null;
        if (JobDb::available()) {
            WpStore::ensureSchema();
            $db = new JobDb();
            DeadTicks::release($db, $pa, $ctx->now); // a job whose last tick died and nobody drives does not block the site
            $running = JobStore::running($db);
            if ($running !== null && $running['kind'] !== 'scan') {
                throw new Refuse('E_BUSY', 'a backup or restore runs');
            }
            $scanJob = ScanJob::byScanId($db, (string) $params['scan_id']);
        }
        $qroot = SecQuarantine::root($pa);
        if (!is_dir($qroot) || !is_writable($qroot)) {
            throw new Refuse('E_ENV', 'cannot write the quarantine');
        }
        // the current guard in mu-plugins: its rescue boot lets the file.restore of an automatic undo through when a
        // moved file was required by the theme or a plugin (the site fatals on every normal load then)
        if (defined('WP_CONTENT_DIR')) {
            GuardControl::install();
        }
        $pctx = SecQuarantine::context($pa, $scanJob);
        $orgPub = Bytes::fromB64u((string) $params['org_pub']);
        $root = SecQuarantine::wpRoot();
        $items = [];
        $refused = [];
        $sealedTotal = 0;
        foreach ($params['items'] as $it) {
            $rel = (string) $it['path'];
            $refuse = static function (string $code, string $reason) use (&$refused, $it): void {
                $refused[] = ['path' => (string) $it['path'], 'finding_id' => (string) $it['finding_id'], 'code' => $code, 'reason' => $reason];
            };
            $abs = $root . '/' . $rel;
            $why = SecQuarantine::policy($rel, $pctx);
            if ($why === null && in_array($rel, SecQuarantine::localTargets($rel), true)) {
                $why = 'target of auto_prepend_file/auto_append_file (remove the directive first)';
            }
            if ($why !== null) {
                $refuse('E_POLICY', $why);
                continue;
            }
            clearstatcache(true, $abs);
            if (is_link($abs)) {
                $refuse('E_POLICY', 'symbolic link');
                continue;
            }
            $st = @lstat($abs);
            if ($st === false || !is_file($abs)) {
                $refuse('E_CONFLICT', 'file not found (changed since the scan)');
                continue;
            }
            $real = realpath($abs);
            if ($real === false || strncmp(str_replace('\\', '/', $real), $root . '/', strlen($root) + 1) !== 0) {
                $refuse('E_POLICY', 'outside the WordPress root');
                continue;
            }
            // the real path must pass the never-move list too (a directory symlink on the way)
            $realRel = substr(str_replace('\\', '/', $real), strlen($root) + 1);
            if ($realRel !== $rel && ($w = SecQuarantine::policy($realRel, $pctx)) !== null) {
                $refuse('E_POLICY', $w);
                continue;
            }
            $sha = @hash_file('sha256', $abs);
            if (!is_string($sha) || $sha !== $it['sha256'] || (int) $st['size'] !== (int) $it['size']) {
                $refuse('E_CONFLICT', 'file changed since the scan');
                continue;
            }
            $evidence = ['too_big' => true];
            if ((int) $st['size'] <= SecQuarantine::EVIDENCE_FILE && $sealedTotal + (int) $st['size'] <= SecQuarantine::EVIDENCE_TOTAL) {
                $bytes = @file_get_contents($abs);
                if (is_string($bytes) && hash('sha256', $bytes) === $sha) {
                    $evidence = ['sealed' => Bytes::b64u(Crypto::boxSeal($bytes, $orgPub))];
                    $sealedTotal += strlen($bytes);
                }
                unset($bytes);
            }
            $qid = Uuid::v4();
            $dir = $qroot . '/' . $qid;
            if (!Fs::mkdir($dir)) {
                $refuse('E_ENV', 'cannot create the quarantine directory');
                continue;
            }
            SecQuarantine::guard($dir);
            $rec = ['qid' => $qid, 'path' => $rel, 'finding_id' => (string) $it['finding_id'], 'scan_id' => (string) $params['scan_id'],
                'plan_id' => (string) $params['plan_id'], 'op_id' => $ctx->cmd->opId, 'sha256' => $sha, 'size' => (int) $st['size'],
                'mode' => (int) $st['mode'] & 07777, 'uid' => (int) $st['uid'], 'gid' => (int) $st['gid'], 'mtime' => (int) $st['mtime'],
                'ctime' => (int) $st['ctime'], 'at' => $ctx->now, 'restored' => null];
            if (!SecQuarantine::saveRecord($pa, $qid, $rec)) {
                @rmdir($dir); // empty directory of this command only (index.php/.htaccess written by us)
                $refuse('E_ENV', 'cannot write the quarantine record');
                continue;
            }
            $target = $dir . '/' . $sha . '.bin';
            if (!self::move($abs, $target, $sha)) {
                $rec['failed'] = 'move';
                SecQuarantine::saveRecord($pa, $qid, $rec);
                $refuse('E_ENV', 'cannot move the file');
                continue;
            }
            @chmod($target, 0400);
            if (function_exists('opcache_invalidate') && !Fs::disabled('opcache_invalidate')) {
                @opcache_invalidate($abs, true);
            }
            $items[] = ['path' => $rel, 'finding_id' => (string) $it['finding_id'], 'qid' => $qid, 'sha256' => $sha, 'size' => (int) $st['size'],
                'mode' => sprintf('%04o', (int) $st['mode'] & 07777), 'uid' => (int) $st['uid'], 'gid' => (int) $st['gid'], 'mtime' => (int) $st['mtime'],
                'ctime' => (int) $st['ctime'], 'stored_as' => SecQuarantine::DIR . '/' . $qid . '/' . $sha . '.bin', 'evidence' => $evidence];
        }
        $purged = $items !== [] && function_exists('has_action') ? CachePurge::all() : [];
        return ['items' => $items, 'refused' => $refused, 'cache_purged' => $purged,
            'opcache' => $items !== [] && function_exists('opcache_invalidate') && !Fs::disabled('opcache_invalidate')];
    }

    /** rename, or copy → hash check → unlink (another file system). Never leaves two copies or none. */
    public static function move(string $from, string $to, string $sha): bool
    {
        if (@rename($from, $to)) {
            return true;
        }
        if (!@copy($from, $to)) {
            @unlink($to);
            return false;
        }
        if (@hash_file('sha256', $to) !== $sha || !@unlink($from)) {
            @unlink($to);
            return false;
        }
        return true;
    }
}
