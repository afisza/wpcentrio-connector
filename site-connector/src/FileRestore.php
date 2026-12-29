<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Bodies;
use Platform\X5f273c5d8f\Protocol\ProtocolException;

/**
 * `file.restore` (R3, SLICE-4 §4.4, SLICE-4-INTERFACES §2.4): moves a quarantined file back, byte-identical, with its
 * mode and mtime (person's decision or the App's automatic undo after a failed probe). The record stays, marked restored.
 * Refusals: E_DRIFT (unknown qid, a qid of another path, already restored), E_CONFLICT (something exists at the path),
 * E_HASH (stored bytes differ from sha256), E_ENV (no private area, the move failed).
 */
final class FileRestore implements Executor
{
    public function parse(string $body): ?array
    {
        try {
            return Bodies::parseFileRestore($body);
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
        $qid = (string) $params['qid'];
        $rec = SecQuarantine::record($pa, $qid);
        if ($rec === null || ($rec['path'] ?? null) !== $params['path']) {
            throw new Refuse('E_DRIFT', 'unknown quarantine id');
        }
        if (!empty($rec['restored'])) {
            throw new Refuse('E_DRIFT', 'already restored');
        }
        $root = SecQuarantine::wpRoot();
        $abs = $root . '/' . $params['path'];
        clearstatcache();
        if (file_exists($abs) || is_link($abs)) {
            throw new Refuse('E_CONFLICT', 'something exists at the path');
        }
        $sha = (string) $rec['sha256'];
        $stored = $pa->dir() . '/' . SecQuarantine::DIR . '/' . $qid . '/' . $sha . '.bin';
        if (!is_file($stored) || $sha !== $params['sha256'] || @hash_file('sha256', $stored) !== $params['sha256']) {
            throw new Refuse('E_HASH', 'stored file does not match');
        }
        $parent = dirname($abs);
        if (!is_dir($parent) && !@mkdir($parent, 0755, true)) {
            throw new Refuse('E_ENV', 'cannot create the directory');
        }
        @chmod($stored, 0600);
        if (!FileQuarantine::move($stored, $abs, $sha)) {
            @chmod($stored, 0400);
            throw new Refuse('E_ENV', 'cannot move the file back');
        }
        $mode = (int) $rec['mode'];
        @chmod($abs, $mode);
        @touch($abs, (int) $rec['mtime']);
        if (function_exists('opcache_invalidate') && !Fs::disabled('opcache_invalidate')) {
            @opcache_invalidate($abs, true);
        }
        $rec['restored'] = ['at' => $ctx->now, 'op_id' => $ctx->cmd->opId, 'reason' => (string) $params['reason'], 'plan_id' => (string) $params['plan_id']];
        SecQuarantine::saveRecord($pa, $qid, $rec);
        if (function_exists('has_action')) {
            CachePurge::all();
        }
        clearstatcache(true, $abs);
        return ['path' => (string) $params['path'], 'qid' => $qid, 'sha256' => $sha, 'restored' => true, 'mode' => sprintf('%04o', $mode),
            'mtime' => (int) @filemtime($abs)];
    }
}
