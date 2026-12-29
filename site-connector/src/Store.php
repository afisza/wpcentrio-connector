<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

/**
 * Everything the check list needs from the site. Implemented on WordPress by
 * WpStore and in memory by the vector runner (protocol/vectors/run.php).
 * Methods marked "write" are only called after check 9.
 */
interface Store
{
    /**
     * State of an operation refused before it was stored (checks 10–13, or a store that failed in check 15): it never ran
     * and has no receipt; its op_id is known only so that check 14 refuses it again (E_REPLAY). Round 4, connector 0.8.7.
     */
    public const REFUSED_EARLY = 'refused_early';

    /** Paired state from the database (and the key file), or null when not paired. */
    public function trust(): ?Trust;

    /**
     * State file of SECURITY_ARCHITECTURE §4.7, or null when the host allows no file
     * ("no rewind protection"). Keys: installation_id, counter, safe_mode, paused, unpaired.
     * @return array<string,mixed>|null
     */
    public function fileState(): ?array;

    /** Raw `home` option (not filtered). */
    public function currentHome(): string;

    /** Raw `siteurl` option (not filtered). */
    public function currentSiteurl(): string;

    public function isMultisite(): bool;

    /** write: safe mode in database and state file. */
    public function enterSafeMode(string $reason): void;

    /** Site lock (non-blocking). */
    public function lock(): bool;

    public function unlock(): void;

    /**
     * A stored operation, or one recorded by noteRefused (state REFUSED_EARLY).
     * @return array{body_hash:string,state:string,http_status:int,response:?string}|null
     */
    public function findOp(string $opId): ?array;

    /**
     * write: nonce and op_id in one row, both unique, state "accepted". With `grant_hash`
     * (raw 32 B, update.rollback) the grant is marked used in the same transaction; a grant
     * already used (by a command or by the local guard) gives dup_grant and nothing is stored.
     * @param array{nonce:string,op_id:string,op_kind:string,op_class:string,m_hash:string,body_hash:string,created_at:int,nonce_expires_at:int,grant_hash?:string} $row
     * @return string ok | dup_nonce | dup_op | dup_grant | error
     */
    public function insertOp(array $row): string;

    /** write: final state and stored answer of an operation. */
    public function finishOp(string $opId, string $state, int $httpStatus, string $responseJson): void;

    /**
     * write (round 4, connector 0.8.7): a command B countersigned and the site refused before it stored it (checks 10–13, or
     * a store that failed in check 15) is recorded under its op_id and nonce with state REFUSED_EARLY and that refusal as its
     * answer, so a later command with the op_id gets E_REPLAY in check 14 even once the cause is gone. Returns true when the
     * op_id is recorded as refused (now, or by an earlier answer); false when it is not — the write failed, $maxPerHour such
     * records were made in the hour before $row['created_at'], or the op_id or nonce belongs to a stored operation — and the
     * refusal must then not be final. Pruned with the other operations (31 days). Never throws.
     * @param array{nonce:string,op_id:string,op_kind:string,op_class:string,m_hash:string,body_hash:string,created_at:int,nonce_expires_at:int} $row
     */
    public function noteRefused(array $row, int $httpStatus, string $responseJson, int $maxPerHour): bool;

    /**
     * Operations of every class accepted (or done) since $since, job.tick left out, excluding $exceptOpId: the emergency
     * fuse of row 16 (D50, connector 0.8.6; until 0.8.5 the count was per class).
     */
    public function countRecent(int $since, string $exceptOpId): int;

    /**
     * write: a verified command was accepted at $now (row 15): D49 keeps the time of the panel's last command (and hands major
     * WordPress releases back after 30 days without one, CoreMajor). Never throws.
     */
    public function noteContact(int $now): void;

    /** write: operation counter + 1 in state file and database; returns the new value. */
    public function nextCounter(): int;
}
