<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Command;
use Platform\X5f273c5d8f\Protocol\Grant;

/** What an executor may know about the command it runs (all values already verified by Pipeline). */
final class CommandContext
{
    public Command $cmd;
    /** raw M bytes */
    public string $m;
    public Trust $trust;
    public int $now;
    /** Grant of an update.rollback (check-9 exception), verified against certified B */
    public ?Grant $grant = null;
    public ?string $grantBytes = null;
    public ?string $grantSig = null;
    /** Receipt status: "done", or "accepted" for a long task that continues in job.tick (backup.run, restore.full). */
    public string $receiptStatus = 'done';
    /**
     * Slice 10: set by an executor that left a transaction open for its own rows; called with true after the step's
     * answer was stored (commit), with false when the step ends in a refusal (rollback).
     */
    public ?\Closure $finish = null;

    public function __construct(Command $cmd, string $m, Trust $trust, int $now)
    {
        $this->cmd = $cmd;
        $this->m = $m;
        $this->trust = $trust;
        $this->now = $now;
    }
}
