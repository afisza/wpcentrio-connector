<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

/**
 * Ends a running job as failed (job.tick result state "failed", error {code, message}). Thrown inside units of
 * work; the unit's transaction is rolled back first. $transient = retry in a later tick instead (network, 5xx).
 */
final class JobFail extends \RuntimeException
{
    public string $errorCode;
    public bool $transient;
    /** @var array<string,mixed> extra fields of the job's error object (e.g. cause and undo of a restore, SLICE-3B) */
    public array $details = [];

    public function __construct(string $code, string $message, bool $transient = false)
    {
        parent::__construct($message);
        $this->errorCode = $code;
        $this->transient = $transient;
    }

    public static function retry(string $message): self
    {
        return new self('E_ENV', $message, true);
    }
}
