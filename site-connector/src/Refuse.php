<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

/**
 * Thrown by an executor to end an accepted operation with a signed refusal
 * (rows 19–21: E_SCHEMA, E_DRIFT, E_HASH, E_ENV; slice 3 also E_POLICY, E_CLOCK, E_BUSY; SLICE-2B E_DISK: not enough free disk
 * for the local copy; slice 5 also E_MULTISITE, E_RATE). Any other throwable is E_ENV.
 * $public: the reason (ASCII) is shown next to the signed refusal as "reason" (not signed; SLICE-5 E_DISK "need=<bytes> free=<bytes>").
 */
final class Refuse extends \RuntimeException
{
    public const CODES = ['E_SCHEMA', 'E_DRIFT', 'E_HASH', 'E_ENV', 'E_POLICY', 'E_CLOCK', 'E_BUSY', 'E_DISK', 'E_CONFLICT', 'E_MULTISITE', 'E_RATE'];

    private string $refusalCode;
    private ?string $publicReason;

    public function __construct(string $code, string $why = '', bool $public = false)
    {
        parent::__construct($why !== '' ? $why : $code);
        $this->refusalCode = in_array($code, self::CODES, true) ? $code : 'E_ENV';
        $this->publicReason = $public && $why !== '' ? substr((string) preg_replace('/[^\x20-\x7e]/', '?', $why), 0, 200) : null;
    }

    /** Reason shown with the refusal (unsigned), or null. */
    public function publicReason(): ?string
    {
        return $this->publicReason;
    }

    public function code(): string
    {
        return $this->refusalCode;
    }
}
