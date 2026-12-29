<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Cert;

/** Snapshot of the paired state (database + key file). */
final class Trust
{
    public string $siteId = '';
    public string $orgId = '';
    public string $host = '';
    /** raw SHA-256(LP(site_id) || LP(home) || LP(siteurl)) */
    public string $homeHash = '';
    public Cert $certA;
    public Cert $certB;
    /** Ed25519 secret key of S (64 B) */
    public string $sSk = '';
    public string $sPub = '';
    public string $installationId = '';
    public int $counter = 0;
    /** null | host_changed | rewound | clone_suspected | owner */
    public ?string $safeMode = null;
    public bool $paused = false;
    public int $adminUserId = 0;
}
