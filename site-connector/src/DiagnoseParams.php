<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Bodies;
use Platform\X5f273c5d8f\Protocol\ProtocolException;

/**
 * Parameter schema of `diagnose` (check 19): slice 1 {"scopes": [...]} with a non-empty list of unique scopes from
 * {"inventory","environment"}; slice 4 {"scan":{…},"scopes":[subset of db_scan, integrity, malware_scan]} with a valid
 * scan-rules/1 document and its digest; slice 5 db_health / profile; slice 6 {"scopes":["seo"],"seo":{"urls":[≤ 30]}}
 * (Bodies::parseDiagnose). Anything else is E_SCHEMA.
 */
final class DiagnoseParams
{
    public const SCOPES = Bodies::DIAGNOSE_SCOPES;

    /** @return array<string,mixed>|null */
    public static function parse(string $body): ?array
    {
        try {
            return Bodies::parseDiagnose($body);
        } catch (ProtocolException $e) {
            return null;
        }
    }
}
