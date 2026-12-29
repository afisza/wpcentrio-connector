<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * Rollback grant (SECURITY_ARCHITECTURE §9.5, SLICE-2 §2):
 * GRANT = LP("NWP-GRANT/1") || LP(site_id) || LP(org_id) || LP(update_op_id) || LP(component)
 *         || LP(snapshot_sha256 raw 32B) || U32(generation_b) || U64(not_after)
 * sigGrant = Ed25519(B, GRANT)
 *
 * component = "plugin:<plugin file>" | "theme:<stylesheet>" | "core:wordpress" (SLICE-2B), e.g. "plugin:woocommerce/woocommerce.php".
 * not_after = iat of the update's M + 2 h (Grant::TTL).
 */
final class Grant
{
    public const TYPE = 'NWP-GRANT/1';
    /** Lifetime of a grant after the update's iat (§9.4: at most 2 hours after apply). */
    public const TTL = 7200;
    public const COMPONENT_MAX = 255;
    /** WordPress itself (core.update, SLICE-2B). */
    public const CORE = 'core:wordpress';

    private const SEG = '[A-Za-z0-9][A-Za-z0-9._-]{0,99}';

    public string $siteId = '';
    public string $orgId = '';
    public string $updateOpId = '';
    public string $component = '';
    /** raw 32 bytes */
    public string $snapshotSha256 = '';
    public int $generationB = 0;
    public int $notAfter = 0;

    /** @param array<string,mixed> $f keyed by property name */
    public static function fromArray(array $f): self
    {
        $g = new self();
        foreach (['siteId', 'orgId', 'updateOpId', 'component', 'snapshotSha256'] as $k) {
            if (!isset($f[$k]) || !is_string($f[$k])) {
                throw new ProtocolException('grant: missing ' . $k);
            }
            $g->$k = $f[$k];
        }
        foreach (['generationB', 'notAfter'] as $k) {
            if (!isset($f[$k]) || !is_int($f[$k])) {
                throw new ProtocolException('grant: missing ' . $k);
            }
            $g->$k = $f[$k];
        }
        $g->validate();
        return $g;
    }

    public function encode(): string
    {
        $this->validate();
        return Bytes::lp(self::TYPE) . Bytes::lp($this->siteId) . Bytes::lp($this->orgId)
            . Bytes::lp($this->updateOpId) . Bytes::lp($this->component) . Bytes::lp($this->snapshotSha256)
            . Bytes::u32($this->generationB) . Bytes::u64($this->notAfter);
    }

    public static function decode(string $bytes): self
    {
        $r = new Reader($bytes);
        $r->expect(self::TYPE);
        $g = new self();
        $g->siteId = $r->lp(36);
        $g->orgId = $r->lp(36);
        $g->updateOpId = $r->lp(36);
        $g->component = $r->lp(self::COMPONENT_MAX);
        $g->snapshotSha256 = $r->lpExact(32);
        $g->generationB = $r->u32();
        $g->notAfter = $r->u64();
        $r->end();
        $g->validate();
        return $g;
    }

    /** sigGrant = Ed25519(B, GRANT). */
    public function sign(string $skB): string
    {
        return Crypto::sign($this->encode(), $skB);
    }

    public function verify(string $sig, string $pubB): bool
    {
        return Crypto::verify($sig, $this->encode(), $pubB);
    }

    /** Raw SHA-256 of the encoded grant (the single-use key on the site). */
    public function hash(): string
    {
        return Bytes::sha256($this->encode());
    }

    public function isValidAt(int $now): bool
    {
        return $now <= $this->notAfter;
    }

    /** Lower-case hex of the snapshot hash (as carried in command bodies). */
    public function snapshotHex(): string
    {
        return bin2hex($this->snapshotSha256);
    }

    /** "plugin:<dir>/<file>.php" (or a single-file "plugin:<file>.php"), "theme:<stylesheet>" or "core:wordpress". */
    public static function isComponent(string $s): bool
    {
        if (strlen($s) > self::COMPONENT_MAX) {
            return false;
        }
        return $s === self::CORE || preg_match('#\Aplugin:(?:' . self::SEG . '/)?' . self::SEG . '\.php\z#', $s) === 1
            || preg_match('#\Atheme:' . self::SEG . '\z#', $s) === 1;
    }

    /**
     * @return array{0:string,1:string} [type "plugin"|"theme"|"core", plugin file, stylesheet or "wordpress"]
     */
    public static function componentParts(string $s): array
    {
        if (!self::isComponent($s)) {
            throw new ProtocolException('component: bad syntax');
        }
        $i = strpos($s, ':');
        return [substr($s, 0, (int) $i), substr($s, (int) $i + 1)];
    }

    private function validate(): void
    {
        Text::uuid($this->siteId, 'site_id');
        Text::uuid($this->orgId, 'org_id');
        Text::uuid($this->updateOpId, 'update_op_id');
        if (!self::isComponent($this->component)) {
            throw new ProtocolException('component: bad syntax');
        }
        Text::len($this->snapshotSha256, 32, 'snapshot_sha256');
        if ($this->generationB < 1 || $this->generationB > Bytes::U32_MAX) {
            throw new ProtocolException('grant: generation_b must be >= 1');
        }
        Text::uint($this->notAfter, PHP_INT_MAX, 'not_after');
        if ($this->notAfter === 0) {
            throw new ProtocolException('grant: not_after must be set');
        }
    }
}
