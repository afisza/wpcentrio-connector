<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * M = LP("NWP-CMD/1") || LP(site_id) || LP(org_id) || LP(host) || LP("connector/v1/command")
 *     || LP(op_kind) || LP(class) || LP(registry_digest hex) || LP(op_id) || LP(actor)
 *     || U64(iat) || U64(exp) || LP(nonce 16B) || LP(SHA-256(body) raw 32B)
 *     || U32(generation_a) || U32(generation_b) || LP(approval_digest 32B; zero for R0/R1)
 * sigA = Ed25519(A, M) ; sigB = Ed25519(B, M || LP(sigA))   (R0: no sigB, generation_b = 0)
 */
final class Command
{
    use DualSigned;

    public const TYPE = 'NWP-CMD/1';
    public const ROUTE = 'connector/v1/command';
    /** Header limit for base64url(M) (SECURITY_ARCHITECTURE §4.1 transport). */
    public const MAX_ENVELOPE_B64 = 2048;

    public string $siteId = '';
    public string $orgId = '';
    public string $host = '';
    public string $route = self::ROUTE;
    public string $opKind = '';
    public string $class = '';
    public string $registryDigest = '';
    public string $opId = '';
    public string $actor = '';
    public int $iat = 0;
    public int $exp = 0;
    public string $nonce = '';
    public string $bodyHash = '';
    public int $generationA = 0;
    public int $generationB = 0;
    public string $approvalDigest = '';

    /**
     * Build from an array keyed by property name (route optional).
     * @param array<string,mixed> $f
     */
    public static function fromArray(array $f): self
    {
        $c = new self();
        foreach (['siteId', 'orgId', 'host', 'opKind', 'class', 'registryDigest', 'opId', 'actor',
                     'nonce', 'bodyHash', 'approvalDigest'] as $k) {
            if (!isset($f[$k]) || !is_string($f[$k])) {
                throw new ProtocolException('command: missing ' . $k);
            }
            $c->$k = $f[$k];
        }
        foreach (['iat', 'exp', 'generationA', 'generationB'] as $k) {
            if (!isset($f[$k]) || !is_int($f[$k])) {
                throw new ProtocolException('command: missing ' . $k);
            }
            $c->$k = $f[$k];
        }
        if (isset($f['route'])) {
            $c->route = (string) $f['route'];
        }
        $c->validate();
        return $c;
    }

    public static function bodyHash(string $body): string
    {
        return Bytes::sha256($body);
    }

    public static function zeroDigest(): string
    {
        return str_repeat("\0", 32);
    }

    public function encode(): string
    {
        $this->validate();
        return $this->encodeUnchecked();
    }

    /**
     * Encoding without field validation. Only for building negative test
     * vectors (e.g. a host with upper-case letters); never for production use.
     * @internal
     */
    public function encodeUnchecked(): string
    {
        return Bytes::lp(self::TYPE) . Bytes::lp($this->siteId) . Bytes::lp($this->orgId)
            . Bytes::lp($this->host) . Bytes::lp($this->route) . Bytes::lp($this->opKind)
            . Bytes::lp($this->class) . Bytes::lp($this->registryDigest) . Bytes::lp($this->opId)
            . Bytes::lp($this->actor) . Bytes::u64($this->iat) . Bytes::u64($this->exp)
            . Bytes::lp($this->nonce) . Bytes::lp($this->bodyHash) . Bytes::u32($this->generationA)
            . Bytes::u32($this->generationB) . Bytes::lp($this->approvalDigest);
    }

    public static function decode(string $bytes): self
    {
        $r = new Reader($bytes);
        $r->expect(self::TYPE);
        $c = new self();
        $c->siteId = $r->lp(36);
        $c->orgId = $r->lp(36);
        $c->host = $r->lp(261);
        $c->route = $r->lp(strlen(self::ROUTE));
        $c->opKind = $r->lp(64);
        $c->class = $r->lp(2);
        $c->registryDigest = $r->lp(64);
        $c->opId = $r->lp(36);
        $c->actor = $r->lp(80);
        $c->iat = $r->u64();
        $c->exp = $r->u64();
        $c->nonce = $r->lpExact(16);
        $c->bodyHash = $r->lpExact(32);
        $c->generationA = $r->u32();
        $c->generationB = $r->u32();
        $c->approvalDigest = $r->lpExact(32);
        $r->end();
        $c->validate();
        return $c;
    }

    /** Raw SHA-256(M) as carried in receipts and refusals. */
    public function mHash(): string
    {
        return $this->hash();
    }

    public function hasZeroApproval(): bool
    {
        return hash_equals(self::zeroDigest(), $this->approvalDigest);
    }

    private function validate(): void
    {
        Text::uuid($this->siteId, 'site_id');
        Text::uuid($this->orgId, 'org_id');
        Text::host($this->host);
        if ($this->route !== self::ROUTE) {
            throw new ProtocolException('route must be ' . self::ROUTE);
        }
        if (!Registry::isOpKind($this->opKind)) {
            throw new ProtocolException('op_kind: bad syntax');
        }
        if (!in_array($this->class, Registry::CLASSES, true)) {
            throw new ProtocolException('class: unknown');
        }
        if (preg_match('/\A[0-9a-f]{64}\z/', $this->registryDigest) !== 1) {
            throw new ProtocolException('registry_digest: 64 lower-case hex');
        }
        Text::uuid($this->opId, 'op_id');
        if (preg_match('/\A[a-z_]{1,32}:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z/', $this->actor) !== 1) {
            throw new ProtocolException('actor: type:uuid');
        }
        Text::uint($this->iat, PHP_INT_MAX, 'iat');
        Text::uint($this->exp, PHP_INT_MAX, 'exp');
        Text::len($this->nonce, 16, 'nonce');
        Text::len($this->bodyHash, 32, 'body hash');
        Text::uint($this->generationA, Bytes::U32_MAX, 'generation_a');
        Text::uint($this->generationB, Bytes::U32_MAX, 'generation_b');
        Text::len($this->approvalDigest, 32, 'approval_digest');
    }
}
