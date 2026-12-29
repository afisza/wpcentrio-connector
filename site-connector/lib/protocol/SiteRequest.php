<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * A request the site sends to the App (slice 3: `POST /connector/v1/uploads`, `POST /connector/v1/downloads`),
 * signed with the site key S like receipts:
 *
 *   SREQ = LP("NWP-SREQ/1") ‖ LP(site_id) ‖ LP(route) ‖ LP(op_id) ‖ LP(SHA-256(body) raw 32 B) ‖ U64(ts) ‖ LP(nonce 16 B)
 *   headers  {prefix}-Site-Request: b64u(SREQ)    {prefix}-Site-Sig: b64u(Ed25519(S, SREQ))
 *   body     canonical JSON (exact bytes hashed)
 *
 * route = "connector/v1/uploads" | "connector/v1/downloads"; op_id = the job's op_id (also in the body).
 * The App checks: S_pub of site_id, signature, body hash, |now - ts| ≤ 300 s, nonce unused (keep 10 min),
 * route equal to the called route, op_id equal to the body's op_id.
 */
final class SiteRequest
{
    public const TYPE = 'NWP-SREQ/1';
    public const ROUTE_UPLOADS = 'connector/v1/uploads';
    public const ROUTE_DOWNLOADS = 'connector/v1/downloads';
    public const ROUTES = [self::ROUTE_UPLOADS, self::ROUTE_DOWNLOADS];
    public const MAX_SKEW = 300;

    public string $siteId = '';
    public string $route = '';
    public string $opId = '';
    /** raw 32 bytes */
    public string $bodyHash = '';
    public int $ts = 0;
    /** raw 16 bytes */
    public string $nonce = '';

    public static function create(string $siteId, string $route, string $opId, string $body, int $ts): self
    {
        $r = new self();
        $r->siteId = $siteId;
        $r->route = $route;
        $r->opId = $opId;
        $r->bodyHash = Bytes::sha256($body);
        $r->ts = $ts;
        $r->nonce = random_bytes(16);
        $r->validate();
        return $r;
    }

    public function encode(): string
    {
        $this->validate();
        return Bytes::lp(self::TYPE) . Bytes::lp($this->siteId) . Bytes::lp($this->route) . Bytes::lp($this->opId)
            . Bytes::lp($this->bodyHash) . Bytes::u64($this->ts) . Bytes::lp($this->nonce);
    }

    public static function decode(string $bytes): self
    {
        $rd = new Reader($bytes);
        $rd->expect(self::TYPE);
        $r = new self();
        $r->siteId = $rd->lp(36);
        $r->route = $rd->lp(64);
        $r->opId = $rd->lp(36);
        $r->bodyHash = $rd->lpExact(32);
        $r->ts = $rd->u64();
        $r->nonce = $rd->lpExact(16);
        $rd->end();
        $r->validate();
        return $r;
    }

    public function sign(string $sSk): string
    {
        return Crypto::sign($this->encode(), $sSk);
    }

    public function verify(string $sig, string $sPub): bool
    {
        return Crypto::verify($sig, $this->encode(), $sPub);
    }

    /**
     * Everything the App must check except nonce reuse; returns null when fine, else a reason.
     */
    public function check(string $sig, string $sPub, string $route, string $body, int $now): ?string
    {
        if (!$this->verify($sig, $sPub)) {
            return 'signature';
        }
        if ($this->route !== $route) {
            return 'route';
        }
        if (!hash_equals($this->bodyHash, Bytes::sha256($body))) {
            return 'body_hash';
        }
        if (abs($now - $this->ts) > self::MAX_SKEW) {
            return 'clock';
        }
        return null;
    }

    private function validate(): void
    {
        if (!Uuid::isCanonical($this->siteId) || !Uuid::isCanonical($this->opId)) {
            throw new ProtocolException('site request: ids');
        }
        if (!in_array($this->route, self::ROUTES, true)) {
            throw new ProtocolException('site request: route');
        }
        if (strlen($this->bodyHash) !== 32 || strlen($this->nonce) !== 16 || $this->ts < 0) {
            throw new ProtocolException('site request: field lengths');
        }
    }
}
