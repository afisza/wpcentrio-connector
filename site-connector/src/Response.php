<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

/** HTTP answer of the command route, independent of WordPress. */
final class Response
{
    public int $status;
    /** @var array<string,mixed>|\stdClass|null null = WordPress "rest_no_route" 404 */
    public $body;
    /** E_… code or bad_request, for logs and tests */
    public string $code;
    public bool $signed;

    /** @param array<string,mixed>|\stdClass|null $body */
    public function __construct(int $status, $body, string $code = '', bool $signed = false)
    {
        $this->status = $status;
        $this->body = $body;
        $this->code = $code;
        $this->signed = $signed;
    }

    public static function notFound(): self
    {
        return new self(404, null, 'not_found');
    }

    public static function badRequest(): self
    {
        return new self(400, ['error' => 'bad_request'], 'bad_request');
    }

    /** Refusal before the no-write line: unsigned. */
    public static function unsigned(string $code): self
    {
        return new self(400, ['error' => $code], $code);
    }
}
