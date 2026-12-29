<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

/** One op_kind the connector can execute. */
interface Executor
{
    /**
     * Check 19: strict parameter schema of the body.
     * @return array<string,mixed>|null parameters, or null when the body does not match
     */
    public function parse(string $body): ?array;

    /** Check 21: environment allows the operation. */
    public function environmentOk(): bool;

    /**
     * Run the operation (rows 20–22 inside). Throw Refuse for a signed refusal with a code.
     * @param array<string,mixed> $params
     * @return array<string,mixed>|\stdClass result, encoded as canonical JSON in the receipt
     */
    public function run(array $params, CommandContext $ctx);
}
