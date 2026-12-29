<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * SQL text of a backup set (SLICE-3 §2, §5 verifier): the connector writes exactly this format and the verifier
 * (and the connector before a restore) accepts nothing else.
 *
 * Schema chunk:  the table's `SHOW CREATE TABLE` text without " AUTO_INCREMENT=<n>", starting with
 *                "CREATE TABLE `<table>` (" — one statement, no ";" outside quotes, no trailing newline.
 * Range chunk:   one or more statements, each
 *                "INSERT INTO `<table>` (`c1`,`c2`,…) VALUES\n(v,…),\n(v,…);\n"
 *                v = NULL | 0x<hex, even length ≥ 2, lower case> (non-empty binary) | '<text>' with the escapes
 *                (an empty binary value is '' — MySQL has no empty 0x literal)
 *                \0 \' \\ \n \r \Z only (so a raw newline never occurs inside a value). Statements ≤ ~1 MiB.
 * Identifiers are quoted with backticks, a backtick inside a name is doubled.
 */
final class SqlDump
{
    public const MAX_STATEMENT = 1048576;
    private const ESC_IN = ["\\", "\0", "'", "\n", "\r", "\x1a"];
    private const ESC_OUT = ["\\\\", "\\0", "\\'", "\\n", "\\r", "\\Z"];

    /**
     * Is a column computed by the server (its value is never dumped or inserted)? `information_schema.COLUMNS.EXTRA`
     * names it "VIRTUAL GENERATED" / "STORED GENERATED" (MySQL 5.7+, MariaDB 10.2+; MariaDB also "PERSISTENT GENERATED").
     * MySQL 8 also writes "DEFAULT_GENERATED" for a column whose DEFAULT is an expression (e.g. `DEFAULT CURRENT_TIMESTAMP`):
     * that column holds real data and must be kept, or a restore would replace its values with the restore time.
     */
    public static function isGeneratedColumn(string $extra): bool
    {
        return preg_match('/(?:^|[^A-Za-z_])(?:VIRTUAL|STORED|PERSISTENT) GENERATED(?:$|[^A-Za-z_])/i', $extra) === 1;
    }

    public static function ident(string $name): string
    {
        return '`' . str_replace('`', '``', $name) . '`';
    }

    /**
     * One statement of the range-chunk format (already accepted by checkRows) without the columns in $drop: the same
     * statement for a table whose generated columns must not be inserted (MySQL 3105). Throws ProtocolException when
     * the statement does not parse or no column would remain.
     * @param string[] $cols column names of the statement in order @param string[] $drop
     */
    public static function withoutColumns(string $stmt, string $table, array $cols, array $drop): string
    {
        $keep = [];
        foreach ($cols as $i => $c) {
            if (!in_array($c, $drop, true)) {
                $keep[$i] = $c;
            }
        }
        if (count($keep) === count($cols)) {
            return $stmt;
        }
        if ($keep === []) {
            throw new ProtocolException('sql: no column left');
        }
        $head = self::insertHead($table, $cols);
        $hl = strlen($head);
        $len = strlen($stmt);
        if (substr_compare($stmt, $head, 0, $hl) !== 0) {
            throw new ProtocolException('sql: statement must be INSERT INTO the set table with its columns');
        }
        $pos = $hl;
        $tuples = [];
        $ncols = count($cols);
        while (true) {
            if (($stmt[$pos] ?? '') !== '(') {
                throw new ProtocolException('sql: tuple expected');
            }
            $pos++;
            $vals = [];
            for ($i = 0; $i < $ncols; $i++) {
                if ($i > 0) {
                    if (($stmt[$pos] ?? '') !== ',') {
                        throw new ProtocolException('sql: column count');
                    }
                    $pos++;
                }
                $end = self::skipValue($stmt, $pos, $len);
                if (isset($keep[$i])) {
                    $vals[] = substr($stmt, $pos, $end - $pos);
                }
                $pos = $end;
            }
            if (($stmt[$pos] ?? '') !== ')') {
                throw new ProtocolException('sql: column count');
            }
            $pos++;
            $tuples[] = '(' . implode(',', $vals) . ')';
            $two = substr($stmt, $pos, 2);
            if ($two === ",\n") {
                $pos += 2;
                continue;
            }
            if ($two === ";\n" && $pos + 2 === $len) {
                break;
            }
            throw new ProtocolException('sql: tuple separator');
        }
        return self::insertHead($table, array_values($keep)) . implode(",\n", $tuples) . ";\n";
    }

    /** "INSERT INTO `t` (`a`,`b`) VALUES\n" @param string[] $cols */
    public static function insertHead(string $table, array $cols): string
    {
        return 'INSERT INTO ' . self::ident($table) . ' (' . implode(',', array_map([self::class, 'ident'], $cols)) . ") VALUES\n";
    }

    /** @param string|null $v */
    public static function value($v, bool $binary): string
    {
        if ($v === null) {
            return 'NULL';
        }
        $v = (string) $v;
        if ($binary) {
            return $v === '' ? "''" : '0x' . bin2hex($v);
        }
        return "'" . str_replace(self::ESC_IN, self::ESC_OUT, $v) . "'";
    }

    /**
     * Rows → SQL text (one or more statements). @param array<int,array<int,string|null>> $rows
     * @param string[] $cols @param bool[] $binary per column
     */
    public static function rows(string $table, array $cols, array $binary, array $rows): string
    {
        $head = self::insertHead($table, $cols);
        $out = '';
        $stmt = '';
        $n = count($cols);
        foreach ($rows as $row) {
            $v = [];
            for ($i = 0; $i < $n; $i++) {
                $v[] = self::value($row[$i] ?? null, $binary[$i]);
            }
            $tuple = '(' . implode(',', $v) . ')';
            if ($stmt !== '' && strlen($stmt) + strlen($tuple) > self::MAX_STATEMENT) {
                $out .= $head . $stmt . ";\n";
                $stmt = '';
            }
            $stmt .= ($stmt === '' ? '' : ",\n") . $tuple;
        }
        if ($stmt !== '') {
            $out .= $head . $stmt . ";\n";
        }
        return $out;
    }

    /** Normalise SHOW CREATE TABLE output for the schema chunk. */
    public static function schema(string $showCreate): string
    {
        return rtrim((string) preg_replace('/ AUTO_INCREMENT=[0-9]+/', '', $showCreate, 1));
    }

    /**
     * Strict check of a range chunk. Returns the number of rows; throws ProtocolException on anything else.
     * @param string[] $cols column names in order
     */
    public static function checkRows(string $sql, string $table, array $cols): int
    {
        $head = self::insertHead($table, $cols);
        $hl = strlen($head);
        $len = strlen($sql);
        $ncols = count($cols);
        if ($len === 0 || $ncols === 0) {
            throw new ProtocolException('sql: empty');
        }
        $pos = 0;
        $rows = 0;
        while ($pos < $len) {
            if (substr_compare($sql, $head, $pos, $hl) !== 0) {
                throw new ProtocolException('sql: statement must be INSERT INTO the set table with its columns');
            }
            $start = $pos;
            $pos += $hl;
            while (true) {
                if (($sql[$pos] ?? '') !== '(') {
                    throw new ProtocolException('sql: tuple expected');
                }
                $pos++;
                for ($i = 0; $i < $ncols; $i++) {
                    if ($i > 0) {
                        if (($sql[$pos] ?? '') !== ',') {
                            throw new ProtocolException('sql: column count');
                        }
                        $pos++;
                    }
                    $pos = self::skipValue($sql, $pos, $len);
                }
                if (($sql[$pos] ?? '') !== ')') {
                    throw new ProtocolException('sql: column count');
                }
                $pos++;
                $rows++;
                $two = substr($sql, $pos, 2);
                if ($two === ",\n") {
                    $pos += 2;
                    continue;
                }
                if ($two === ";\n") {
                    $pos += 2;
                    break;
                }
                throw new ProtocolException('sql: tuple separator');
            }
            if ($pos - $start > self::MAX_STATEMENT + strlen($head) + 4096) {
                throw new ProtocolException('sql: statement too long');
            }
        }
        return $rows;
    }

    /** Statements of a checked range chunk (split at ";\n", which never occurs inside a value). @return string[] */
    public static function statements(string $sql): array
    {
        $out = [];
        foreach (explode(";\n", $sql) as $s) {
            if ($s !== '') {
                $out[] = $s;
            }
        }
        return $out;
    }

    /** Strict check of a schema chunk: one CREATE TABLE of exactly this table. */
    public static function checkCreate(string $sql, string $table): void
    {
        $head = 'CREATE TABLE ' . self::ident($table) . ' (';
        if (strncmp($sql, $head, strlen($head)) !== 0 || strlen($sql) > 262144) {
            throw new ProtocolException('sql: schema must be CREATE TABLE of the set table');
        }
        $len = strlen($sql);
        for ($i = strlen($head); $i < $len; $i++) {
            $c = $sql[$i];
            if ($c === ';') {
                throw new ProtocolException('sql: schema must be one statement');
            }
            if ($c === "'" || $c === '"' || $c === '`') {
                $i = self::skipQuoted($sql, $i, $len, $c);
            }
        }
        if (rtrim($sql) !== $sql) {
            throw new ProtocolException('sql: trailing whitespace in schema');
        }
    }

    /** Rewrite the table name of a checked statement (restore into a temporary table). */
    public static function retarget(string $statement, string $from, string $to): string
    {
        foreach (['INSERT INTO ', 'CREATE TABLE '] as $kw) {
            $h = $kw . self::ident($from);
            if (strncmp($statement, $h, strlen($h)) === 0) {
                return $kw . self::ident($to) . substr($statement, strlen($h));
            }
        }
        throw new ProtocolException('sql: unexpected statement');
    }

    /**
     * Constraints of a checked schema chunk for a restore into a temporary table (SLICE-3B §4): MySQL constraint names
     * (FOREIGN KEY and CHECK) are unique per schema, so the temporary table gets the names from $rename(i, name) for the
     * i-th `CONSTRAINT` clause, and every `REFERENCES` to a table of $tables (set table => its temporary name) is
     * retargeted, so the foreign keys of the restored tables point at each other after the switch. String literals
     * (comments, defaults) are never touched; a db-qualified reference (`db`.`t`) is left as it is.
     * @param callable(int,string):string $rename
     * @param array<string,string> $tables
     * @return array{0:string,1:string[]} [rewritten statement, original constraint names in order]
     */
    public static function rewriteConstraints(string $create, callable $rename, array $tables): array
    {
        $len = strlen($create);
        $out = '';
        $names = [];
        $plain = 0; // start of the text not yet copied
        for ($i = 0; $i < $len; $i++) {
            $c = $create[$i];
            if ($c === "'" || $c === '"') {
                $i = self::skipQuoted($create, $i, $len, $c);
                continue;
            }
            if ($c !== '`') {
                continue;
            }
            $end = self::skipQuoted($create, $i, $len, '`');
            $name = str_replace('``', '`', substr($create, $i + 1, $end - $i - 1));
            $before = substr($create, max(0, $i - 16), min(16, $i));
            $repl = null;
            if (preg_match('/(?:\A|[\s,(])CONSTRAINT\s+\z/i', $before) === 1) {
                $repl = (string) $rename(count($names), $name);
                $names[] = $name;
            } elseif (preg_match('/(?:\A|\s)REFERENCES\s+\z/i', $before) === 1 && ($create[$end + 1] ?? '') !== '.' && isset($tables[$name])) {
                $repl = $tables[$name];
            }
            if ($repl !== null) {
                $out .= substr($create, $plain, $i - $plain) . self::ident($repl);
                $plain = $end + 1;
            }
            $i = $end;
        }
        return [$out . substr($create, $plain), $names];
    }

    /**
     * Definition of one constraint in a `SHOW CREATE TABLE` text: [type FOREIGN KEY|CHECK, the clause after the name
     * without the trailing comma], or null when the table has no constraint of that name.
     * @return array{0:string,1:string}|null
     */
    public static function constraintClause(string $showCreate, string $name): ?array
    {
        $re = '/^\s*CONSTRAINT ' . preg_quote(self::ident($name), '/') . ' ((FOREIGN KEY|CHECK) .*?),?$/m';
        if (preg_match($re, $showCreate, $m) !== 1) {
            return null;
        }
        return [$m[2], $m[1]];
    }

    private static function skipValue(string $s, int $pos, int $len): int
    {
        $c = $s[$pos] ?? '';
        if ($c === 'N') {
            if (substr($s, $pos, 4) !== 'NULL') {
                throw new ProtocolException('sql: bad value');
            }
            return $pos + 4;
        }
        if ($c === '0') {
            if (($s[$pos + 1] ?? '') !== 'x') {
                throw new ProtocolException('sql: bad value');
            }
            $n = strspn($s, '0123456789abcdef', $pos + 2);
            if ($n === 0 || $n % 2 !== 0) {
                throw new ProtocolException('sql: odd or empty hex');
            }
            return $pos + 2 + $n;
        }
        if ($c !== "'") {
            throw new ProtocolException('sql: bad value');
        }
        $pos++;
        while (true) {
            $pos += strcspn($s, "'\\\n", $pos);
            if ($pos >= $len) {
                throw new ProtocolException('sql: unterminated string');
            }
            $c = $s[$pos];
            if ($c === "'") {
                return $pos + 1;
            }
            if ($c === "\n") {
                throw new ProtocolException('sql: raw newline in value');
            }
            $e = $s[$pos + 1] ?? '';
            if (strpos("0'\\nrZ", $e) === false || $e === '') {
                throw new ProtocolException('sql: bad escape');
            }
            $pos += 2;
        }
    }

    private static function skipQuoted(string $s, int $i, int $len, string $q): int
    {
        for ($j = $i + 1; $j < $len; $j++) {
            $c = $s[$j];
            if ($c === '\\' && $q !== '`') {
                $j++;
                continue;
            }
            if ($c === $q) {
                if (($s[$j + 1] ?? '') === $q) {
                    $j++;
                    continue;
                }
                return $j;
            }
        }
        throw new ProtocolException('sql: unterminated quote in schema');
    }
}
