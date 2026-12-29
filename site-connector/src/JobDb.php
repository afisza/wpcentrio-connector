<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

/**
 * Database access of the backup/restore engine (SLICE-3 §3): the mysqli connection of $wpdb, used directly so
 * that row data is binary-safe (wpdb::query strips invalid text) and large results can be read unbuffered.
 * Job tables (InnoDB, created by dbDelta in JobStore::createTables):
 *   {prefix}{key}_jobs, _job_files, _job_chunks, _job_objects, _job_tables  (key = slug with underscores)
 * Every unit of work runs inside begin()/commit(): data rows + cursor in one transaction (P1 rule).
 */
final class JobDb
{
    private \mysqli $db;
    private string $prefix;

    public function __construct()
    {
        global $wpdb;
        $dbh = $wpdb->dbh;
        if (!($dbh instanceof \mysqli)) {
            throw new JobFail('E_ENV', 'the database connection is not mysqli');
        }
        $this->db = $dbh;
        $this->prefix = (string) $wpdb->prefix;
    }

    public static function available(): bool
    {
        global $wpdb;
        return isset($wpdb) && $wpdb->dbh instanceof \mysqli;
    }

    public function mysqli(): \mysqli
    {
        return $this->db;
    }

    /** WordPress table prefix of this site, e.g. "wp_". */
    public function wpPrefix(): string
    {
        return $this->prefix;
    }

    /** Job table name for a suffix: jobs, job_files, job_chunks, job_objects, job_tables. */
    public function t(string $suffix): string
    {
        return $this->prefix . Config::key($suffix);
    }

    public function esc(string $s): string
    {
        return $this->db->real_escape_string($s);
    }

    /** Quoted string literal (or NULL). @param string|int|null $v */
    public function q($v): string
    {
        if ($v === null) {
            return 'NULL';
        }
        if (is_int($v)) {
            return (string) $v;
        }
        return "'" . $this->db->real_escape_string($v) . "'";
    }

    /** Binary literal 0x… (empty string: ''). */
    public function bin(string $v): string
    {
        return $v === '' ? "''" : '0x' . bin2hex($v);
    }

    public static function ident(string $name): string
    {
        return '`' . str_replace('`', '``', $name) . '`';
    }

    /** @return true|\mysqli_result */
    public function exec(string $sql)
    {
        $r = $this->db->query($sql);
        if ($r === false) {
            throw $this->error();
        }
        return $r;
    }

    /** @return array<int,array<string,mixed>> */
    public function rows(string $sql): array
    {
        $r = $this->exec($sql);
        if ($r === true) {
            return [];
        }
        $out = [];
        while (($row = $r->fetch_assoc()) !== null) {
            $out[] = $row;
        }
        $r->free();
        return $out;
    }

    /** @return array<string,mixed>|null */
    public function row(string $sql): ?array
    {
        $rows = $this->rows($sql);
        return $rows[0] ?? null;
    }

    /** @return mixed first column of the first row, or null */
    public function value(string $sql)
    {
        $r = $this->exec($sql);
        if ($r === true) {
            return null;
        }
        $row = $r->fetch_row();
        $r->free();
        return $row === null ? null : $row[0];
    }

    /** Unbuffered SELECT; the caller must free() the result before the next query. */
    public function stream(string $sql): \mysqli_result
    {
        $r = $this->db->query($sql, MYSQLI_USE_RESULT);
        if (!($r instanceof \mysqli_result)) {
            throw $this->error();
        }
        return $r;
    }

    /** Lock wait timeout, deadlock and lost connections are retried in a later tick. */
    private function error(): JobFail
    {
        $no = (int) $this->db->errno;
        return new JobFail('E_ENV', 'database: ' . $no . ' ' . substr((string) $this->db->error, 0, 200), in_array($no, [1205, 1213, 2006, 2013], true));
    }

    public function affected(): int
    {
        return (int) $this->db->affected_rows;
    }

    public function insertId(): int
    {
        return (int) $this->db->insert_id;
    }

    public function begin(): void
    {
        $this->exec('START TRANSACTION');
    }

    public function commit(): void
    {
        $this->exec('COMMIT');
    }

    public function rollback(): void
    {
        @$this->db->query('ROLLBACK');
    }

    /** Run $fn in one transaction (rolled back on any throwable). @return mixed */
    public function tx(callable $fn)
    {
        $this->begin();
        try {
            $r = $fn();
            $this->commit();
            return $r;
        } catch (\Throwable $e) {
            $this->rollback();
            throw $e;
        }
    }

    /** Multi-row INSERT of rows (column => SQL literal) in batches of at most ~1 MiB. @param array<int,array<string,string>> $rows */
    public function insertMany(string $table, array $rows, bool $ignore = false): void
    {
        if ($rows === []) {
            return;
        }
        $cols = array_keys($rows[0]);
        $head = 'INSERT ' . ($ignore ? 'IGNORE ' : '') . 'INTO ' . $table . ' (' . implode(',', $cols) . ') VALUES ';
        $buf = [];
        $len = 0;
        foreach ($rows as $r) {
            $t = '(' . implode(',', $r) . ')';
            $buf[] = $t;
            $len += strlen($t) + 1;
            if ($len > 1000000) {
                $this->exec($head . implode(',', $buf));
                $buf = [];
                $len = 0;
            }
        }
        if ($buf !== []) {
            $this->exec($head . implode(',', $buf));
        }
    }

    /** Named lock (GET_LOCK, timeout 0). */
    public function lock(string $name): bool
    {
        return (string) $this->value('SELECT GET_LOCK(' . $this->q($name) . ', 0)') === '1';
    }

    public function unlock(string $name): void
    {
        @$this->db->query('SELECT RELEASE_LOCK(' . $this->q($name) . ')');
    }
}
