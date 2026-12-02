import { Database } from "bun:sqlite";

let customSqliteInstance: InstanceType<typeof Database> | null = null;

/**
 * Registers an externally created in-memory or custom `bun:sqlite` Database instance
 * to be consumed by the next `BunSqliteDriver` instantiation (primarily for tests).
 */
export function setCustomSqliteInstance(
  sqlite: InstanceType<typeof Database> | null,
): void {
  customSqliteInstance = sqlite;
}

/**
 * Adapter that provides a better-sqlite3-compatible interface for TypeORM
 * using Bun's native `bun:sqlite`.
 */
export class BunSqliteDriver {
  db: InstanceType<typeof Database>;

  constructor(filename: string) {
    if (customSqliteInstance) {
      this.db = customSqliteInstance;
      customSqliteInstance = null;
    } else {
      this.db = new Database(filename);
    }
    // Configure SQLite busy timeout so concurrent backend instances wait for write locks instead of failing immediately
    this.db.run("PRAGMA busy_timeout = 5000;");
  }

  close(): void {
    try {
      this.db.close();
    } catch {
      // Ignore if already closed
    }
  }

  pragma(sql: string): any {
    const statement = sql.trim().toUpperCase().startsWith("PRAGMA ")
      ? sql
      : `PRAGMA ${sql}`;
    try {
      return this.db.query(statement).all();
    } catch {
      return this.db.run(statement);
    }
  }

  prepare(sql: string) {
    // Acquire SQLite write locks upfront with BEGIN IMMEDIATE so concurrent
    // connections cannot read stale DEFERRED snapshots before mutating rows.
    const effectiveSql =
      sql === "BEGIN TRANSACTION" ? "BEGIN IMMEDIATE" : sql;
    const stmt = this.db.prepare(effectiveSql);
    const isReader = stmt.columnNames.length > 0;
    return {
      reader: isReader,
      all(...params: any[]) {
        return stmt.all(...params);
      },
      run(...params: any[]) {
        return stmt.run(...params);
      },
    };
  }
}
