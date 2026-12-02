import "reflect-metadata";
import { AsyncLocalStorage } from "node:async_hooks";
import fs from "node:fs";
import path from "node:path";
import type { Database } from "bun:sqlite";
import {
  DataSource,
  type EntityTarget,
  type ObjectLiteral,
  type Repository,
} from "typeorm";
import { config } from "../config/env";
import {
  BunSqliteDriver,
  setCustomSqliteInstance,
} from "./bunSqliteDriver";
import * as schema from "./schema";
import {
  OAuthAuthorizationCode,
  OAuthClient,
  OAuthToken,
  RateLimitEntry,
  User,
  UserData,
} from "./schema";

export type AppDatabase = DataSource;

let dataSource: DataSource | null = null;

/**
 * Initializes the TypeORM DataSource with auto-syncing enabled.
 * If options.sqlite is provided (e.g. for testing), it wraps that instance.
 */
export async function initDb(options?: {
  sqlite?: InstanceType<typeof Database>;
  dbPath?: string;
  entities?: any[];
}): Promise<DataSource> {
  if (dataSource?.isInitialized) {
    await dataSource.destroy();
    dataSource = null;
  }

  let dbPath = options?.dbPath || config.dbPath;

  if (options?.sqlite) {
    setCustomSqliteInstance(options.sqlite);
    dbPath = ":memory:";
  } else if (dbPath !== ":memory:") {
    const dir = path.dirname(dbPath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
  }

  dataSource = new DataSource({
    type: "better-sqlite3",
    database: dbPath,
    driver: BunSqliteDriver as any,
    entities: [
      User,
      UserData,
      OAuthClient,
      OAuthAuthorizationCode,
      OAuthToken,
      RateLimitEntry,
      ...(options?.entities || []),
    ],
    synchronize: true, // Auto-sync database tables and columns
    logging: false,
    enableWAL: dbPath !== ":memory:",
  });

  await dataSource.initialize();
  wrapDataSourceTransactions(dataSource);

  return dataSource;
}

const transactionContext = new AsyncLocalStorage<DataSource>();

/**
 * Serializes top-level DataSource transactions in-process so concurrent async
 * requests do not collide on TypeORM's single SQLite QueryRunner, while letting
 * nested transaction() calls in the same async chain use SQLite savepoints.
 */
function wrapDataSourceTransactions(ds: DataSource): void {
  let queue: Promise<void> = Promise.resolve();
  const originalManagerTransaction = ds.manager.transaction.bind(ds.manager);

  const serializedTransaction = async function <T>(
    isolationOrRunInTransaction: any,
    runInTransactionParam?: any,
  ): Promise<T> {
    if (transactionContext.getStore() === ds) {
      return originalManagerTransaction(
        isolationOrRunInTransaction,
        runInTransactionParam,
      );
    }

    const previous = queue;
    let release!: () => void;
    queue = new Promise<void>((resolve) => {
      release = resolve;
    });

    await previous;
    try {
      return await transactionContext.run(ds, () =>
        originalManagerTransaction(
          isolationOrRunInTransaction,
          runInTransactionParam,
        ),
      );
    } finally {
      release();
    }
  };

  ds.manager.transaction = serializedTransaction as typeof ds.manager.transaction;
  ds.transaction = serializedTransaction as typeof ds.transaction;
}

/**
 * Returns whether the active DataSource has been initialized.
 */
export function isDbInitialized(): boolean {
  return Boolean(dataSource?.isInitialized);
}

/**
 * Returns the active DataSource instance, throwing if not initialized.
 */
export function getDataSource(): DataSource {
  if (!dataSource || !dataSource.isInitialized) {
    throw new Error(
      "Database has not been initialized. Call initDb() before accessing the database.",
    );
  }

  return dataSource;
}

/**
 * Returns the TypeORM Repository for a registered entity class.
 */
export function getRepository<Entity extends ObjectLiteral>(
  target: EntityTarget<Entity>,
): Repository<Entity> {
  return getDataSource().getRepository(target);
}

/**
 * Closes and destroys the active DataSource connection.
 */
export async function closeDb(): Promise<void> {
  if (dataSource?.isInitialized) {
    await dataSource.destroy();
  }

  dataSource = null;
  setCustomSqliteInstance(null);
}

export {
  BunSqliteDriver,
  schema,
  User,
  UserData,
  OAuthClient,
  OAuthAuthorizationCode,
  OAuthToken,
  RateLimitEntry,
};
