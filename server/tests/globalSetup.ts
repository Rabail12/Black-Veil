import EmbeddedPostgres from 'embedded-postgres';
import { rmSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { TEST_PG_PORT, testEnv } from './testEnv.js';

let pg: EmbeddedPostgres | undefined;

export async function setup() {
  const dir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../.devdb-test');
  rmSync(dir, { recursive: true, force: true });
  pg = new EmbeddedPostgres({ databaseDir: dir, user: 'postgres', password: 'admin_pw_test', port: TEST_PG_PORT, persistent: false,
    initdbFlags: ['--encoding=UTF8', '--locale=C'] });
  await pg.initialise();
  await pg.start();
  await pg.createDatabase('blackveil_test');
  Object.assign(process.env, testEnv);
  const { migrate } = await import('../src/db/migrate.js');
  await migrate(() => {});
}

export async function teardown() {
  await pg?.stop();
}
