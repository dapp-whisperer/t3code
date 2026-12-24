import * as Effect from "effect/Effect";
import * as SqlClient from "effect/sql/SqlClient";

// The workflow harnesses run only workflow migrations, without the orchestration event store.
export const workflowProjectTables = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient;
  yield* sql`CREATE TABLE projection_projects (
    project_id TEXT PRIMARY KEY, title TEXT, workspace_root TEXT, deleted_at TEXT
  )`;
  yield* sql`CREATE TABLE orchestration_v2_projection_threads (
    thread_id TEXT PRIMARY KEY, project_id TEXT
  )`;
});
