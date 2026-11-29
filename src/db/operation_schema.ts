import { sqliteTable, text } from "drizzle-orm/sqlite-core";
export const computeOperationCatalogs = sqliteTable(
  "compute_operation_catalogs",
  {
    schemaId: text("schema_id").primaryKey(),
    catalogRef: text("catalog_ref").notNull(),
    catalogJson: text("catalog_json").notNull(),
  },
);
