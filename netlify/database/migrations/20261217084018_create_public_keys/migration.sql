CREATE TABLE "public_keys" (
	"id" serial PRIMARY KEY,
	"name" text NOT NULL,
	"name_key" text NOT NULL UNIQUE,
	"affiliation" text DEFAULT '' NOT NULL,
	"fingerprint" text NOT NULL UNIQUE,
	"public_key" jsonb NOT NULL,
	"published_at" timestamp with time zone NOT NULL
);
