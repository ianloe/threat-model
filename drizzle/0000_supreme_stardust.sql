CREATE TABLE `ai_analyses` (
	`id` text PRIMARY KEY NOT NULL,
	`model_id` text NOT NULL,
	`model_version_id` text NOT NULL,
	`input_hash` text NOT NULL,
	`provider` text NOT NULL,
	`ai_model` text NOT NULL,
	`result_json` text NOT NULL,
	`accepted_ids_json` text DEFAULT '[]' NOT NULL,
	`is_stale` integer DEFAULT 0 NOT NULL,
	`created_at` text NOT NULL,
	FOREIGN KEY (`model_id`) REFERENCES `models`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`model_version_id`) REFERENCES `model_versions`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE TABLE `audit_logs` (
	`id` text PRIMARY KEY NOT NULL,
	`model_id` text,
	`event_type` text NOT NULL,
	`actor` text NOT NULL,
	`details_json` text NOT NULL,
	`created_at` text NOT NULL
);
--> statement-breakpoint
CREATE TABLE `data_packs` (
	`id` text PRIMARY KEY NOT NULL,
	`name` text NOT NULL,
	`category` text NOT NULL,
	`version` text NOT NULL,
	`source_url` text NOT NULL,
	`licence` text NOT NULL,
	`content_json` text NOT NULL,
	`updated_at` text NOT NULL
);
--> statement-breakpoint
CREATE TABLE `model_versions` (
	`id` text PRIMARY KEY NOT NULL,
	`model_id` text NOT NULL,
	`version_number` integer NOT NULL,
	`content_json` text,
	`r2_key` text,
	`content_hash` text NOT NULL,
	`change_summary` text NOT NULL,
	`created_by` text NOT NULL,
	`created_at` text NOT NULL,
	FOREIGN KEY (`model_id`) REFERENCES `models`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE TABLE `models` (
	`id` text PRIMARY KEY NOT NULL,
	`slug` text NOT NULL,
	`title` text NOT NULL,
	`status` text DEFAULT 'draft' NOT NULL,
	`schema_version` text DEFAULT '1.0.0' NOT NULL,
	`current_version_id` text,
	`author_name` text NOT NULL,
	`reviewer_name` text,
	`quality_score` integer DEFAULT 0 NOT NULL,
	`is_stale` integer DEFAULT 0 NOT NULL,
	`is_sample` integer DEFAULT 0 NOT NULL,
	`created_at` text NOT NULL,
	`updated_at` text NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `models_slug_unique` ON `models` (`slug`);--> statement-breakpoint
CREATE TABLE `rate_limit_events` (
	`key` text PRIMARY KEY NOT NULL,
	`attempts` integer DEFAULT 0 NOT NULL,
	`locked_until` text,
	`updated_at` text NOT NULL
);
