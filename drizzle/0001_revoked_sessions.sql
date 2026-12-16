CREATE TABLE IF NOT EXISTS `revoked_sessions` (
	`jti` text PRIMARY KEY NOT NULL,
	`expires_at` integer NOT NULL,
	`revoked_at` text NOT NULL
);
