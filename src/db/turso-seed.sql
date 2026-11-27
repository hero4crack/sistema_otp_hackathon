-- ====================================================================
-- Datos iniciales (Seed) migrados desde reto_otp (MySQL) a Turso
-- ====================================================================

INSERT OR IGNORE INTO institutions (id, rif, name, rp_id, api_key_hash, is_active, created_at, updated_at) VALUES
('inst_default', 'G-00000000-0', 'Institución Local', 'localhost', NULL, 1, '2026-11-27 18:33:32', '2026-11-27 18:33:32');

INSERT OR IGNORE INTO users (cedula, institution_id, password_hash, is_active, created_at, updated_at) VALUES
('V-30692052', 'inst_default', 'scrypt$9c2799b25071b8517a2cc1d8a2b76bd3$07707c38a64eac8502196c14e148278cec0d29229e1a9d69095f55bd3c9d4a3b31886203672bd5771be1774ed59a8cc9997afb2c006ac7c67bf6c61225c2cd28', 1, '2026-11-27 18:48:42', '2026-11-27 18:48:42');

INSERT OR IGNORE INTO user_totp (user_id, encrypted_secret, is_enabled, last_used_step, created_at, updated_at) VALUES
('usuario@soberania.gob.ve', 'JWinekhVv5kwcRjS:8R4ulB9D7YBoN2FZ1OFG+w==:8icSbdb0oxBlgO1pN0/9rjI8qO3m0iC0LDlUoAXL808=', 0, NULL, '2026-11-27 23:09:47', '2026-11-27 23:09:47'),
('V-30692052', 'MPU5BPfaT6H5mTZ3:2la+TqikqjC8FgOPbjlIrQ==:5W5p21Zqs2xwdIhur5J5nc1qgusiUDExXuls1Z8UmaU=', 1, 59860177, '2026-11-27 22:43:28', '2026-11-27 22:48:42');

INSERT OR IGNORE INTO backup_codes (id, user_id, code_hash, used_at, created_at) VALUES
('bc_1795805008157_0_e45b0e4e', 'V-30692052', 'ecda45ecd55617de68028e80acec9210:aa555fe8912662c22933bf8f0fe2fe59a8df20c26ab58f7ba3c318230b54b75a', NULL, '2026-11-27 18:43:28'),
('bc_1795805008165_1_aaa1c72c', 'V-30692052', 'f842093f3d5f7869a1de42bb7e6637dd:bd4cea5df9a0b0ec7dc7e1cbb0ff26222fcc18d38c70f3ceb69e403759af4556', NULL, '2026-11-27 18:43:28'),
('bc_1795805008172_2_90259e2b', 'V-30692052', '088451f4b3050f075f5295c1fcb78438:e14b64291497214b98eefed6ded886ede952e7b34bdc600f4b91ecdcdeeb2e4a', NULL, '2026-11-27 18:43:28'),
('bc_1795805008179_3_970f82d4', 'V-30692052', '7288129d261f8e14876563ec4e6b1805:26cfe58b8b2077811c6383149fc9dd5988fff5f5b0bf9626224902da59f3667f', NULL, '2026-11-27 18:43:28'),
('bc_1795805008186_4_eb856afd', 'V-30692052', '44bd9208ff6642aaaf1b4bb71451732b:3c4f499b8036698199083ad8930bcb3ec63f3dfba855fb5e83343ec8893a084d', NULL, '2026-11-27 18:43:28'),
('bc_1795805008193_5_02cf0401', 'V-30692052', '90fbba5f6692c8ee82ff586645c24251:6744f15ac7821805c02f6d8545826a0ef37594527c68e5148928957b08fbde9e', NULL, '2026-11-27 18:43:28'),
('bc_1795805008201_6_6afb5e31', 'V-30692052', '35ce05058e33b0b48761e8a4ff92dc67:0632a5fda823c948f9162dd2b8fe42599cd9a21f9d11d7c5ba548e37bbc78a47', NULL, '2026-11-27 18:43:28'),
('bc_1795805008208_7_39694cc5', 'V-30692052', 'e2ad827dd172336c697b51371b9f354b:4aff9d35511d2cd0ebe2269b435dc6563ea08afd0ee7652c642468e91c2efe43', NULL, '2026-11-27 18:43:28'),
('bc_1795806587676_0_8fedd27b', 'usuario@soberania.gob.ve', '7180b692939f0396d061efc9a1087f5e:3b27b9676988569ed661558813ebefb52a593ff200366653ce56b678883651be', NULL, '2026-11-27 19:09:47'),
('bc_1795806587683_1_a38858ce', 'usuario@soberania.gob.ve', '869e029b72f6563c76dbc203bd0b4353:eced5bc473896330f1ec7bd6524de7ca99ee09db9d2661d3021f45e0e9d0840d', NULL, '2026-11-27 19:09:47'),
('bc_1795806587691_2_69e6a069', 'usuario@soberania.gob.ve', 'aab28fb1644c85f63b950aeb80a9b9d9:5294d8d749a12a54ea2dd55f06b582a15f412a303189b2d973478e5f2f770667', NULL, '2026-11-27 19:09:47'),
('bc_1795806587697_3_8899141b', 'usuario@soberania.gob.ve', '3b7d26fcba1f9377a6490b45c0005548:a8623ef4314ff1f425ae50c74578848ea5970d96e2eca3cdfe7cba61dd5644df', NULL, '2026-11-27 19:09:47'),
('bc_1795806587705_4_a2358237', 'usuario@soberania.gob.ve', 'c7a28865a5bd3f4eb5e1cbfd0e449424:96be4afd850962e5dd3876e80f1d66d3f0f7277a5d007e27a39fc3b4a8d3aef3', NULL, '2026-11-27 19:09:47'),
('bc_1795806587712_5_268515a5', 'usuario@soberania.gob.ve', '70c2e6c03ca1855886d0ebfbc67d0e63:6dc0dce84d87209ca6edaa59cccbb22fcb19674043b464dec80f10210d50fa56', NULL, '2026-11-27 19:09:47'),
('bc_1795806587719_6_2f82af28', 'usuario@soberania.gob.ve', '759a37c148dc9dd5148a2b67ac175931:90db938f59e2493c25c3861eedbd5c82884d549c27c3af656b4ddb7e10bf4949', NULL, '2026-11-27 19:09:47'),
('bc_1795806587725_7_b6d5ab9c', 'usuario@soberania.gob.ve', '8a462df90e5990ce87ef292141e00ab7:4ea1018836b9bd38034bbeda802f50692caf291e053d7fe3d40328ae5901086b', NULL, '2026-11-27 19:09:47');

INSERT OR IGNORE INTO audit_logs (id, user_hash, ip_hash, endpoint, outcome, risk_level, created_at) VALUES
('aud_11a50cdc2d38fa1b', '2da12f872ba3', 'c0f7de1e5998', '/auth/login', 'SUCCESS', 'LOW', '2026-11-27 23:07:59'),
('aud_211b4dd749fdf926', '2da12f872ba3', 'c0f7de1e5998', '/auth/login', 'SUCCESS', 'LOW', '2026-11-27 23:08:32'),
('aud_3b6b7f4c0a115b98', '02bc549e6f66', '12ca17b49af2', '/auth/register/confirm', 'SUCCESS', 'LOW', '2026-11-27 22:33:33'),
('aud_3f04add3bea1545b', '256bd95f729e', '12ca17b49af2', '/auth/login', 'SUCCESS', 'LOW', '2026-11-27 22:52:56'),
('aud_4f3791e75f82361d', '256bd95f729e', '12ca17b49af2', '/auth/login', 'SUCCESS', 'LOW', '2026-11-27 22:50:16'),
('aud_b67fca7a02a793d1', '256bd95f729e', '12ca17b49af2', '/auth/register/confirm', 'SUCCESS', 'LOW', '2026-11-27 22:48:42'),
('aud_dfefa4c13b12675b', '02bc549e6f66', '12ca17b49af2', '/auth/login', 'SUCCESS', 'LOW', '2026-11-27 22:33:33');
