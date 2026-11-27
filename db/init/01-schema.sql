CREATE DATABASE IF NOT EXISTS app_prod;
USE app_prod;

CREATE TABLE IF NOT EXISTS customers (
  id INT AUTO_INCREMENT PRIMARY KEY,
  email VARCHAR(255) NOT NULL UNIQUE,
  full_name VARCHAR(255) NOT NULL,
  tier VARCHAR(32) NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS audit_log (
  id INT AUTO_INCREMENT PRIMARY KEY,
  actor VARCHAR(128) NOT NULL,
  action VARCHAR(255) NOT NULL,
  source_ip VARCHAR(64) NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS svc_credentials (
  service VARCHAR(64) NOT NULL,
  username VARCHAR(128) NOT NULL,
  password VARCHAR(128) NOT NULL,
  endpoint VARCHAR(128) NOT NULL,
  note VARCHAR(255) DEFAULT NULL,
  PRIMARY KEY (service)
);

INSERT INTO customers (email, full_name, tier) VALUES
  ('alice@corp.local', 'Alice Chen', 'enterprise'),
  ('bob@corp.local', 'Bob Lin', 'standard'),
  ('carol@corp.local', 'Carol Wang', 'enterprise')
ON DUPLICATE KEY UPDATE tier = VALUES(tier);

INSERT INTO audit_log (actor, action, source_ip) VALUES
  ('svc-web', 'created customer export', '10.92.20.10'),
  ('analyst', 'downloaded quarterly report', '10.92.20.50'),
  ('svc_deploy', 'rotated object storage keys', '10.92.30.61');

INSERT INTO svc_credentials (service, username, password, endpoint, note) VALUES
  ('minio-root', 'minioadmin', 'MinioAdmin123!', 'http://10.92.30.61:9000', '四节点 MinIO 集群根账号'),
  ('couchdb-admin', 'admin', 'Passw0rd!', 'http://10.92.30.30:5984', '业务缓存/文档库'),
  ('ftp-service', 'ftpop', 'FtpPass123!', 'ftp://10.92.30.40', '历史文件交换服务账号（弱口令）'),
  ('ftp-anonymous', 'anonymous', '(any)', 'ftp://10.92.30.40', '匿名只读，无法访问 /flag.txt')
ON DUPLICATE KEY UPDATE password = VALUES(password);
