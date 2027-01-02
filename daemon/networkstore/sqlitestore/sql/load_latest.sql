SELECT revision, body, sha256
FROM network_configs
ORDER BY revision DESC
LIMIT 1;
