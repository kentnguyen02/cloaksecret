'use strict';

/**
 * Labeled detector corpus. Every value is SYNTHETIC: shaped like the real credential format and
 * built from fixed filler, so nothing here authenticates anywhere.
 * positives: text containing a secret, with the exact value that must be found as one span.
 * negatives: realistic text that must produce NO high/medium finding (false-positive guard).
 */

const rep = (n, seed) => seed.repeat(Math.ceil(n / seed.length)).slice(0, n);
const hex = (n) => rep(n, 'a1b2c3d4e5f60718');
const alnum = (n) => rep(n, 'Zq8Lm2Xv9Rt4Wk7Bn3Hp6Jd5Fs1Gc0');

const PEM_BODY = 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj\nMzEfYyjiWA4R4/M2bS1GB4t7NXp98C3SC6dVMvDuictGeurT8jNbvJZHtCSuYEvu\n';
const pem = (label) => `-----BEGIN ${label}-----\n${PEM_BODY}-----END ${label}-----`;
const GCP_JSON = JSON.stringify({
  type: 'service_account',
  project_id: 'demo-project',
  private_key_id: hex(40),
  private_key: pem('PRIVATE KEY') + '\n',
  client_email: 'svc@demo-project.iam.gserviceaccount.com',
  client_id: '123456789012345678901',
}, null, 2);

const slackTok = `xoxb-1234567890-1234567890-${alnum(24)}`;
const jwtTok = `eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.${alnum(43)}`;
const ghPat = `github_pat_${alnum(40)}_${alnum(30)}`;

const pos = (id, value, provider, text) => ({ id, value, provider, text: text || value });

const positives = [
  pos('openai-proj', `sk-proj-${alnum(48)}`, 'openai', `OPENAI_API_KEY=sk-proj-${alnum(48)}`),
  pos('openai-legacy', `sk-${alnum(48)}`, 'openai', `key: sk-${alnum(48)} thanks`),
  pos('anthropic', `sk-ant-api03-${alnum(60)}`, 'anthropic', `use sk-ant-api03-${alnum(60)} for claude`),
  pos('openrouter', `sk-or-v1-${hex(64)}`, 'openrouter', `export K=sk-or-v1-${hex(64)}`),
  pos('github-ghp', `ghp_${alnum(36)}`, 'github', `token ghp_${alnum(36)}`),
  pos('github-pat', ghPat, 'github'),
  pos('gitlab', `glpat-${alnum(20)}`, 'gitlab', `GL=glpat-${alnum(20)}`),
  pos('google', `AIza${alnum(35)}`, 'google', `key=AIza${alnum(35)}`),
  pos('google-aq', 'AQ.' + alnum(48), 'google', `GEMINI_API_KEY=AQ.${alnum(48)}`),
  pos('river-rv', 'rv_' + alnum(46), 'generic', `rv_${alnum(46)} what key did I give you`),
  pos('aws-akia', 'AKIAABCD1234EFGH5678', 'aws', 'aws AKIAABCD1234EFGH5678 here'),
  pos('stripe-live', `sk_live_${alnum(32)}`, 'stripe'),
  pos('slack', slackTok, 'slack'),
  pos('huggingface', `hf_${alnum(34)}`, 'huggingface', `HF hf_${alnum(34)}`),
  pos('npm', `npm_${alnum(36)}`, 'npm', `//registry.npmjs.org/:_authToken=npm_${alnum(36)}`),
  pos('telegram', `1234567890:AA${alnum(33)}`, 'telegram', `bot 1234567890:AA${alnum(33)}`),
  pos('sendgrid', `SG.${alnum(22)}.${alnum(43)}`, 'sendgrid'),
  pos('digitalocean', `dop_v1_${hex(64)}`, 'digitalocean'),
  pos('supabase', `sb_secret_${alnum(32)}`, 'supabase'),
  pos('mailgun', `key-${hex(32)}`, 'mailgun', `api key key-${hex(32)}`),
  pos('twilio', `SK${hex(32)}`, 'twilio'),
  // Cloudflare and Vercel tokens have no distinguishing prefix, so they are recognised only in
  // assignment context; a bare string of the same shape is deliberately not a provider pattern.
  pos('cloudflare-token', alnum(40), 'cloudflare', `CLOUDFLARE_API_TOKEN=${alnum(40)}`),
  pos('vercel-token', alnum(24), 'vercel', `VERCEL_TOKEN=${alnum(24)}`),
  pos('jwt', jwtTok, 'jwt', `jwt ${jwtTok}`),
  pos('pem-pkcs8', pem('PRIVATE KEY'), 'pem', `key:\n${pem('PRIVATE KEY')}\nend`),
  pos('pem-rsa', pem('RSA PRIVATE KEY'), 'pem'),
  pos('pem-openssh', pem('OPENSSH PRIVATE KEY'), 'pem'),
  pos('postgres-url', 'postgres://app_user:S3cretPassw0rd@db.internal.example.com:5432/appdb', 'connection-string', 'DATABASE_URL=postgres://app_user:S3cretPassw0rd@db.internal.example.com:5432/appdb'),
  pos('mongo-srv', 'mongodb+srv://admin:p4ssW0rdValue@cluster0.abcde.mongodb.net/test?retryWrites=true', 'connection-string'),
  pos('redis-url', 'redis://default:hunter2hunter2@cache.example.com:6379', 'connection-string', 'REDIS=redis://default:hunter2hunter2@cache.example.com:6379'),
  pos('gcp-sa-json', GCP_JSON, 'gcp-service-account'),
  pos('assigned-generic', 'Tt9xQ2vLmZ8kR4wP7jN3bF6hC1sD5gY0', 'generic', 'DB_PASSWORD=Tt9xQ2vLmZ8kR4wP7jN3bF6hC1sD5gY0'),
  pos('assigned-json', 'Qw3rT6yU9iO2pA5sD8fG1hJ4kL7zX0cV', 'generic', '{"client_secret": "Qw3rT6yU9iO2pA5sD8fG1hJ4kL7zX0cV"}'),
  pos('bearer-header', 'Zx7Cv0Bn3Mq6We9Rt2Yu5Io8Pa1Sd4Fg', 'generic', 'Authorization: Bearer Zx7Cv0Bn3Mq6We9Rt2Yu5Io8Pa1Sd4Fg'),
];

const neg = (id, text) => ({ id, text });

const negatives = [
  neg('prose', 'Please refactor the authentication module so the token refresh logic is easier to test.'),
  neg('placeholder-env', 'OPENAI_API_KEY=<your-api-key-here>\nANTHROPIC_API_KEY=${ANTHROPIC_API_KEY}\nSECRET=changeme'),
  neg('process-env', 'const key = process.env.OPENAI_API_KEY; const t = os.environ["API_TOKEN"]'),
  neg('aq-short-tail', 'doc note: Gemini keys start with AQ. but short placeholders like AQ.a1b2 are not keys'),
  neg('git-sha', 'commit 9fceb02d0ae598e95dc970b74767f19372d61af8 and 4b825dc642cb6eb9a060e54bf8d69288fbee4904'),
  neg('bare-short-token', `a short id ${alnum(16)} and a tiny tag ${alnum(12)} are not secrets`),
  neg('sha256', 'sha256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'),
  neg('uuid', 'request id 550e8400-e29b-41d4-a716-446655440000 trace 123e4567-e89b-12d3-a456-426614174000'),
  neg('plain-url', 'See https://docs.example.com/guide/getting-started?ref=nav#install for details'),
  neg('url-user-only', 'clone ssh://git@github.com/org/repo.git and https://user@example.com/path'),
  // Schemeless addresses (owner hit 2026-11-15): without https:// these were ONE token in
  // the entropy scan, and a 40+ char one tripped the unknown-secret rule — a copied x.com
  // link was vaulted as a "generic key". domain.tld/path, host:port/path and name@host.tld
  // are addresses, never credentials (a key in a ?token= param still matches).
  neg('bare-url', 'x.com/wanerfu/status/2121453825727070384'),
  neg('bare-url-long', 'x.com/i/broadcasters/2121453825727070384/monetization'),
  neg('bare-url-port', 'localhost:8787/api/v1/users/2121453825727070384'),
  neg('email', 'alice.morgan+list2024@longcompanyname.example'),
  neg('conn-no-password', 'postgres://db.internal.example.com:5432/appdb and redis://cache:6379'),
  neg('public-key', '-----BEGIN PUBLIC KEY-----\nMFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAL\n-----END PUBLIC KEY-----'),
  // T1 (owner plan 2026-11-15): realistic public material. The short neg above passed only
  // because its 34-char body is below the >=40 rule — these longer/multi-line shapes used
  // to fire HIGH and damage services when pasted (an SSH pubkey into authorized_keys, a
  // certificate into a config). Guards key on wire-format magic, PEM label words,
  // resource-ID prefixes and publishable-by-design prefixes — shapes a secret never has.
  neg('ssh-pubkey-ed25519', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJlxJ9Xr8Yp2Qv7hK4mTs0WnBz6Ld3Fg5Rc8Ue2Vt9Xq0 owner@machine'),
  neg('ssh-pubkey-rsa', 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDZx9Wr8Yp2Qv7hK4mTs0WnBz6Ld3Fg5Rc8Ue2Vt9Xq0Jl user@host'),
  neg('pem-public-key-multiline', '-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA7TxJ8Kp2Qv7hK4mTs0WnBz6Ld3Fg5Rc8Ue2Vt9Xq0\nJlxJ9Wr8Yp2Qv7hK4mTs0WnBz6Ld3Fg5Rc8Ue2Vt9Xq0Jl\nQwIDAQAB\n-----END PUBLIC KEY-----'),
  neg('pem-certificate', '-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA7TxJ8Kp2Qv7hK4mTs0WnBz6Ld3Fg5Rc8Ue2Vt9Xq0\nJlxJ9Wr8Yp2Qv7hK4mTs0WnBz6Ld3Fg5Rc8Ue2Vt9Xq0Jl\n-----END CERTIFICATE-----'),
  neg('aws-arn', 'arn:aws:iam::2121453825727070384:role/CloakAdminRole'),
  neg('gcp-resource-path', 'projects/my-project-123/topics/my-topic-456'),
  neg('docker-digest', 'image@sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'),
  neg('supabase-publishable', `sb_publishable_${alnum(32)}`),
  neg('stripe-publishable', `pk_live_${alnum(40)}`),
  // Known trade (owner mandate 2026-11-03): certificate base64 lines carry the separator alphabet, are indistinguishable from generated keys in context, and are swapped rather than leaked. Removed rather than silently weakened.
  neg('code-snippet', 'function getUserToken(user) { return user.tokens.find(t => t.active); } // token lookup'),
  neg('jsx', '<Input type="password" name="password" placeholder="Enter your password" />'),
  neg('camel-ids', 'handleAuthenticationRequestWithRetryAndExponentialBackoffStrategy'),
  neg('file-path', 'C:\\Users\\dev\\projects\\very-long-folder-name\\src\\components\\AuthenticationProvider.tsx'),
  // Known trade (owner mandate 2026-11-03): a long standalone base64 string IS now treated as a
  // generic secret by design. Removing this negative rather than pretending there is no false positive.
  neg('docs-example', 'Set your key: export OPENAI_API_KEY="sk-..." then run the script'),
  neg('cloak-ref', 'OPENAI_API_KEY=CLOAK_REF_OPENAI_0123456789abcdef0123456789abcdef'),
  neg('number-assign', 'token_count = 4096\nmax_tokens: 1024\nauth_retries=3'),
  neg('bool-assign', 'password_required: true\nsecret_enabled = false'),
  neg('service-json-no-key', '{"type": "service_account", "project_id": "demo", "client_email": "a@b.iam.gserviceaccount.com"}'),
  neg('markdown', '# Auth\n\nUse the `Authorization` header with a bearer token obtained from the login endpoint.'),
  neg('hex-color', 'color: #a1b2c3; background: #FFFFFF; border: 1px solid #0f0f0f'),
  neg('lorem', 'Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor incididunt ut labore.'),
];

module.exports = { positives, negatives };
