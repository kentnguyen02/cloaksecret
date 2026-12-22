'use strict';

const BASE_URL_VARS = {
  ANTHROPIC_BASE_URL: 'anthropic',
  OPENAI_BASE_URL: 'openai',
  OPENAI_API_BASE: 'openai', // legacy name
  GOOGLE_GEMINI_BASE_URL: 'google',
};

function buildSessionEnv(serviceBaseUrl, parentEnv = process.env) {
  const env = { ...parentEnv, CLOAK_SESSION: '1' };
  for (const [name, route] of Object.entries(BASE_URL_VARS)) env[name] = `${serviceBaseUrl}/llm/${route}`;
  return env;
}

module.exports = { BASE_URL_VARS, buildSessionEnv };
