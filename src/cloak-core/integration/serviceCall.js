'use strict';

async function serviceToken(serviceUrl, fetchImpl) {
  const res = await fetchImpl(serviceUrl + '/session/page-token', { method: 'GET' });
  let body = null;
  try { body = await res.json(); } catch { /* not json */ }
  const token = body && typeof body.pageToken === 'string' ? body.pageToken : '';
  if (!res.ok || !/^[0-9a-f]{64}$/.test(token)) throw new Error('page token handout failed (HTTP ' + res.status + ')');
  return token;
}

async function serviceCall(serviceUrl, method, route, payload, fetchImpl) {
  const token = await serviceToken(serviceUrl, fetchImpl);
  const init = { method, headers: { authorization: 'Bearer ' + token } };
  if (payload !== null && payload !== undefined) {
    init.headers['content-type'] = 'application/json';
    init.body = JSON.stringify(payload);
  }
  const res = await fetchImpl(serviceUrl + route, init);
  let body = {};
  try { body = await res.json(); } catch { /* empty body */ }
  if (!res.ok) throw new Error((body && (body.reason || body.error)) || ('HTTP ' + res.status));
  return body;
}

module.exports = { serviceCall };
