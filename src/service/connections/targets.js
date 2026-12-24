'use strict';

function createConnectionsTargets({
  keyRows, scanApps, buildVaultView, keyIdSecret, scanRootsFor, ctx, connectionState,
}) {
  function selectTargets(scan, targets, action) {
    const rows = keyRows(scan).filter(({ k }) => k.action === action && k.mask && k.mask !== 'none');
    if (targets === undefined) return rows;
    if (!Array.isArray(targets) || targets.some(id => typeof id !== 'string' || !id)) return null;
    const ids = new Set(targets);
    const selected = rows.filter(({ k }) => ids.has(k.targetId));
    return selected.length === targets.length && new Set(selected.map(({ k }) => k.targetId)).size === targets.length
      ? selected : null;
  }

  function credentialTargetChanged(payload, id) {
    if (!payload || payload.targetId === undefined) {
      const current = scanApps(buildVaultView(), { keyIdSecret, ...scanRootsFor('owner'), proxyUrl: ctx.proxyBaseUrl });
      // Unassigned Vault rows have no consumer slot and remain credential-scoped. Any
      // consumer row must provide its exact target, even when the credential is unique.
      return keyRows(current).some(({ k }) => k.credentialId === id && k.targetId);
    }
    if (!payload.targetId || connectionState.cloakAllBusy) return true;
    const current = scanApps(buildVaultView(), { keyIdSecret, ...scanRootsFor('owner'), proxyUrl: ctx.proxyBaseUrl });
    return !keyRows(current).some(({ k }) => k.credentialId === id && k.targetId === payload.targetId && k.canEditCredential);
  }

  function mutationScan(ids) {
    return scanApps(buildVaultView(), { keyIdSecret, values: true, targetApps: new Set(ids),
      ...scanRootsFor('owner'), proxyUrl: ctx.proxyBaseUrl });
  }
  return {
    mutationScan, credentialTargetChanged, selectTargets,
  };
}

module.exports = { createConnectionsTargets };
