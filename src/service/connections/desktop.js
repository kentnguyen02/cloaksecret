'use strict';

function attachDesktopChecks({
  ctx, deepScan, identity,
}) {
  // File stamps alone cannot detect account switches in the running service.
  ctx.refreshDesktop = async (app, providerId, url) => {
    // Desktop may briefly report the previous route while its file watcher reloads.
    for (const wait of [250, 650]) {
      await new Promise(resolve => setTimeout(resolve, wait));
      const view = await deepScan.refreshService(app.id, app.providerLayout.registration, app.scopeRevision);
      if (!view || require('../../cloak-core/openCodeOverride').inlineProtocol(view, providerId, url)) return;
    }
  };
  ctx.checkDesktop = async (app, providerId, row) => {
    const layout = app.providerLayout;
    if (!layout?.desktop) return 'service-changed';
    const { checkActivity, scanRegistration } = require('../serviceDiscovery');
    const activity = await checkActivity(() => scanRegistration(layout.registration, identity,
      AbortSignal.timeout(2500), { activityOnly: true }));
    if (activity === 'busy') return 'request-active';
    if (activity !== 'clear') return 'activity-unknown';
    const view = await deepScan.refreshService(app.id, layout.registration, app.scopeRevision);
    if (require('../../cloak-core/structureMatch').serviceBlocked(view, providerId)) return 'service-changed';
    if (!row) return view.providerDetails.some(p => p.id === providerId || p.integration === providerId)
      ? 'provider-id-exists' : null;
    const protocol = require('../../cloak-core/openCodeOverride').inlineProtocol(view, providerId, row.baseUrl);
    return protocol && protocol === layout.providers.get(providerId)?.declared ? null : 'service-changed';
  };
}

module.exports = { attachDesktopChecks };
