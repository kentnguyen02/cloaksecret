'use strict';

// AI tool inventory (P3, owner spec 2026-11-05/06): scan installed AI tools, find the keys in
// their configs, report per app. public output carries masks and hashes, never a value or a
// full reference; raw values exist only for the admin cloak-all flow.
// scan targets are the machine's own user profiles, never a caller-supplied path.

const { isKeyShaped } = require('./keyShape');
const { REF_PATTERN } = require('./reference');
const { takeBackup, wrapBackup, unwrapBackup, setBackupKeyProvider } = require('./integration/backup');
const { planProviderRemoval } = require('./integration/planning');
const {
  removeProvider, fillEmptySlot, insertProviderEntry, rewriteValueToFile, rewriteYamlBlocks,
} = require('./integration/writers');
const { fileHoldsReference, writeProof } = require('./integration/verification');
const { scanApps, stripValues, scanAppsCooperatively } = require('./inventory/discovery');
const { rollbackFile, sweepRollbackTmps, encRollbackFile } = require('./integration/rollback');
const { isProxyUrl, sameUrlTarget, serviceKeyMetadata, configUrlConflict } = require('./inventory/matching');
const { profileRoots, ownerProfileRoots } = require('./inventory/profiles');
const { extractEnv, extractYamlBindings } = require('./inventory/parsers');
const {
  readLocalStateKey, encHomeOf, encChromiumDecrypt, encChromiumEncrypt, encExtract, encKeyCachePath,
} = require('./inventory/chromium');
const { resolveEncKey, encWriteProviders, encCloakWrite } = require('./integration/chromium');
const { countBuiltinCatalogue } = require('./inventory/catalog');
const { writeOpenCodeOverride, writeConsumerOverride } = require('./integration/overrides');

module.exports = {
  takeBackup, planProviderRemoval, removeProvider, fillEmptySlot, insertProviderEntry,
  fileHoldsReference, scanApps, stripValues, rewriteValueToFile, rewriteYamlBlocks, rollbackFile,
  sweepRollbackTmps, wrapBackup, unwrapBackup, setBackupKeyProvider, isKeyShaped, isProxyUrl,
  scanAppsCooperatively, profileRoots, ownerProfileRoots, extractEnv, sameUrlTarget,
  extractYamlBindings, REF_PATTERN, readLocalStateKey, resolveEncKey, encHomeOf, encChromiumDecrypt,
  encChromiumEncrypt, encExtract, encWriteProviders, encCloakWrite, encRollbackFile, encKeyCachePath,
  countBuiltinCatalogue, writeProof, serviceKeyMetadata, writeOpenCodeOverride, writeConsumerOverride,
  configUrlConflict,
};
