'use strict';

// M21 follow-up: an unreadable record blocks create/swap, but the
// block must end when the record heals or disappears. A bare counter could never go
// down, so the guard keeps ids and re-probes them at the refusal check. The probe
// returns 'ok' (decrypts now), 'gone' (no record left) or 'damaged' (still unreadable).
function reconcileDamaged(ids, probe) {
  for (const id of [...ids]) {
    if (probe(id) !== 'damaged') ids.delete(id);
  }
  return ids.size;
}

module.exports = { reconcileDamaged };
