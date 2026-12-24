'use strict';

const crypto = require('node:crypto');

function createTransportTickets() {
  const brokerTickets = new Map();
  const BROKER_TICKET_TTL_MS = 15 * 60 * 1000;
  const BROKER_TICKET_MAX = 64;
  function mintBrokerTicket() {
    const t = Date.now();
    for (const [k, exp] of brokerTickets) if (t > exp) brokerTickets.delete(k);
    while (brokerTickets.size >= BROKER_TICKET_MAX) {
      const oldest = brokerTickets.keys().next().value;
      if (oldest === undefined) break;
      brokerTickets.delete(oldest);
    }
    const ticket = crypto.randomBytes(32).toString('hex');
    brokerTickets.set(ticket, t + BROKER_TICKET_TTL_MS);
    return ticket;
  }
  function brokerTicketValid(ticket) {
    if (typeof ticket !== 'string' || !/^[0-9a-f]{64}$/.test(ticket)) return false;
    const exp = brokerTickets.get(ticket);
    if (exp === undefined) return false;
    if (Date.now() > exp) { brokerTickets.delete(ticket); return false; }
    return true;
  }
  return {
    brokerTicketValid, mintBrokerTicket,
  };
}

module.exports = { createTransportTickets };
