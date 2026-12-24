'use strict';

// A handler can finish a response and return undefined. Only NEXT means no match.
module.exports = Symbol('next route');
