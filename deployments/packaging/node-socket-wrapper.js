// Preloaded by the PH Panel node runtime (node --require). The agent binds
// the tenant's socket and passes the listening descriptor; this makes the
// application's first listen() call serve that descriptor, whatever port or
// path the application asks for.
'use strict';

const net = require('net');

const fd = Number(process.env.PHPANEL_LISTEN_FD);
if (!Number.isInteger(fd) || fd < 0) {
  throw new Error('PHPANEL_LISTEN_FD must name the inherited listening socket');
}

const listen = net.Server.prototype.listen;
let claimed = false;

net.Server.prototype.listen = function (...args) {
  if (claimed) {
    return listen.apply(this, args);
  }
  claimed = true;
  const callback = args.find((arg) => typeof arg === 'function');
  return listen.call(this, { fd }, callback);
};
