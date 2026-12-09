/**
 * Lightweight per-user Server-Sent Events (SSE) hub.
 * Events are strictly scoped to specific authenticated userIds (never broadcast globally).
 */
export function createRealtimeHub() {
  /** @type {Map<string, Set<{ res: any, sessionId: string }>>} */
  const clientsByUser = new Map();
  let heartbeatTimer = null;

  function ensureHeartbeat() {
    if (heartbeatTimer) return;
    heartbeatTimer = setInterval(() => {
      for (const clients of clientsByUser.values()) {
        for (const client of clients) {
          try {
            client.res.write(': ping\n\n');
          } catch {
            // Ignore broken socket; close handler removes it.
          }
        }
      }
    }, 25000);
    heartbeatTimer.unref();
  }

  function subscribe(userId, sessionId, res) {
    ensureHeartbeat();
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    if (typeof res.flushHeaders === 'function') {
      res.flushHeaders();
    }

    const entry = { res, sessionId };
    if (!clientsByUser.has(userId)) {
      clientsByUser.set(userId, new Set());
    }
    clientsByUser.get(userId).add(entry);

    res.write(`event: connected\ndata: ${JSON.stringify({ ok: true, ts: Date.now() })}\n\n`);

    return () => {
      const set = clientsByUser.get(userId);
      if (set) {
        set.delete(entry);
        if (set.size === 0) clientsByUser.delete(userId);
      }
    };
  }

  function emitToUser(userId, eventName, payload) {
    if (!userId) return;
    const set = clientsByUser.get(userId);
    if (!set || set.size === 0) return;

    const frame = `event: ${eventName}\ndata: ${JSON.stringify({ ...payload, ts: Date.now() })}\n\n`;
    for (const client of set) {
      try {
        client.res.write(frame);
      } catch {
        // Ignore broken socket.
      }
    }
  }

  function disconnectSession(userId, sessionId) {
    const set = clientsByUser.get(userId);
    if (!set) return;
    for (const client of [...set]) {
      if (client.sessionId === sessionId) {
        try {
          client.res.end();
        } catch {
          // Ignore.
        }
        set.delete(client);
      }
    }
    if (set.size === 0) clientsByUser.delete(userId);
  }

  function disconnectOtherSessions(userId, keepSessionId) {
    const set = clientsByUser.get(userId);
    if (!set) return;
    for (const client of [...set]) {
      if (client.sessionId !== keepSessionId) {
        try {
          client.res.end();
        } catch {
          // Ignore.
        }
        set.delete(client);
      }
    }
    if (set.size === 0) clientsByUser.delete(userId);
  }

  function closeAll() {
    if (heartbeatTimer) {
      clearInterval(heartbeatTimer);
      heartbeatTimer = null;
    }
    for (const set of clientsByUser.values()) {
      for (const client of set) {
        try {
          client.res.end();
        } catch {
          // Ignore.
        }
      }
    }
    clientsByUser.clear();
  }

  return {
    subscribe,
    emitToUser,
    disconnectSession,
    disconnectOtherSessions,
    closeAll
  };
}
