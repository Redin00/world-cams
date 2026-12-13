/**
 * WorldCams Shodan Screenshot Preview Manager
 * Fetches, caches, and gently paces Shodan host screenshot previews
 * proxied via /api/proxy/preview (https://www.shodan.io/host/{ip}/image?p={port}).
 */

class ShodanPreviewManager {
  constructor() {
    this.cache = new Map();
    this.inflight = new Map();
    this.queue = [];
    this.activeLocalCount = 0;
    this.activeExternalCount = 0;
    this.maxLocalConcurrent = 4;
    this.maxExternalConcurrent = 1;
    this.bgGapMs = 750;
    this.lastNetworkAt = 0;
    this.bgPauseUntil = 0;
    this.drainTimer = null;
    this.maxCacheEntries = 600;
    this.positiveTtlMs = 30 * 60 * 1000;
    this.negativeTtlMs = 5 * 60 * 1000;
    this.shortTtlMs = 15 * 1000;
  }

  _key(feed) {
    if (!feed || !feed.ip) return '';
    return `${feed.ip}:${Number(feed.port) || 554}`;
  }

  buildApiUrl(feed) {
    if (feed?.id) {
      return `/api/proxy/preview?feed_id=${encodeURIComponent(feed.id)}`;
    }
    const ip = encodeURIComponent(feed?.ip || '');
    const port = encodeURIComponent(Number(feed?.port) || 554);
    return `/api/proxy/preview?ip=${ip}&port=${port}`;
  }

  getCached(feed) {
    const key = this._key(feed);
    if (!key) return null;
    const entry = this.cache.get(key);
    if (!entry) return null;
    if (Date.now() >= entry.expiresAt) {
      if (entry.url && entry.url.startsWith('blob:')) {
        try {
          URL.revokeObjectURL(entry.url);
        } catch (_) {}
      }
      this.cache.delete(key);
      return null;
    }
    this.cache.delete(key);
    this.cache.set(key, entry);
    return entry;
  }

  _setCache(key, status, url = null, ttlMs = this.negativeTtlMs) {
    const existing = this.cache.get(key);
    if (existing?.url && existing.url !== url && existing.url.startsWith('blob:')) {
      try {
        URL.revokeObjectURL(existing.url);
      } catch (_) {}
    }
    this.cache.set(key, {
      status,
      url,
      expiresAt: Date.now() + ttlMs
    });
    while (this.cache.size > this.maxCacheEntries) {
      const oldestKey = this.cache.keys().next().value;
      const oldest = this.cache.get(oldestKey);
      if (oldest?.url && oldest.url.startsWith('blob:')) {
        try {
          URL.revokeObjectURL(oldest.url);
        } catch (_) {}
      }
      this.cache.delete(oldestKey);
    }
  }

  clearCache() {
    for (const entry of this.cache.values()) {
      if (entry?.url && entry.url.startsWith('blob:')) {
        try {
          URL.revokeObjectURL(entry.url);
        } catch (_) {}
      }
    }
    this.cache.clear();
  }

  cancelBackgroundJobs() {
    const kept = [];
    for (const job of this.queue) {
      if (job.priority || job.isLocalDb) {
        kept.push(job);
      } else {
        job.resolve({ status: 'cancelled', url: null });
      }
    }
    this.queue = kept;
  }

  _drainQueue() {
    if (this.drainTimer) {
      clearTimeout(this.drainTimer);
      this.drainTimer = null;
    }
    if (this.queue.length === 0) {
      return;
    }

    const now = Date.now();
    // Run up to maxLocalConcurrent SQLite DB previews in parallel, while strictly pacing external Shodan calls
    while (this.queue.length > 0) {
      const localSlotAvail = this.activeLocalCount < this.maxLocalConcurrent;
      const extSlotAvail = this.activeExternalCount < this.maxExternalConcurrent;

      let jobIdx = -1;
      let blockedWaitMs = 0;

      for (let i = 0; i < this.queue.length; i++) {
        const j = this.queue[i];
        if (j.isLocalDb) {
          if (localSlotAvail) {
            jobIdx = i;
            break;
          }
          continue;
        }
        if (!extSlotAvail) continue;
        if (!j.priority) {
          if (now < this.bgPauseUntil) {
            const w = Math.min(2000, this.bgPauseUntil - now);
            if (!blockedWaitMs || w < blockedWaitMs) blockedWaitMs = w;
            continue;
          }
          const elapsed = now - this.lastNetworkAt;
          if (elapsed < this.bgGapMs) {
            const w = this.bgGapMs - elapsed;
            if (!blockedWaitMs || w < blockedWaitMs) blockedWaitMs = w;
            continue;
          }
        }
        jobIdx = i;
        break;
      }

      if (jobIdx === -1) {
        if (blockedWaitMs > 0 && !this.drainTimer) {
          this.drainTimer = setTimeout(() => this._drainQueue(), blockedWaitMs);
        }
        return;
      }

      const [job] = this.queue.splice(jobIdx, 1);
      if (job.isLocalDb) {
        this.activeLocalCount++;
      } else {
        this.activeExternalCount++;
      }
      this._executeFetch(job.feed, job.key, job.priority, 0, job.isLocalDb)
        .then(job.resolve)
        .catch(() => job.resolve({ status: 'none', url: null }))
        .finally(() => {
          if (job.isLocalDb) {
            this.activeLocalCount = Math.max(0, this.activeLocalCount - 1);
          } else {
            this.activeExternalCount = Math.max(0, this.activeExternalCount - 1);
          }
          this._drainQueue();
        });
    }
  }

  async _executeFetch(feed, key, priority = false, attempt = 0, isLocalDb = false) {
    if (!isLocalDb) {
      this.lastNetworkAt = Date.now();
    }
    try {
      const res = await fetch(this.buildApiUrl(feed));
      if (res.ok) {
        const ctype = (res.headers.get('content-type') || '').toLowerCase();
        if (!ctype.startsWith('image/')) {
          this._setCache(key, 'none', null, this.negativeTtlMs);
          return { status: 'none', url: null };
        }
        const blob = await res.blob();
        const blobUrl = URL.createObjectURL(blob);
        if (feed) feed.has_preview = true;
        this._setCache(key, 'ok', blobUrl, this.positiveTtlMs);
        return { status: 'ok', url: blobUrl };
      }
      if (res.status === 503) {
        this._setCache(key, 'tor_offline', null, this.shortTtlMs);
        return { status: 'tor_offline', url: null };
      }
      if (res.status === 403) {
        this.bgPauseUntil = Date.now() + 60000;
        this._setCache(key, 'blocked', null, this.shortTtlMs);
        return { status: 'blocked', url: null };
      }
      if (res.status === 429) {
        this.bgPauseUntil = Date.now() + 12000;
        if (priority && attempt === 0) {
          await new Promise((r) => setTimeout(r, 1200));
          return this._executeFetch(feed, key, priority, 1);
        }
        return { status: 'rate_limited', url: null };
      }
      this._setCache(key, 'none', null, this.negativeTtlMs);
      return { status: 'none', url: null };
    } catch (_) {
      return { status: 'none', url: null };
    }
  }

  loadPreview(feed, options = {}) {
    const key = this._key(feed);
    if (!key) return Promise.resolve({ status: 'none', url: null });

    const cached = this.getCached(feed);
    if (cached) {
      return Promise.resolve({ status: cached.status, url: cached.url || null });
    }

    if (this.inflight.has(key)) {
      return this.inflight.get(key);
    }

    const priority = Boolean(options.priority);
    const isLocalDb = Boolean(feed.has_preview);
    const promise = new Promise((resolve) => {
      const job = { feed, key, priority, isLocalDb, resolve };
      if (priority || isLocalDb) {
        // Prioritize user hovers and zero-cost local SQLite DB preview reads ahead of external Shodan fetches
        const firstBgIdx = this.queue.findIndex((j) => !j.priority && !j.isLocalDb);
        if (firstBgIdx === -1) {
          this.queue.push(job);
        } else {
          this.queue.splice(firstBgIdx, 0, job);
        }
      } else {
        this.queue.push(job);
      }
      this._drainQueue();
    }).finally(() => {
      this.inflight.delete(key);
    });

    this.inflight.set(key, promise);
    return promise;
  }
}

window.shodanPreview = new ShodanPreviewManager();
