/**
 * WorldCams Leaflet Map Module
 * Renders global camera distribution, clusters, and interactive popups.
 */

class WorldMap {
  constructor() {
    this.map = null;
    this.markersGroup = null;
    this.onSelectFeedCallback = null;
    this.hoverTooltip = null;
    this.hoverTimer = null;
    this.hoveredFeedId = null;
    this.currentBounds = [];
    this.renderedLocationCount = 0;
    this.totalExpectedCount = 0;
    this._hasOpenPopup = false;
    this._isSpiderfied = false;
    this._isUserMoving = false;
    this._pendingAppendChunks = [];
    this.init();
  }

  init() {
    const mapContainer = document.getElementById('map-view');
    if (!mapContainer) return;

    // Initialize Leaflet map
    this.map = L.map('map-view', {
      center: [25, 10],
      zoom: 2,
      minZoom: 2,
      maxZoom: 18,
      zoomControl: true
    });

    // OpenStreetMap Basemap with CSS Dark Cyber Filter (No API Key Required)
    L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', {
      attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors',
      maxZoom: 19
    }).addTo(this.map);

    // Initialize MarkerCluster with chunked loading (prevents UI freeze on thousands of cameras)
    this.markersGroup = L.markerClusterGroup({
      showCoverageOnHover: false,
      maxClusterRadius: 45,
      spiderfyOnMaxZoom: true,
      chunkedLoading: true,
      chunkInterval: 100,
      chunkDelay: 20
    });
    this.map.addLayer(this.markersGroup);

    // Defer background chunk insertions while user is inspecting a popup, spiderfied cluster, or panning/zooming
    this.map.on('popupopen', () => {
      this._hasOpenPopup = true;
    });
    this.map.on('popupclose', () => {
      this._hasOpenPopup = false;
      this._flushPendingChunks();
    });
    this.markersGroup.on('spiderfied', () => {
      this._isSpiderfied = true;
    });
    this.markersGroup.on('unspiderfied', () => {
      this._isSpiderfied = false;
      this._flushPendingChunks();
    });
    this.map.on('movestart zoomstart', () => {
      this._isUserMoving = true;
    });
    this.map.on('moveend zoomend', () => {
      this._isUserMoving = false;
      this._flushPendingChunks();
    });

    // Single reusable tooltip for Shodan screenshot hover previews (zero per-marker DOM overhead)
    this.hoverTooltip = L.tooltip({
      direction: 'top',
      offset: [0, -14],
      opacity: 1,
      className: 'map-preview-tooltip',
      interactive: false
    });

    this.map.on('zoomstart movestart', () => {
      this.hideHoverTooltip();
    });

    // Recenter button
    const recenterBtn = document.getElementById('btn-recenter-map');
    if (recenterBtn) {
      recenterBtn.addEventListener('click', () => this.recenter());
    }
  }

  setSelectHandler(callback) {
    this.onSelectFeedCallback = callback;
  }

  createMarkerIcon(riskLevel) {
    const esc = window.escapeHtml || (s => String(s ?? ''));
    const riskClass = `pin-${esc(riskLevel || 'high')}`;
    const svgIcon = `<svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M14.5 4h-5L7 7H4a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2V9a2 2 0 0 0-2-2h-3l-2.5-3z"/><circle cx="12" cy="13" r="3"/></svg>`;
    return L.divIcon({
      className: 'custom-map-icon',
      html: `<div class="custom-marker-pin ${riskClass}">${svgIcon}</div>`,
      iconSize: [24, 24],
      iconAnchor: [12, 12],
      popupAnchor: [0, -12]
    });
  }

  createPopupContent(feed) {
    const esc = window.escapeHtml || (s => String(s ?? ''));
    const isUnavailable = feed.availability_status === 'unavailable';
    return `
      <div class="map-popup-card" data-feed-id="${esc(feed.id)}">
        <div class="map-popup-header">
          <span class="map-popup-title">${esc(feed.product || 'IP Camera')}</span>
        </div>
        <div class="map-popup-ip">${esc(feed.ip)}:${esc(feed.port)}</div>
        <div class="map-popup-preview ${isUnavailable ? 'is-unavailable' : ''}" data-preview-box>
          <span class="map-popup-preview-msg">Loading Shodan preview...</span>
          ${isUnavailable ? '<span class="map-unavailable-badge">CAM UNAVAILABLE</span>' : ''}
        </div>
        <div class="map-popup-details">
          <div>📍 ${esc(feed.city || 'Unknown')}, ${esc(feed.country_name || 'Unknown')} (${esc(feed.country_code || 'XX')})</div>
          <div>🏢 ${esc(feed.org || 'Unknown Org')}</div>
          <div>🛡️ Auth: <strong>${esc(feed.auth_status || 'unauthenticated')}</strong></div>
        </div>
        <button class="btn btn-sm btn-primary w-full" id="popup-play-${esc(feed.id)}" style="width:100%;margin-top:6px;">
          ▶ Stream Live
        </button>
      </div>
    `;
  }

  _buildHoverTooltipHtml(feed, previewState = { status: 'loading', url: null }) {
    const esc = window.escapeHtml || (s => String(s ?? ''));
    const product = esc(feed.product || 'IP Camera');
    const ipPort = `${esc(feed.ip)}:${esc(feed.port)}`;
    const loc = `${esc(feed.city || 'Unknown')}, ${esc(feed.country_code || 'XX')}`;
    const isUnavailable = feed.availability_status === 'unavailable';
    let mediaHtml = '';
    if (previewState.status === 'ok' && previewState.url) {
      mediaHtml = `
        <img class="map-preview-img" src="${previewState.url}" alt="${product}">
        <span class="map-preview-badge">SHODAN</span>
      `;
    } else if (previewState.status === 'loading') {
      mediaHtml = `
        <div class="map-preview-empty">
          <div class="overlay-spinner"></div>
          <span>Fetching Shodan preview...</span>
        </div>
      `;
    } else if (previewState.status === 'tor_offline') {
      mediaHtml = `<div class="map-preview-empty"><span>Tor proxy offline (fail-closed)</span></div>`;
    } else if (previewState.status === 'blocked') {
      mediaHtml = `<div class="map-preview-empty"><span>Shodan blocked server IP (403)</span></div>`;
    } else if (previewState.status === 'rate_limited') {
      mediaHtml = `<div class="map-preview-empty"><span>Shodan rate limit reached</span></div>`;
    } else {
      mediaHtml = `<div class="map-preview-empty"><span>No Shodan screenshot cached</span></div>`;
    }
    const unavailableBadge = isUnavailable ? '<span class="map-unavailable-badge">CAM UNAVAILABLE</span>' : '';

    return `
      <div class="map-hover-preview-card">
        <div class="map-preview-media ${isUnavailable ? 'is-unavailable' : ''}">${mediaHtml}${unavailableBadge}</div>
        <div class="map-preview-meta">
          <div class="map-preview-title">${product}</div>
          <div class="map-preview-sub">${ipPort} &bull; ${loc}</div>
        </div>
      </div>
    `;
  }

  handleMarkerHoverStart(marker, feed) {
    if (!this.map || !this.hoverTooltip || !feed) return;
    if (marker.isPopupOpen && marker.isPopupOpen()) return;
    clearTimeout(this.hoverTimer);
    this.hoveredFeedId = feed.id;

    const cached = window.shodanPreview?.getCached(feed);
    const delayMs = cached ? 40 : 130;

    this.hoverTimer = setTimeout(async () => {
      if (this.hoveredFeedId !== feed.id || !this.map) return;
      if (marker.isPopupOpen && marker.isPopupOpen()) return;

      const initialState = cached
        ? { status: cached.status, url: cached.url || null }
        : { status: 'loading', url: null };

      this.hoverTooltip
        .setLatLng(marker.getLatLng())
        .setContent(this._buildHoverTooltipHtml(feed, initialState));
      if (!this.map.hasLayer(this.hoverTooltip)) {
        this.hoverTooltip.addTo(this.map);
      }

      if (!cached && window.shodanPreview) {
        const result = await window.shodanPreview.loadPreview(feed, { priority: true });
        if (this.hoveredFeedId !== feed.id || !this.map || !this.map.hasLayer(this.hoverTooltip)) {
          return;
        }
        this.hoverTooltip.setContent(this._buildHoverTooltipHtml(feed, result));
      }
    }, delayMs);
  }

  handleMarkerHoverEnd(feed = null) {
    if (feed && this.hoveredFeedId && this.hoveredFeedId !== feed.id) {
      return;
    }
    this.hideHoverTooltip();
  }

  hideHoverTooltip() {
    clearTimeout(this.hoverTimer);
    this.hoverTimer = null;
    this.hoveredFeedId = null;
    if (this.map && this.hoverTooltip && this.map.hasLayer(this.hoverTooltip)) {
      this.map.removeLayer(this.hoverTooltip);
    }
  }

  _buildMarker(feed) {
    const marker = L.marker([feed.latitude, feed.longitude], {
      icon: this.createMarkerIcon(feed.risk_level)
    });

    // Lazy popup generated on demand
    marker.bindPopup(() => this.createPopupContent(feed));

    marker.on('mouseover', () => {
      this.handleMarkerHoverStart(marker, feed);
    });

    marker.on('mouseout', () => {
      this.handleMarkerHoverEnd(feed);
    });

    marker.on('popupopen', async (ev) => {
      this.hideHoverTooltip();
      const popupEl = ev?.popup?.getElement?.();
      const btn = popupEl
        ? popupEl.querySelector(`#popup-play-${CSS.escape(feed.id)}`)
        : document.getElementById(`popup-play-${feed.id}`);
      if (btn) {
        btn.addEventListener('click', () => {
          if (this.onSelectFeedCallback) {
            this.onSelectFeedCallback(feed);
          }
        });
      }

      const previewBox = popupEl?.querySelector('[data-preview-box]');
      if (previewBox && window.shodanPreview) {
        const res = await window.shodanPreview.loadPreview(feed, { priority: true });
        if (!popupEl.isConnected) return;
        const isUnavailable = feed.availability_status === 'unavailable';
        previewBox.classList.toggle('is-unavailable', isUnavailable);
        if (res.status === 'ok' && res.url) {
          const img = document.createElement('img');
          img.className = 'map-popup-preview-img';
          img.src = res.url;
          img.alt = feed.product || 'Shodan Preview';
          previewBox.innerHTML = '';
          previewBox.appendChild(img);
          const badge = document.createElement('span');
          badge.className = 'map-preview-badge';
          badge.textContent = 'SHODAN';
          previewBox.appendChild(badge);
        } else {
          const emptyMsg = res.status === 'tor_offline'
            ? 'Tor proxy offline'
            : (res.status === 'blocked'
              ? 'Shodan blocked server IP (403)'
              : (res.status === 'rate_limited' ? 'Shodan rate limit (retry shortly)' : 'No Shodan screenshot cached'));
          previewBox.innerHTML = `<span class="map-popup-preview-msg">${emptyMsg}</span>`;
          previewBox.classList.add('is-empty');
        }
        if (isUnavailable) {
          const unavailBadge = document.createElement('span');
          unavailBadge.className = 'map-unavailable-badge';
          unavailBadge.textContent = 'CAM UNAVAILABLE';
          previewBox.appendChild(unavailBadge);
        }
      }
    });

    marker.on('click', () => {
      this.hideHoverTooltip();
      if (this.onSelectFeedCallback && window.innerWidth > 900) {
        this.onSelectFeedCallback(feed);
      }
    });

    return marker;
  }

  renderMarkers(feeds, totalExpected = null) {
    if (!this.markersGroup) return;
    this.hideHoverTooltip();
    this.markersGroup.clearLayers();
    this.currentBounds = [];
    this.renderedLocationCount = 0;
    this.totalExpectedCount = 0;
    this._pendingAppendChunks = [];
    this.appendMarkers(feeds, totalExpected);
  }

  _flushPendingChunks() {
    if (this._hasOpenPopup || this._isSpiderfied || this._isUserMoving) {
      return;
    }
    if (!this._pendingAppendChunks || this._pendingAppendChunks.length === 0) {
      return;
    }
    const pending = this._pendingAppendChunks.splice(0);
    for (const chunk of pending) {
      this.appendMarkers(chunk.feeds, chunk.totalExpected);
    }
  }

  appendMarkers(feeds, totalExpected = null) {
    if (!this.markersGroup) return;
    const list = Array.isArray(feeds) ? feeds : [];
    if (this._hasOpenPopup || this._isSpiderfied || this._isUserMoving) {
      this._pendingAppendChunks.push({ feeds: list, totalExpected });
      if (totalExpected !== null && totalExpected !== undefined) {
        this.totalExpectedCount = Math.max(this.renderedLocationCount, Number(totalExpected) || 0);
      }
      return;
    }
    const newMarkers = [];

    list.forEach(feed => {
      if (feed.latitude && feed.longitude) {
        this.currentBounds.push([feed.latitude, feed.longitude]);
        newMarkers.push(this._buildMarker(feed));
      }
    });

    if (newMarkers.length > 0) {
      this.markersGroup.addLayers(newMarkers);
      this.renderedLocationCount += newMarkers.length;
    }

    if (totalExpected !== null && totalExpected !== undefined) {
      this.totalExpectedCount = Math.max(this.renderedLocationCount, Number(totalExpected) || 0);
    } else {
      this.totalExpectedCount = Math.max(this.totalExpectedCount, this.renderedLocationCount, list.length);
    }

    const counter = document.getElementById('map-counter');
    if (counter) {
      counter.textContent = `Showing ${this.renderedLocationCount.toLocaleString()} of ${this.totalExpectedCount.toLocaleString()} locations`;
    }
  }

  syncFeedAvailability(feedId, availabilityStatus) {
    if (!feedId || !availabilityStatus) return;
    const isUnavailable = availabilityStatus === 'unavailable';
    const card = document.querySelector(`.map-popup-card[data-feed-id="${CSS.escape(feedId)}"]`);
    if (card) {
      const previewBox = card.querySelector('[data-preview-box]');
      if (previewBox) {
        previewBox.classList.toggle('is-unavailable', isUnavailable);
        let badge = previewBox.querySelector('.map-unavailable-badge');
        if (isUnavailable && !badge) {
          badge = document.createElement('span');
          badge.className = 'map-unavailable-badge';
          badge.textContent = 'CAM UNAVAILABLE';
          previewBox.appendChild(badge);
        } else if (!isUnavailable && badge) {
          badge.remove();
        }
      }
    }
    if (this.hoveredFeedId === feedId && this.hoverTooltip) {
      const tipEl = this.hoverTooltip.getElement?.();
      const mediaEl = tipEl?.querySelector('.map-preview-media');
      if (mediaEl) {
        mediaEl.classList.toggle('is-unavailable', isUnavailable);
        let tipBadge = mediaEl.querySelector('.map-unavailable-badge');
        if (isUnavailable && !tipBadge) {
          tipBadge = document.createElement('span');
          tipBadge.className = 'map-unavailable-badge';
          tipBadge.textContent = 'CAM UNAVAILABLE';
          mediaEl.appendChild(tipBadge);
        } else if (!isUnavailable && tipBadge) {
          tipBadge.remove();
        }
      }
    }
  }

  recenter() {
    if (this.currentBounds && this.currentBounds.length > 0 && this.map) {
      this.map.fitBounds(this.currentBounds, { padding: [40, 40], maxZoom: 12 });
    } else if (this.map) {
      this.map.setView([25, 10], 2);
    }
  }

  panTo(lat, lng, zoom = 8) {
    if (this.map && lat !== null && lng !== null && !isNaN(lat) && !isNaN(lng)) {
      this.map.setView([lat, lng], zoom, { animate: true });
    }
  }

  invalidateSize() {
    setTimeout(() => {
      this.map?.invalidateSize({ pan: false, debounceMoveend: true });
    }, 200);
  }
}

window.worldMap = new WorldMap();
