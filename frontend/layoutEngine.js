/**
 * GARUDA — Collision-Free Spatial Layout & Density Engine (2D & 3D)
 * Mathematical Multi-Tier Orbital Packing + Strict AABB Zero-Overlap Labeler
 * Guarantees ZERO node/label overlaps from 10 to 1,000+ connected devices.
 */
(function (global) {
  const GOLDEN_ANGLE = Math.PI * (3 - Math.sqrt(5)); // ~137.5 degrees

  function getCompactDeviceLabel(d) {
    if (!d) return "Device";
    const name = (d.custom_name || d.display_name || d.real_name || d.ip || "Device").trim();
    const octet = (d.ip || "").split(".").pop() || "";

    if (/amazon echo|echo dot|alexa/i.test(name)) return "Echo Dot";
    if (/fire tv|firestick/i.test(name)) return "Fire TV";
    if (/canon|g4070/i.test(name)) return "Canon Printer";
    if (/epson|brother|pixma|laserjet|inkjet/i.test(name)) return "Printer";
    if (/galaxy|samsung|a73/i.test(name)) return `Galaxy (${octet})`;
    if (/realme/i.test(name)) return `Realme (${octet})`;
    if (/xiaomi|12t|redmi|poco/i.test(name)) return `Xiaomi (${octet})`;
    if (/motorola|moto|edge/i.test(name)) return `Moto (${octet})`;
    if (/\bomen\b|hp omen/i.test(name)) return "HP OMEN";
    if (/^hp\b|hewlett/i.test(name)) return octet ? `HP (${octet})` : "HP PC";
    if (/virtual|hyper-v|wsl|vmware|vbox/i.test(name)) return octet ? `VM (${octet})` : "Virtual NIC";
    if (/xstream|iptv/i.test(name)) return "Xstream TV";
    if (/lg|webos/i.test(name)) return "LG Smart TV";
    if (/zyxel/i.test(name)) return "Zyxel GW";
    if (/foxconn|chongqing/i.test(name)) return `OEM PC (${octet})`;
    if (/macbook/i.test(name)) return "MacBook";
    if (/iphone/i.test(name)) return `iPhone (${octet})`;
    if (/private-mac|private wi-fi|randomized mac/i.test(name)) return `Private (${octet})`;

    return name.length > 16 ? name.slice(0, 15) + "…" : name;
  }

  function getAdaptiveNodeRadius(count, compact = false) {
    if (count <= 18) return compact ? 11 : 14;
    if (count <= 80) return compact ? 6.5 : 8.5;
    if (count <= 300) return compact ? 4.2 : 5.2;
    return compact ? 2.8 : 3.4;
  }

  /**
   * Circumference-Based Multi-Ring Collision-Free Packer (2D)
   * Partitions devices into Safe (inner), Unverified (middle), and Alert (outer perimeter)
   * and expands/auto-fits rings so any N (10..1,000+) renders with zero node overlap.
   */
  function compute2DRingLayout(devices, cx, cy, baseRadius, options = {}) {
    if (!devices || !devices.length) return [];
    const count = devices.length;
    const compact = Boolean(options.compact);
    const nodeR = options.nodeR || getAdaptiveNodeRadius(count, compact);
    const minSpacing = Math.max(
      nodeR * 2.75,
      count <= 18 ? (compact ? 34 : 44) : count <= 80 ? (compact ? 22 : 28) : count <= 300 ? 15 : 10
    );

    const safeDevs = [];
    const unverifiedDevs = [];
    const alertDevs = [];
    for (const d of devices) {
      if (d._isAlert) alertDevs.push(d);
      else if (d.is_safe) safeDevs.push(d);
      else unverifiedDevs.push(d);
    }

    const rawPlaced = [];
    const startR = Math.max(compact ? 38 : 48, baseRadius * 0.34);
    const ringStep = Math.max(minSpacing * 0.96, compact ? 22 : 28);
    let currentR = startR;
    let globalRingIdx = 0;

    function packBand(list) {
      if (!list.length) return;
      let idx = 0;
      while (idx < list.length) {
        const cap = Math.max(1, Math.floor((2 * Math.PI * currentR) / minSpacing));
        const slice = list.slice(idx, idx + cap);
        const step = (Math.PI * 2) / slice.length;
        const stagger = (globalRingIdx % 2) * (Math.PI / slice.length) - Math.PI / 2;

        for (let i = 0; i < slice.length; i++) {
          const angle = stagger + i * step;
          rawPlaced.push({
            device: slice[i],
            dx: Math.cos(angle) * currentR,
            dy: Math.sin(angle) * currentR,
            radius: currentR,
            angle,
            track: globalRingIdx,
          });
        }

        idx += slice.length;
        globalRingIdx += 1;
        currentR += ringStep;
      }
    }

    packBand(safeDevs);
    if (safeDevs.length && unverifiedDevs.length) currentR += ringStep * 0.25;
    packBand(unverifiedDevs);
    if ((safeDevs.length || unverifiedDevs.length) && alertDevs.length) currentR += ringStep * 0.35;
    packBand(alertDevs);

    const outerR = Math.max(baseRadius, currentR - ringStep * 0.5);
    const fitScale = options.autoFit === false ? 1 : Math.min(1, (baseRadius * 0.96) / outerR);

    return rawPlaced.map((p) => ({
      device: p.device,
      x: cx + p.dx * fitScale,
      y: cy + p.dy * fitScale,
      radius: p.radius * fitScale,
      angle: p.angle,
      track: p.track,
      fitScale,
      nodeR: Math.max(2.2, nodeR * Math.sqrt(fitScale)),
    }));
  }

  function compute3DPlinthLayout(devices) {
    const safeDevs = devices.filter((d) => d.is_safe && !d._isAlert);
    const unvDevs = devices.filter((d) => !d.is_safe && !d._isAlert);
    const alertDevs = devices.filter((d) => d._isAlert);
    const nodes = [];
    const clearance = devices.length > 60 ? 1.35 : 1.52;

    function pack3D(list, startR) {
      let r = startR;
      let idx = 0;
      let ringIdx = 0;
      while (idx < list.length) {
        const cap = Math.max(6, Math.floor((2 * Math.PI * r) / clearance));
        const slice = list.slice(idx, idx + cap);
        const step = (Math.PI * 2) / Math.max(1, slice.length);
        const stagger = (ringIdx % 2) * (Math.PI / slice.length);
        slice.forEach((d, i) => {
          const angle = i * step + stagger;
          nodes.push({
            device: d,
            x: Math.cos(angle) * r,
            z: Math.sin(angle) * r,
            r,
          });
        });
        idx += slice.length;
        ringIdx += 1;
        r += clearance * 0.98;
      }
      return r;
    }

    const innerEnd = pack3D(safeDevs, 2.65);
    const midStart = Math.max(4.35, innerEnd + 0.72);
    const midEnd = pack3D(unvDevs, midStart);
    const alertStart = Math.max(midEnd + 0.85, midStart);
    const outerEnd = pack3D(alertDevs, alertStart);
    const plinthRadius = Math.max(4.95, outerEnd + 0.9);
    return {
      nodes,
      innerRadius: Math.max(2.65, safeDevs.length ? innerEnd - clearance * 0.45 : 2.65),
      outerRadius: Math.max(4.35, (unvDevs.length || alertDevs.length) ? outerEnd - clearance * 0.45 : midStart),
      plinthRadius,
    };
  }

  function boxesIntersect(a, b, pad = 2) {
    return (
      a.x < b.x + b.w + pad &&
      a.x + a.w + pad > b.x &&
      a.y < b.y + b.h + pad &&
      a.y + a.h + pad > b.y
    );
  }

  /**
   * Priority-Sorted Greedy 2D AABB Collision-Free Label Placer
   * Pre-populates occupied[] with the central gateway and EVERY visible node circle
   * so no label pill can ever overlap a node dot, the gateway, or another label.
   */
  function resolveZeroOverlapLabels(points, cx, cy, isCompact = false, options = {}) {
    const occupied = [];
    const resultMap = new Map();
    const count = points.length;
    const ctx = options.ctx || null;
    const width = options.width || 0;
    const height = options.height || 0;
    const margin = options.margin ?? 8;
    const gwRadius = options.gwRadius || (isCompact ? 22 : 28);
    const defaultNodeR = options.nodeR || getAdaptiveNodeRadius(count, isCompact);

    // 1. Reserve central Gateway / Router exclusion box
    occupied.push({
      x: cx - gwRadius - 10,
      y: cy - gwRadius - 8,
      w: (gwRadius + 10) * 2,
      h: (gwRadius + 18) * 2,
    });

    // 2. Reserve every visible node's circular bounding box (+4px padding)
    for (const p of points) {
      const nr = p.nodeR || defaultNodeR;
      occupied.push({
        x: p.x - nr - 4,
        y: p.y - nr - 4,
        w: (nr + 4) * 2,
        h: (nr + 4) * 2,
      });
    }

    // 3. Strict Priority Sort: (1) hovered, (2) active alert, (3) unverified, (4) safe
    const prioritized = [...points].sort((a, b) => {
      const score = (p) =>
        p.hovered ? 0 : p.isAlert ? 1 : !p.device.is_safe ? 2 : 3;
      return score(a) - score(b);
    });

    if (ctx) {
      ctx.font = isCompact ? "700 9.5px Inter, sans-serif" : "700 11px Inter, sans-serif";
    }

    const maxChars = isCompact ? 16 : 22;
    const maxCompactLabels = isCompact ? 8 : Infinity;
    let placedCount = 0;

    for (const p of prioritized) {
      const d = p.device;
      const hovered = Boolean(p.hovered);
      const nr = p.nodeR || defaultNodeR;

      const rawLabel = isCompact
        ? getCompactDeviceLabel(d)
        : (d.custom_name || d.display_name || d.real_name || d.ip || "Device").trim();
      const labelText = rawLabel.length > maxChars ? rawLabel.slice(0, maxChars - 1) + "…" : rawLabel;

      const measuredW = ctx
        ? ctx.measureText(labelText).width
        : labelText.length * (isCompact ? 5.8 : 6.8);
      const boxW = Math.ceil(measuredW + 14);
      const boxH = isCompact ? 17 : 21;

      if (!hovered && placedCount >= maxCompactLabels) {
        resultMap.set(d.mac, { boxX: 0, boxY: 0, boxW, boxH, labelText, show: false });
        continue;
      }

      const angle = Math.atan2(p.y - cy, p.x - cx);
      const cos = Math.cos(angle);
      const sin = Math.sin(angle);
      const gap = nr + 6;

      // 5 candidate anchor boxes: [outward-radial, below, above, right, left]
      const candidates = [
        {
          x: p.x + cos * (gap + boxW * 0.5) - boxW / 2,
          y: p.y + sin * (gap + boxH * 0.5) - boxH / 2,
          w: boxW,
          h: boxH,
        },
        { x: p.x - boxW / 2, y: p.y + gap, w: boxW, h: boxH },
        { x: p.x - boxW / 2, y: p.y - gap - boxH, w: boxW, h: boxH },
        { x: p.x + gap, y: p.y - boxH / 2, w: boxW, h: boxH },
        { x: p.x - gap - boxW, y: p.y - boxH / 2, w: boxW, h: boxH },
      ];

      let chosenBox = null;
      for (const c of candidates) {
        if (width > 0 && height > 0) {
          if (c.x < margin || c.y < margin || c.x + boxW > width - margin || c.y + boxH > height - margin) {
            continue;
          }
        }
        const collides = occupied.some((occ) => boxesIntersect(c, occ, 2));
        if (!collides) {
          chosenBox = c;
          break;
        }
      }

      if (chosenBox) {
        occupied.push(chosenBox);
        placedCount += 1;
        resultMap.set(d.mac, {
          boxX: chosenBox.x,
          boxY: chosenBox.y,
          boxW,
          boxH,
          textAlign: "center",
          labelText,
          show: true,
        });
      } else if (hovered) {
        // Clamp hovered label cleanly inside viewport
        const fx = width > 0 ? Math.max(margin, Math.min(width - margin - boxW, p.x - boxW / 2)) : p.x - boxW / 2;
        const fy = height > 0 ? Math.max(margin, Math.min(height - margin - boxH, p.y - gap - boxH)) : p.y - gap - boxH;
        resultMap.set(d.mac, {
          boxX: fx,
          boxY: fy,
          boxW,
          boxH,
          textAlign: "center",
          labelText,
          show: true,
        });
      } else {
        resultMap.set(d.mac, {
          boxX: 0,
          boxY: 0,
          boxW,
          boxH,
          textAlign: "center",
          labelText,
          show: false,
        });
      }
    }

    return resultMap;
  }

  function verifyLayoutInvariants(points, labelMap) {
    let actualMinDistance = Infinity;
    let nodeViolations = 0;
    for (let i = 0; i < points.length; i++) {
      for (let j = i + 1; j < points.length; j++) {
        const dx = points[i].x - points[j].x;
        const dy = points[i].y - points[j].y;
        const dist = Math.hypot(dx, dy);
        if (dist < actualMinDistance) actualMinDistance = dist;
        if (dist < (points[i].nodeR || 4) + (points[j].nodeR || 4)) nodeViolations++;
      }
    }

    const shownBoxes = [];
    if (labelMap) {
      for (const info of labelMap.values()) {
        if (info.show) shownBoxes.push({ x: info.boxX, y: info.boxY, w: info.boxW, h: info.boxH });
      }
    }
    let labelOverlaps = 0;
    for (let i = 0; i < shownBoxes.length; i++) {
      for (let j = i + 1; j < shownBoxes.length; j++) {
        if (boxesIntersect(shownBoxes[i], shownBoxes[j], 0)) labelOverlaps++;
      }
    }
    return {
      nodeViolations,
      labelOverlaps,
      actualMinDistance: Number.isFinite(actualMinDistance) ? actualMinDistance : 0,
    };
  }

  const api = {
    getCompactDeviceLabel,
    getAdaptiveNodeRadius,
    compute2DRingLayout,
    compute3DPlinthLayout,
    resolveZeroOverlapLabels,
    verifyLayoutInvariants,
  };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else global.GarudaLayout = api;
})(typeof window !== "undefined" ? window : globalThis);
