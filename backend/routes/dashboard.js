/**
 * Read-only dashboard API. Authentication is the global /api gate.
 * Handlers never write intelligence.
 */

import { METRICS, DASHBOARD_CONTRACT_VERSION } from '../lib/dashboard/contract.js';
import {
  loadAttention,
  loadEvidence,
  loadOverview,
  loadSources,
  loadTopics
} from '../lib/dashboard/service.js';

function send(res, result) {
  if (!result?.ok && result?.status) {
    return res.status(result.status).json({ message: result.message || 'Invalid dashboard request' });
  }
  return res.json(result);
}

export function registerDashboardRoutes(app, pool) {
  app.get('/api/dashboard/attention', async (_req, res) => {
    try {
      send(res, await loadAttention(pool));
    } catch (err) {
      res.status(500).json({ message: 'Dashboard attention failed', detail: err.message });
    }
  });

  app.get('/api/dashboard/overview', async (req, res) => {
    try {
      send(res, await loadOverview(pool, req.query || {}));
    } catch (err) {
      res.status(500).json({ message: 'Dashboard overview failed', detail: err.message });
    }
  });

  app.get('/api/dashboard/topics', async (req, res) => {
    try {
      send(res, await loadTopics(pool, req.query || {}));
    } catch (err) {
      res.status(500).json({ message: 'Dashboard topics failed', detail: err.message });
    }
  });

  app.get('/api/dashboard/sources', async (req, res) => {
    try {
      send(res, await loadSources(pool, req.query || {}));
    } catch (err) {
      res.status(500).json({ message: 'Dashboard sources failed', detail: err.message });
    }
  });

  app.get('/api/dashboard/evidence', async (req, res) => {
    try {
      send(res, await loadEvidence(pool, req.query || {}));
    } catch (err) {
      res.status(500).json({ message: 'Dashboard evidence failed', detail: err.message });
    }
  });

  app.get('/api/dashboard/contracts', (_req, res) => {
    res.json({ contract_version: DASHBOARD_CONTRACT_VERSION, metrics: METRICS });
  });
}
