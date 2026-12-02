import fs from 'node:fs/promises';
import path from 'node:path';

export class ScanStorage {
  /**
   * @param {string} [dataDir]
   */
  constructor(dataDir = path.resolve(process.cwd(), '.aegisprobe')) {
    this.dataDir = dataDir;
    this.scansDir = path.join(this.dataDir, 'scans');
  }

  async ensureReady() {
    await fs.mkdir(this.scansDir, { recursive: true });
  }

  /**
   * Persists a scan report to disk.
   * @param {object} report
   */
  async save(report) {
    if (!report || !report.id) {
      throw new Error('Cannot save report without an id.');
    }
    await this.ensureReady();
    const safeId = String(report.id).replace(/[^a-zA-Z0-9_-]/g, '');
    const filePath = path.join(this.scansDir, `${safeId}.json`);
    await fs.writeFile(filePath, JSON.stringify(report, null, 2), 'utf8');
    return filePath;
  }

  /**
   * Retrieves a full scan report by ID.
   * @param {string} id
   */
  async getById(id) {
    const safeId = String(id || '').replace(/[^a-zA-Z0-9_-]/g, '');
    if (!safeId) return null;
    const filePath = path.join(this.scansDir, `${safeId}.json`);
    try {
      const content = await fs.readFile(filePath, 'utf8');
      return JSON.parse(content);
    } catch {
      return null;
    }
  }

  /**
   * Lists saved scans ordered newest first with lightweight summary metadata.
   * @param {number} [limit=50]
   */
  async list(limit = 50) {
    await this.ensureReady();
    const entries = await fs.readdir(this.scansDir, { withFileTypes: true }).catch(() => []);
    const items = [];

    for (const entry of entries) {
      if (!entry.isFile() || !entry.name.endsWith('.json')) continue;
      try {
        const raw = await fs.readFile(path.join(this.scansDir, entry.name), 'utf8');
        const doc = JSON.parse(raw);
        items.push({
          id: doc.id,
          type: doc.type || 'target-scan',
          target: doc.target?.baseUrl || doc.target?.input || doc.rootDir || 'Unknown',
          startedAt: doc.startedAt,
          completedAt: doc.completedAt,
          durationMs: doc.durationMs || 0,
          summary: doc.summary,
        });
      } catch {
        // skip corrupted file
      }
    }

    items.sort((a, b) => Date.parse(b.startedAt || 0) - Date.parse(a.startedAt || 0));
    return items.slice(0, limit);
  }

  /**
   * Deletes a saved scan report by ID.
   * @param {string} id
   */
  async remove(id) {
    const safeId = String(id || '').replace(/[^a-zA-Z0-9_-]/g, '');
    if (!safeId) return false;
    const filePath = path.join(this.scansDir, `${safeId}.json`);
    try {
      await fs.unlink(filePath);
      return true;
    } catch {
      return false;
    }
  }
}
