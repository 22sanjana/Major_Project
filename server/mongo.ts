import { MongoClient, Db, Collection } from 'mongodb';
import { ScanAnalysisRecord } from './types.js';

const MONGO_URI =
  process.env.MONGODB_URI ||
  process.env.MONGO_URI ||
  'mongodb://localhost:27017/sbom_secure';
const DB_NAME = process.env.MONGODB_DB || 'sbom_secure';
const COLLECTION_NAME = process.env.MONGODB_COLLECTION || 'analyses';

// In-memory fallback repository when MongoDB server is not reachable
class InMemoryDatabase {
  private records: ScanAnalysisRecord[] = [];

  insert(record: ScanAnalysisRecord): ScanAnalysisRecord {
    this.records.unshift(record);
    // Keep last 100 scans in memory
    if (this.records.length > 100) {
      this.records.pop();
    }
    return record;
  }

  findAll(): ScanAnalysisRecord[] {
    return [...this.records];
  }

  findById(id: string): ScanAnalysisRecord | null {
    return this.records.find((r) => r.id === id) || null;
  }
}

const memoryDb = new InMemoryDatabase();

let mongoClient: MongoClient | null = null;
let mongoDb: Db | null = null;
let isMongoConnected = false;

async function initMongoDB(): Promise<void> {
  if (isMongoConnected && mongoDb) return;

  try {
    mongoClient = new MongoClient(MONGO_URI, {
      serverSelectionTimeoutMS: 2000,
      connectTimeoutMS: 2000,
    });
    await mongoClient.connect();
    mongoDb = mongoClient.db(DB_NAME);
    isMongoConnected = true;
    console.log(`[Persistence] Connected to MongoDB database: ${DB_NAME}`);
  } catch (err: any) {
    isMongoConnected = false;
    mongoDb = null;
    console.log(`[Persistence] MongoDB not reachable (${err.message}). Using in-memory persistent storage fallback.`);
  }
}

// Initial connection attempt in background
initMongoDB().catch(() => {});

export async function saveAnalysisRecord(record: ScanAnalysisRecord): Promise<ScanAnalysisRecord> {
  // Always write to in-memory store so it is immediately accessible
  memoryDb.insert(record);

  if (isMongoConnected && mongoDb) {
    try {
      const col = mongoDb.collection<ScanAnalysisRecord>(COLLECTION_NAME);
      await col.insertOne({ ...record, _id: record.id } as any);
    } catch (err: any) {
      console.warn(`[Persistence] Failed saving to MongoDB (${err.message}), kept in in-memory fallback.`);
    }
  }

  return record;
}

export async function getRecentAnalyses(): Promise<ScanAnalysisRecord[]> {
  if (isMongoConnected && mongoDb) {
    try {
      const col = mongoDb.collection<ScanAnalysisRecord>(COLLECTION_NAME);
      const docs = await col.find().sort({ timestamp: -1 }).limit(50).toArray();
      if (docs.length > 0) {
        return docs.map((d: any) => ({
          ...d,
          id: d._id ? String(d._id) : d.id,
        }));
      }
    } catch (err) {
      console.warn('Error reading from MongoDB, returning in-memory:', err);
    }
  }

  return memoryDb.findAll();
}

export async function getAnalysisById(id: string): Promise<ScanAnalysisRecord | null> {
  if (isMongoConnected && mongoDb) {
    try {
      const col = mongoDb.collection<ScanAnalysisRecord>(COLLECTION_NAME);
      const doc = await col.findOne({ $or: [{ id }, { _id: id as any }] });
      if (doc) {
        return {
          ...doc,
          id: (doc as any)._id ? String((doc as any)._id) : doc.id,
        };
      }
    } catch (err) {
      console.warn(`Error finding by id in MongoDB (${id}):`, err);
    }
  }

  return memoryDb.findById(id);
}

export function isDatabaseReady(): { connectedToMongo: boolean; storageType: 'mongodb' | 'memory' } {
  return {
    connectedToMongo: isMongoConnected,
    storageType: isMongoConnected ? 'mongodb' : 'memory',
  };
}
