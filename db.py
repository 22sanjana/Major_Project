import os
from pymongo import MongoClient
from bson.objectid import ObjectId

MONGO_URI = os.getenv("MONGO_URI", os.getenv("MONGODB_URI", "mongodb://localhost:27017/sbom_secure"))

class MemoryCollection:
    def __init__(self):
        self.docs = []

    def insert_one(self, doc):
        doc_copy = dict(doc)
        if "_id" not in doc_copy:
            doc_copy["_id"] = ObjectId()
        self.docs.insert(0, doc_copy)
        class Result:
            inserted_id = doc_copy["_id"]
        return Result()

    def find(self):
        docs_copy = [dict(d) for d in self.docs]
        class Cursor:
            def __init__(self, items):
                self.items = items
            def sort(self, key, direction=-1):
                return self
            def __iter__(self):
                return iter(self.items)
        return Cursor(docs_copy)

    def find_one(self, query):
        for d in self.docs:
            if "_id" in query and str(d.get("_id")) == str(query["_id"]):
                return dict(d)
            if "id" in query and str(d.get("id")) == str(query["id"]):
                return dict(d)
        return None

class MemoryDB:
    def __init__(self):
        self.analyses = MemoryCollection()

try:
    client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=1000)
    client.server_info()
    db = client.get_database("sbom_secure")
except Exception:
    db = MemoryDB()

def get_db():
    return db
