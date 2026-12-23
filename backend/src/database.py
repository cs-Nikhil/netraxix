import os
from urllib.parse import urlparse
from pymongo import MongoClient, ASCENDING, DESCENDING
from pymongo.errors import PyMongoError
from dotenv import load_dotenv


def _resolve_mongo_uri() -> str:
    uri = (os.getenv("MONGODB_URI") or os.getenv("MONGO_URI") or "").strip()
    if not uri:
        raise RuntimeError(
            "MongoDB connection string is not configured. Set MONGODB_URI (or MONGO_URI) in your backend environment."
        )
    if "<DB_USERNAME>" in uri or "<NEW_PASSWORD>" in uri or "<DATABASE_NAME>" in uri:
        raise RuntimeError(
            "MongoDB connection string still contains placeholder tokens. Replace them in your backend environment."
        )
    return uri


def _resolve_db_name(uri: str) -> str:
    explicit = (os.getenv("MONGO_DB_NAME") or "").strip()
    if explicit:
        return explicit
    parsed_path = (urlparse(uri).path or "").lstrip("/").split("/")[0].strip()
    return parsed_path or "ids_project"


class Database:
    def __init__(self):
        env_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".env"))
        load_dotenv(env_path)
        self.uri = _resolve_mongo_uri()
        self.db_name = _resolve_db_name(self.uri)
        timeout_ms = int(os.getenv("MONGO_TIMEOUT_MS", "10000"))

        self.client = MongoClient(self.uri, serverSelectionTimeoutMS=timeout_ms)
        self.db = self.client[self.db_name]

        # Collections
        self.events = self.db['network_events']
        self.behavior = self.db['behavior_analysis']
        self.alerts = self.db['alerts']
        self.baselines = self.db['host_baselines']

        try:
            self._setup_indexes()
        except PyMongoError as exc:
            # Never include the URI or credentials in error messages.
            raise RuntimeError(
                f"Failed to connect to MongoDB database '{self.db_name}' ({type(exc).__name__}). "
                "Verify network access, credentials, and MONGO_URI/MONGODB_URI configuration."
            ) from None

    def verify_connection(self) -> dict:
        """Ping MongoDB and return non-sensitive connection metadata."""
        self.client.admin.command("ping")
        collections = sorted(self.db.list_collection_names())
        return {
            "database": self.db_name,
            "collections": collections,
            "counts": {name: self.db[name].estimated_document_count() for name in collections},
        }

    def close(self) -> None:
        """Close the shared MongoClient cleanly during application shutdown."""
        if getattr(self, "client", None) is not None:
            self.client.close()

    def _setup_indexes(self):
        """Creates appropriate indexes for frequently queried fields."""
        # network_events indexes
        self.events.create_index([("Timestamp", ASCENDING)])
        self.events.create_index([("Source_IP", ASCENDING)])
        self.events.create_index([("Destination_IP", ASCENDING)])
        self.events.create_index([("Timestamp", ASCENDING), ("Source_IP", ASCENDING)])
        
        # alerts indexes
        self.alerts.create_index([("Event_Timestamp", DESCENDING)])
        self.alerts.create_index([("Source_IP", ASCENDING)])
        self.alerts.create_index([("Risk_Level", ASCENDING)])
        self.alerts.create_index([("Alert_Type", ASCENDING)])
        self.alerts.create_index([("Alert_ID", ASCENDING)])

    def clear_all(self):
        """Drops collections for a fresh pipeline run."""
        self.events.drop()
        self.behavior.drop()
        self.alerts.drop()
        self.baselines.drop()
        self._setup_indexes()

    def insert_events_bulk(self, records):
        if records:
            self.events.insert_many(records)
            
    def insert_alerts_bulk(self, alerts):
        if alerts:
            self.alerts.insert_many(alerts)
            
    def insert_baselines(self, baseline_docs):
        if baseline_docs:
            self.baselines.insert_many(baseline_docs)

    # --- Query Methods for Dashboard ---
    
    def get_total_events_count(self):
        return self.events.count_documents({})
        
    def get_normal_events_count(self):
        """Legacy KPI counter reading ground-truth dataset `Label == 'Normal'`."""
        return self.events.count_documents({"Label": "Normal"})
        
    def get_anomalies_count(self):
        """Legacy KPI counter reading ground-truth dataset `Label != 'Normal'`."""
        return self.events.count_documents({"Label": {"$ne": "Normal"}})

    def get_ground_truth_counts(self):
        """Return explicit ground-truth dataset label counts from `network_events`."""
        return {
            "total_events": self.get_total_events_count(),
            "normal_label_events": self.events.count_documents({"Label": "Normal"}),
            "anomaly_label_events": self.events.count_documents({"Label": "Anomaly"}),
            "lateral_movement_label_events": self.events.count_documents({"Label": "Potential_Lateral_Movement"}),
        }

    def get_prediction_counts(self):
        """Return detection-engine prediction/alert counts strictly from generated `alerts`."""
        return {
            "total_alerts": self.get_alerts_count(),
            "ml_flagged_alerts": self.get_alerts_count({"Anomaly_Score": True}),
            "behavioral_anomaly_alerts": self.get_alerts_count({"Alert_Type": "Behavioral Anomaly"}),
            "potential_lateral_movement_alerts": self.get_alerts_count({"Alert_Type": "Potential Lateral Movement"}),
            "low_risk_alerts": self.get_alerts_count({"Risk_Level": "LOW"}),
            "medium_risk_alerts": self.get_alerts_count({"Risk_Level": "MEDIUM"}),
            "high_risk_alerts": self.get_alerts_count({"Risk_Level": "HIGH"}),
            "critical_risk_alerts": self.get_alerts_count({"Risk_Level": "CRITICAL"}),
        }

    def get_alerts_count(self, filters=None):
        filters = filters or {}
        return self.alerts.count_documents(filters)
        
    def get_alerts(self, filters=None, limit=1000, skip=0):
        filters = filters or {}
        return list(self.alerts.find(filters, {"_id": 0}).sort("Event_Timestamp", DESCENDING).skip(skip).limit(limit))
        
    def get_alert_by_id(self, alert_id):
        return self.alerts.find_one({"Alert_ID": alert_id}, {"_id": 0})
        
    def get_top_suspicious_ips(self, limit=10):
        pipeline = [
            {"$group": {"_id": "$Source_IP", "Alert_Count": {"$sum": 1}, "Max_Risk": {"$max": "$Risk_Score"}}},
            {"$sort": {"Max_Risk": DESCENDING, "Alert_Count": DESCENDING}},
            {"$limit": limit}
        ]
        return list(self.alerts.aggregate(pipeline))

    def get_risk_distribution(self):
        pipeline = [
            {"$group": {"_id": "$Risk_Level", "count": {"$sum": 1}}}
        ]
        return list(self.alerts.aggregate(pipeline))

    def get_destination_analysis(self, limit=15):
        pipeline = [
            {"$group": {"_id": "$Destination_IP", "count": {"$sum": 1}}},
            {"$sort": {"count": DESCENDING}},
            {"$limit": limit}
        ]
        return list(self.events.aggregate(pipeline))

    def get_protocol_distribution(self):
        pipeline = [
            {"$group": {"_id": "$Protocol", "count": {"$sum": 1}}}
        ]
        return list(self.events.aggregate(pipeline))

    def get_port_distribution(self, limit=10):
        pipeline = [
            {"$group": {"_id": "$Destination_Port", "count": {"$sum": 1}}},
            {"$sort": {"count": DESCENDING}},
            {"$limit": limit}
        ]
        return list(self.events.aggregate(pipeline))

    def get_synchronized_timeline(self, resolution="hourly"):
        """
        Synchronizes timeline buckets so Network Events and Security Alerts
        align on the exact same timestamps across the entire dataset.
        resolution: 'hourly' (YYYY-MM-DD HH) or 'daily' (YYYY-MM-DD)
        """
        substr_len = 13 if resolution == "hourly" else 10

        event_pipe = [
            {"$project": {"time_bucket": {"$substr": ["$Timestamp", 0, substr_len]}}},
            {"$group": {"_id": "$time_bucket", "count": {"$sum": 1}}},
            {"$sort": {"_id": 1}}
        ]
        event_counts = {doc['_id']: doc['count'] for doc in self.events.aggregate(event_pipe)}

        alert_pipe = [
            {"$project": {"time_bucket": {"$substr": ["$Event_Timestamp", 0, substr_len]}}},
            {"$group": {"_id": "$time_bucket", "count": {"$sum": 1}}},
            {"$sort": {"_id": 1}}
        ]
        alert_counts = {doc['_id']: doc['count'] for doc in self.alerts.aggregate(alert_pipe)}

        all_buckets = sorted(set(event_counts.keys()).union(set(alert_counts.keys())))

        timeline = []
        event_timeline = []
        alert_timeline = []

        for bucket in all_buckets:
            n_events = event_counts.get(bucket, 0)
            n_alerts = alert_counts.get(bucket, 0)
            timeline.append({
                "timestamp": bucket,
                "network_events": n_events,
                "security_alerts": n_alerts
            })
            event_timeline.append({"_id": bucket, "count": n_events})
            alert_timeline.append({"_id": bucket, "count": n_alerts})

        return {
            "resolution": resolution,
            "total_buckets": len(all_buckets),
            "timeline": timeline,
            "event_timeline": event_timeline,
            "alert_timeline": alert_timeline
        }

    def get_event_timeline(self, limit=None):
        pipeline = [
            {
                "$project": {
                    "hour": {"$substr": ["$Timestamp", 0, 13]}
                }
            },
            {
                "$group": {
                    "_id": "$hour",
                    "count": {"$sum": 1}
                }
            },
            {"$sort": {"_id": 1}}
        ]
        if limit:
            pipeline.append({"$limit": limit})
        return list(self.events.aggregate(pipeline))

    def get_alert_timeline(self, limit=None):
        pipeline = [
            {
                "$project": {
                    "hour": {"$substr": ["$Event_Timestamp", 0, 13]}
                }
            },
            {
                "$group": {
                    "_id": "$hour",
                    "count": {"$sum": 1}
                }
            },
            {"$sort": {"_id": 1}}
        ]
        if limit:
            pipeline.append({"$limit": limit})
        return list(self.alerts.aggregate(pipeline))

    def get_events_sample(self, limit=5000):
        # Used for drawing network communication graphs
        return list(self.events.find({}, {"_id": 0, "Source_IP": 1, "Destination_IP": 1, "Destination_Port": 1, "Protocol": 1, "Timestamp": 1}).sort("Timestamp", DESCENDING).limit(limit))
