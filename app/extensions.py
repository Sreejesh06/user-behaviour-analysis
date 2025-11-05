from __future__ import annotations

from typing import Optional

from flask import current_app
from pymongo import MongoClient


class Mongo:
	"""Simple wrapper around a shared MongoDB client."""

	def __init__(self) -> None:
		self._client: Optional[MongoClient] = None
		self._db_name: Optional[str] = None

	def init_app(self, app) -> None:  # type: ignore[override]
		uri = app.config.get("MONGO_URI")
		if not uri:
			raise RuntimeError("MONGO_URI must be configured for MongoDB access")

		timeout_ms = app.config.get("MONGO_SERVER_SELECTION_TIMEOUT_MS", 5000)
		self._client = MongoClient(uri, serverSelectionTimeoutMS=timeout_ms)
		self._db_name = app.config.get("MONGO_DB_NAME")
		if not self._db_name:
			raise RuntimeError("MONGO_DB_NAME must be configured for MongoDB access")

		try:
			self._client.admin.command("ping")
		except Exception as exc:  # pragma: no cover - connection test
			raise RuntimeError(f"Unable to connect to MongoDB: {exc}") from exc

		app.extensions["mongo"] = self

	@property
	def client(self) -> MongoClient:
		if not self._client:
			raise RuntimeError("Mongo client is not initialised")
		return self._client

	def get_db(self):
		if not self._db_name:
			raise RuntimeError("Mongo database name is not set")
		return self.client[self._db_name]


mongo = Mongo()


def get_db():
	"""Return the active MongoDB database for the current app."""
	app = current_app._get_current_object()
	extension: Mongo = app.extensions.get("mongo")
	if not extension:
		raise RuntimeError("Mongo extension not initialised on this application")
	return extension.get_db()
