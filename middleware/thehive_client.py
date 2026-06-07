"""TheHive v5 REST API wrapper.

All TheHive API calls must go through this module — never call
TheHive directly from app.py.

Auth: API key via 'Authorization: Bearer <api_key>' header.
"""

import logging
import os
from typing import Any, Optional

import requests
from dotenv import load_dotenv

load_dotenv()

logger = logging.getLogger(__name__)


class TheHiveClient:
    """Client for the TheHive v5 REST API."""

    def __init__(
        self,
        base_url: str = None,
        api_key: str = None,
        timeout: int = 10,
    ):
        self.base_url = (base_url or os.getenv("THEHIVE_URL", "http://localhost:9000")).rstrip("/")
        self.api_key = api_key or os.getenv("THEHIVE_API_KEY", "")
        self.timeout = timeout
        self._session = requests.Session()
        self._session.headers.update({
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        })

    def _url(self, path: str) -> str:
        return f"{self.base_url}{path}"

    def get(self, path: str, **kwargs) -> Optional[dict]:
        """GET request, returns JSON dict or None on failure."""
        try:
            resp = self._session.get(self._url(path), timeout=self.timeout, **kwargs)
            resp.raise_for_status()
            return resp.json()
        except requests.RequestException as e:
            logger.error("TheHive GET %s failed: %s", path, e)
            return None

    def post(self, path: str, json: dict = None, **kwargs) -> Optional[dict]:
        """POST request, returns JSON dict or None on failure."""
        try:
            resp = self._session.post(
                self._url(path), json=json, timeout=self.timeout, **kwargs
            )
            resp.raise_for_status()
            return resp.json()
        except requests.RequestException as e:
            logger.error("TheHive POST %s failed: %s", path, e)
            return None

    # ── Case operations ─────────────────────────────────────────

    def get_case(self, case_id: str) -> Optional[dict]:
        """Fetch a case by ID.

        GET /api/v1/case/{id}
        """
        return self.get(f"/api/v1/case/{case_id}")

    def add_case_observation(
        self,
        case_id: str,
        title: str,
        description: str,
        data: dict = None,
    ) -> Optional[dict]:
        """Add a custom field observation (blast report) to a case.

        POST /api/v1/case/{id}/customField
        """
        payload = {
            "title": title,
            "description": description,
        }
        if data:
            payload["data"] = data
        return self.post(f"/api/v1/case/{case_id}/customField", json=payload)

    def create_case_task(self, case_id: str, title: str) -> Optional[dict]:
        """Create a task on a case.

        POST /api/v1/case/{id}/task
        """
        return self.post(
            f"/api/v1/case/{case_id}/task",
            json={"title": title, "status": "Waiting"},
        )

    def update_case(self, case_id: str, fields: dict) -> Optional[dict]:
        """Update case fields.

        PATCH /api/v1/case/{id}
        """
        try:
            resp = self._session.patch(
                self._url(f"/api/v1/case/{case_id}"),
                json=fields,
                timeout=self.timeout,
            )
            resp.raise_for_status()
            return resp.json()
        except requests.RequestException as e:
            logger.error("TheHive PATCH /case/%s failed: %s", case_id, e)
            return None
