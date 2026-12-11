"""
OBSTRACTS Connector
"""

import json
import traceback
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from urllib.parse import urljoin

import requests
from pycti import OpenCTIConnectorHelper
from settings import ConnectorSettings

MAX_BACKFILL_DAYS = 60


class ObstractsException(Exception):
    pass


class ObstractsConnector:
    def __init__(self):
        """Read in config variables"""

        self.config = ConnectorSettings()
        self.helper = OpenCTIConnectorHelper(config=self.config.to_helper_config())
        self.base_url = str(self.config.obstracts.base_url).strip("/") + "/"
        self.api_key = self.config.obstracts.api_key.get_secret_value()
        self.import_mode = self.config.obstracts.import_mode
        self.feed_ids = self.config.obstracts.feed_ids

        self.session = requests.Session()
        self.session.headers = {
            "API-KEY": self.api_key,
        }

    def list_feeds(self):
        try:
            feeds = self.retrieve(
                "v1/feeds/",
                list_key="feeds",
                params={
                    "show_only_my_feeds": "true",
                    "include_offline": str(
                        self.config.obstracts.include_offline
                    ).lower(),
                    "include_dormant": str(
                        self.config.obstracts.include_dormant
                    ).lower(),
                },
            )
            return [feed for feed in feeds]
        except Exception as e:
            self.helper.log_error("failed to fetch feeds")
            raise ObstractsException("failed to fetch feeds") from e

    def get_posts_after_last(self, feed, work_id):
        feed_id = feed["id"]
        self.helper.log_info("processing Feed(id={id}, title={title})".format_map(feed))
        run_started = datetime.now(UTC)
        self.current_run_time = run_started.isoformat()
        cutoff = run_started - timedelta(days=MAX_BACKFILL_DAYS)
        checkpoint = (
            self._get_state()["feeds"].get(feed_id, {}).get("latest_post_update_time")
        )
        updated_after = cutoff.isoformat()
        if checkpoint:
            checkpoint_time = datetime.fromisoformat(checkpoint)
            if checkpoint_time.tzinfo is None:
                checkpoint_time = checkpoint_time.replace(tzinfo=UTC)
            if checkpoint_time >= cutoff:
                updated_after = checkpoint_time.isoformat()
        feed_posts = self.retrieve(
            f"v1/feeds/{feed_id}/posts/",
            "posts",
            params=dict(
                updated_after=updated_after,
                sort="datetime_added_ascending",
                job_state="processed",
            ),
        )
        for post in feed_posts:
            self.process_post(feed_id, post, work_id)

    def process_post(self, feed_id, post: dict, work_id, *, bookmark=False):
        post_id = post["id"]
        post_title = post["title"]
        post_name = f"Post(title={repr(post_title)}, id={post_id})"
        self.helper.log_info("Processing " + post_name)
        post_updated = post["datetime_updated"]
        try:
            objects = self.retrieve(
                f"v1/feeds/{feed_id}/posts/{post_id}/objects/",
                list_key="objects",
                params=dict(ignore_embedded_sro="true"),
            )
            if bookmark and not objects:
                return False
            bundle = dict(
                type="bundle",
                id=f"bundle--{post_id}",
                objects=objects,
            )
            self.helper.send_stix2_bundle(json.dumps(bundle), work_id=work_id)
            if not bookmark:
                self.set_feed_state(feed_id, last_updated=post_updated)
            return True
        except Exception:
            self.helper.log_error("could not process post " + post_name)
            return False

    def retrieve(self, path, list_key, params: dict = None):
        params = params or {}
        params.update(page=1, page_size=200)
        objects: list[dict] = []
        total_results_count = 9_000
        while len(objects) < total_results_count:
            resp = self.session.get(urljoin(self.base_url, path), params=params)
            resp.raise_for_status()
            params.update(page=params["page"] + 1)
            data = resp.json()
            total_results_count = data["total_results_count"]
            page = data[list_key]
            if not page and len(objects) < total_results_count:
                raise ObstractsException(f"Incomplete pagination for {path}")
            objects.extend(page)
        self.helper.log_info(
            f"found {len(objects)} {list_key} at {path} with filters: {params}"
        )
        return objects

    def import_bookmarks(self, work_id):
        posts = self.retrieve("v1/bookmarks/", list_key="posts")
        state = self._get_state()
        imported = state.get("bookmarks", {})
        current = {}
        for post in posts:
            feed_id = post["feed_id"]
            if (
                post.get("visible") is False
                or not post.get("feed_subscribed")
                or (self.feed_ids and feed_id not in self.feed_ids)
            ):
                continue
            post_id = post["id"]
            revision = post.get("datetime_updated")
            if not revision:
                self.helper.connector_logger.warning(
                    "Bookmark has no source revision", meta={"post_id": post_id}
                )
                continue
            if imported.get(post_id) == revision or self.process_post(
                feed_id, post, work_id, bookmark=True
            ):
                current[post_id] = revision
            elif post_id in imported:
                current[post_id] = imported[post_id]

        # Drop removed bookmarks so re-bookmarking can trigger an import.
        state["bookmarks"] = current
        self.save_run_state(state)

    def _run_once(self):
        self.helper.log_info("running as scheduled")
        if self.import_mode == "bookmarks":
            with self._run_in_work("Obstracts team bookmarks") as work_id:
                self.import_bookmarks(work_id)
            return
        for feed in self.list_feeds():
            feed_id = feed["id"]
            feed_title = feed["title"]
            if feed_id not in (self.feed_ids or [feed_id]):
                self.helper.log_info(
                    f"skipping feed with id (`{feed_id}`) not in config.obstracts.feed_ids"
                )
                continue
            with self._run_in_work(f"Feed: {feed_title} ({feed_id})") as work_id:
                self.helper.log_info(
                    f"processing Feed(id={feed_id}, title={feed_title})"
                )
                self.get_posts_after_last(feed, work_id)
                self.set_feed_state(feed_id, last_updated=self.current_run_time)
        self.set_feed_state(None, None)

    @contextmanager
    def _run_in_work(self, work_name: str):
        work_id = self.helper.api.work.initiate_work(self.helper.connect_id, work_name)
        message = "[OBSTRACTS] Work done"
        in_error = False
        try:
            yield work_id
        except Exception as e:
            self.helper.log_error(f"work failed: {e}")
            message = "[OBSTRACTS] Work failed - " + traceback.format_exc()
            in_error = True
        finally:
            self.helper.api.work.to_processed(
                work_id=work_id, message=message, in_error=in_error
            )

    def run_once(self):
        with self._run_in_work("Obstracts Connector Run"):
            self._run_once()

    def set_feed_state(self, feed_id, last_updated):
        state = self._get_state()
        if feed_id:
            feed_state: dict = state["feeds"].setdefault(feed_id, {})
            feed_state.update(latest_post_update_time=last_updated)
        self.save_run_state(state)

    def save_run_state(self, state):
        state["last_run"] = datetime.now(UTC).isoformat()
        self.helper.last_run_datetime()
        self.helper.set_state(state)

    def _get_state(self) -> dict:
        state = self.helper.get_state() or {}
        state.setdefault("feeds", {})
        return state

    def run(self):
        self.helper.log_info("Starting Obstracts")
        self.helper.schedule_process(
            message_callback=self.run_once,
            duration_period=self.config.connector.duration_period.total_seconds(),
        )


if __name__ == "__main__":
    try:
        ObstractsConnector().run()
    except BaseException:
        traceback.print_exc()
        exit(1)
