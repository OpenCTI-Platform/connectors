"""Read the Athar repository on GitHub."""

from athar_client.rules import RuleSet
from connectors_sdk import BaseClientApi

REPOSITORY = "Athar-HQ/Athar"


class _GitHubApi(BaseClientApi):
    @property
    def session_headers(self) -> dict[str, str]:
        return {"User-Agent": "opencti-connector-athar"}


class AtharClient:
    """Resolve a git reference and download the rules of a commit."""

    def __init__(self) -> None:
        self._api = _GitHubApi("https://api.github.com")
        self._archives = _GitHubApi("https://codeload.github.com")

    def resolve_commit(self, git_ref: str) -> str:
        """Return the commit SHA a branch, tag or SHA points to."""
        return self._api._get(f"/repos/{REPOSITORY}/commits/{git_ref}")["sha"]

    def get_rules(self, commit: str) -> RuleSet:
        """Download the archive of a commit and read its rules."""
        content = self._archives._get(f"/{REPOSITORY}/tar.gz/{commit}")
        return RuleSet.from_tarball(content)
