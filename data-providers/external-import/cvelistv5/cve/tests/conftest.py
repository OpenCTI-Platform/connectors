from pathlib import Path

from dotenv import load_dotenv

# Settings for the integration tests can be kept in a git-ignored `.env` file
# next to pyproject.toml (copy `.env.sample`). Variables already set in the
# environment win over the file. The source is public: there is no credential,
# hence no credentials fixture.
load_dotenv(Path(__file__).parent.parent / ".env", override=False)
