import sys
import traceback

from connector import ConnectorSettings, UnpacMeConnector
from connectors_sdk.settings.exceptions import ConfigValidationError
from pycti import OpenCTIConnectorHelper
from pydantic import ValidationError

if __name__ == "__main__":
    try:
        config = ConnectorSettings()
        helper = OpenCTIConnectorHelper(config=config.to_helper_config())
        connector = UnpacMeConnector(config=config, helper=helper)
        connector.start()
    except ConfigValidationError as e:
        # The chained pydantic error embeds the raw input (tokens, API keys):
        # print only the field locations and messages.
        print(f"{e}", file=sys.stderr)
        if isinstance(e.__cause__, ValidationError):
            for error in e.__cause__.errors(include_input=False, include_url=False):
                location = ".".join(str(part) for part in error["loc"])
                print(f"  {location}: {error['msg']}", file=sys.stderr)
        exit(1)
    except Exception:
        traceback.print_exc()
        exit(1)
