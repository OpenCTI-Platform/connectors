import sys
import traceback

from connector import FirstEPSSConnector
from deprecation_notice import warn_deprecated

if __name__ == "__main__":
    warn_deprecated()
    try:
        connector = FirstEPSSConnector()
        connector.run()
    except Exception as e:
        print(e)
        traceback.print_exc()
        sys.exit(1)
