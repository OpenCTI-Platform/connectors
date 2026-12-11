import os
import sys

# Let test files import "src.connector" the same way `__main__.py` does.
sys.path.append(os.path.join(os.path.dirname(__file__), ".."))
