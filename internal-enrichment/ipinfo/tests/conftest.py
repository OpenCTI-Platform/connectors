import os
import sys

# Let test files import "src" the same way `python -m src` does.
sys.path.append(os.path.join(os.path.dirname(__file__), ".."))
