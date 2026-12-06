"""Allow ``python -m llm_log_scrub``."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
