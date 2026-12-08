"""`python -m mybroker verify audit.jsonl` is the same as `python -m mybroker.audit verify audit.jsonl`."""
import sys

from .audit import main

sys.exit(main())
