import sys

from .cli import main

# The guard matters: multiprocessing "spawn" (Windows/macOS) re-imports this module in workers.
if __name__ == "__main__":
    sys.exit(main())
