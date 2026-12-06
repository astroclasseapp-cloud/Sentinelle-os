import sys

from . import run_app

if __name__ == "__main__":
    run_app(sys.argv[1] if len(sys.argv) > 1 else "explorer", sys.argv[2] if len(sys.argv) > 2 else "")
