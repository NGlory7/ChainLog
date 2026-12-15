"""Kısayol: `python run.py [serve seçenekleri]` == `python -m chainlog serve ...`"""

import sys

from chainlog.cli import main

if __name__ == "__main__":
    sys.exit(main(["serve", *sys.argv[1:]]))
