"""_compat.py — compatibility shim for PMapper 1.1.5 on Python 3.10+.

PMapper 1.1.5 imports a few ABCs the old way (`from collections import Mapping`). Python 3.10
removed those aliases (they live in collections.abc now). This restores them BEFORE PMapper is
imported. No-op on Python <=3.9. Import this before any principalmapper.graphing/querying import.
"""
import collections
import collections.abc

for _name in ("Mapping", "MutableMapping", "Sequence", "Iterable", "Callable",
              "MutableSequence", "Set", "MutableSet"):
    if not hasattr(collections, _name):
        setattr(collections, _name, getattr(collections.abc, _name))
