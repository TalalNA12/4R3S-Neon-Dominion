# core/registry.py
import importlib
import pkgutil
import sys
from types import ModuleType

REGISTRY = {}

def register(name, kind, hints=None):
    """
    Decorator used by plugins to register themselves.
    Ex:
        @register("playfair", kind="digraph-substitution", hints=[...])
        def playfair(data: bytes, ...):
            ...
    """
    def deco(fn):
        REGISTRY[name] = {"run": fn, "kind": kind, "hints": hints or []}
        return fn
    return deco

def get(name: str):
    """Return a registered plugin dict or None."""
    return REGISTRY.get(name)

def all_names():
    """Return a sorted list of all registered plugin names."""
    return sorted(REGISTRY.keys())

def load_plugins():
    """
    Import every module in the 'plugins' package so their @register
    decorators run and populate REGISTRY. Prints clear errors for any
    module that fails to import (so you’ll see why something didn’t load).
    """
    try:
        pkg: ModuleType = importlib.import_module("plugins")
    except Exception as e:
        print(f"[registry] ERROR: couldn't import 'plugins' package: {e}", file=sys.stderr)
        return

    for modinfo in pkgutil.iter_modules(pkg.__path__):
        modname = f"plugins.{modinfo.name}"
        if modname in sys.modules:
            # already imported (e.g., during dev reloads)
            continue
        try:
            importlib.import_module(modname)
        except Exception as e:
            print(f"[registry] ERROR importing {modname}: {e}", file=sys.stderr)
