"""Flag definitions, one module or sub-package per flag.

Every module here (except those starting with an underscore) is imported by
``connector_flags.runner.discover_flags``, so a flag registers itself with
``@FlagRegistry.register`` and needs no other wiring.
"""
